'use client';

import {useContext, useEffect, useRef, useState} from 'react';
import Link from 'next/link';
import {AuthContext} from '@/context/AuthContext';
import {
  deleteLogAnalysis,
  getAuthHeaders,
  getLogAnalytics,
  getOpenSearchStatus,
  ingestLogFile,
  ingestLogJson,
  listLogAnalysesWithMeta,
  syncLogsToOpenSearch
} from '@/lib/logsApi';
import styles from './LogIngestion.module.css';
import LogUploadCard from './LogUploadCard.jsx';
import AnalysisResults from './AnalysisResults.jsx';
import AnalysisHistory from './AnalysisHistory.jsx';
import LogPostureSummary from './LogPostureSummary.jsx';

const MAX_BYTES = 2 * 1024 * 1024;
const HISTORY_PAGE_SIZE = 20;

const SAMPLE_LOG = {
  assets: [
    {
      hostname: 'web-prod-01',
      os: 'Ubuntu 22.04 LTS',
      software: [
        {name: 'OpenSSH', version: '9.6p1'},
        {name: 'Apache HTTP Server', version: '2.4.49'},
        {name: 'OpenSSL', version: '3.0.13'}
      ]
    },
    {
      hostname: 'app-worker-02',
      os: 'Debian 12',
      software: [
        {name: 'Log4j', version: '2.14.1'},
        {name: 'nginx', version: '1.24.0'},
        {name: 'curl', version: '8.5.0'}
      ]
    }
  ]
};

function readInitialLogUrlFilters() {
  if (typeof window === 'undefined') {
    return {search: '', severity: 'All severities', kevOnly: false, sort: '', page: 1, reportId: ''};
  }
  const params = new URLSearchParams(window.location.search);
  const pageNum = Number(params.get('page') || 1);
  return {
    search: params.get('q') || '',
    severity: params.get('severity') || 'All severities',
    kevOnly: params.get('kev') === 'true',
    sort: params.get('sort') || '',
    page: Number.isFinite(pageNum) && pageNum >= 1 ? Math.floor(pageNum) : 1,
    reportId: params.get('report') || ''
  };
}

function syncLogUrlFilters({search, severity, kevOnly, sort, page, reportId = ''}) {
  //an upload can finish after the user has left this page
  if (typeof window === 'undefined' || window.location.pathname !== '/logs') return;
  const params = new URLSearchParams();
  if (search && search.trim()) params.set('q', search.trim());
  if (severity && severity !== 'All severities') params.set('severity', severity);
  if (kevOnly) params.set('kev', 'true');
  if (sort) params.set('sort', sort);
  if (page > 1) params.set('page', String(page));
  if (reportId) params.set('report', reportId);
  const qs = params.toString();
  const nextUrl = qs ? `${window.location.pathname}?${qs}` : window.location.pathname;
  window.history.replaceState(null, '', nextUrl);
}

export default function LogIngestionDashboard() {
  const {currentUser, loadingUser} = useContext(AuthContext);
  //a new key resets the page, so one user never sees another user's reports
  return <Dashboard key={currentUser?.uid ?? 'guest'} currentUser={currentUser} loadingUser={loadingUser} />;
}

function Dashboard({currentUser, loadingUser}) {

  const [workspaceTab, setWorkspaceTab] = useState('browse');
  const [analyses, setAnalyses] = useState([]);
  const [analysesTotal, setAnalysesTotal] = useState(0);
  const [historyPage, setHistoryPage] = useState(1);
  const [activeReport, setActiveReport] = useState(null);
  const [reportViewMeta, setReportViewMeta] = useState({
    viewKey: 0,
    search: '',
    severity: 'All levels',
    kevOnly: false
  });
  const [selectedFinding, setSelectedFinding] = useState(null);
  const historyAbortRef = useRef(null);
  const [loadingHistory, setLoadingHistory] = useState(true);
  const [busy, setBusy] = useState(false);
  const [uploadError, setUploadError] = useState('');
  const [statusMessage, setStatusMessage] = useState('');

  const [historySearch, setHistorySearch] = useState('');
  const [historySeverity, setHistorySeverity] = useState('All severities');
  const [historyKevOnly, setHistoryKevOnly] = useState(false);
  const [historySort, setHistorySort] = useState('');
  const [searchBackend, setSearchBackend] = useState('mongodb');
  const [openSearchStatus, setOpenSearchStatus] = useState(null);
  const [analytics, setAnalytics] = useState(null);
  const [syncingOpenSearch, setSyncingOpenSearch] = useState(false);

  function downloadFile(fileName, content, mimeType = 'application/json', message = '') {
    const blob = new Blob([content], {type: mimeType});
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = fileName;
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    if (message) setStatusMessage(message);
  }

  async function refreshOpenSearchMeta() {
    try {
      const [status, aggData] = await Promise.all([
        getOpenSearchStatus(),
        getLogAnalytics()
      ]);
      setOpenSearchStatus(status);
      setAnalytics(aggData);
    } catch {
      //leave existing opensearch status alone if ping fails
    }
  }

  async function fetchAnalyses(
    search = historySearch,
    severity = historySeverity,
    kevOnly = historyKevOnly,
    sort = historySort,
    page = historyPage,
    {updateUrl = true, reportId = activeReport?._id || ''} = {}
  ) {
    if (historyAbortRef.current) {
      historyAbortRef.current.abort();
    }
    const controller = new AbortController();
    historyAbortRef.current = controller;

    if (updateUrl) {
      syncLogUrlFilters({search, severity, kevOnly, sort, page, reportId});
    }

    setLoadingHistory(true);
    try {
      const {
        analyses: items,
        total,
        page: resolvedPage,
        searchBackend: backend
      } = await listLogAnalysesWithMeta({
        search,
        severity,
        kevOnly,
        sort,
        page,
        limit: HISTORY_PAGE_SIZE,
        signal: controller.signal
      });
      setAnalyses(items);
      setAnalysesTotal(total);
      setHistoryPage(resolvedPage);
      setSearchBackend(backend);
      return items;
    } catch (e) {
      if (e?.name === 'AbortError') return null;
      return null;
    } finally {
      if (historyAbortRef.current === controller) {
        setLoadingHistory(false);
      }
    }
  }

  function openReportView(report, {applySearchContext = true} = {}) {
    setActiveReport(report);
    setSelectedFinding(null);
    setReportViewMeta((prev) => ({
      viewKey: prev.viewKey + 1,
      search: applySearchContext ? historySearch : '',
      severity: applySearchContext ? historySeverity : 'All levels',
      kevOnly: applySearchContext ? historyKevOnly : false
    }));
    syncLogUrlFilters({
      search: historySearch,
      severity: historySeverity,
      kevOnly: historyKevOnly,
      sort: historySort,
      page: historyPage,
      reportId: report._id
    });
  }

  function closeReportView() {
    setActiveReport(null);
    setSelectedFinding(null);
    setWorkspaceTab('browse');
    syncLogUrlFilters({
      search: historySearch,
      severity: historySeverity,
      kevOnly: historyKevOnly,
      sort: historySort,
      page: historyPage,
      reportId: ''
    });
  }

  useEffect(() => {
    if (!loadingUser) {
      const initial = readInitialLogUrlFilters();
      setHistorySearch(initial.search);
      setHistorySeverity(initial.severity);
      setHistoryKevOnly(initial.kevOnly);
      setHistorySort(initial.sort);
      setHistoryPage(initial.page);
      (async () => {
        const items = await fetchAnalyses(
          initial.search,
          initial.severity,
          initial.kevOnly,
          initial.sort,
          initial.page,
          {updateUrl: false, reportId: initial.reportId}
        );
        if (initial.reportId) {
          const match = items?.find((item) => item._id === initial.reportId);
          if (match) {
            setActiveReport(match);
            setReportViewMeta((prev) => ({
              viewKey: prev.viewKey + 1,
              search: initial.search,
              severity: initial.severity,
              kevOnly: initial.kevOnly
            }));
          } else {
            try {
              const res = await fetch(`/api/logs/${encodeURIComponent(initial.reportId)}`, {
                headers: await getAuthHeaders()
              });
              if (res.ok) {
                const data = await res.json();
                if (data.analysis) setActiveReport(data.analysis);
              }
            } catch {
              //ignore invalid/missing report param
            }
          }
        }
        await refreshOpenSearchMeta();
      })();
    }
    return () => {
      if (historyAbortRef.current) {
        historyAbortRef.current.abort();
      }
    };
  }, [loadingUser, currentUser?.uid]);

  function applyCompletedAnalysis(analysis) {
    setAnalyses((prev) => [analysis, ...prev.filter((item) => item._id !== analysis._id)]);
    setAnalysesTotal((prev) => prev + 1);
    setStatusMessage(`Analyzed ${analysis.fileName}: ${analysis.findings.length} CVE matches found.`);
    openReportView(analysis, {applySearchContext: false});
    refreshOpenSearchMeta();
  }

  async function handleSyncOpenSearch() {
    setUploadError('');
    setSyncingOpenSearch(true);
    try {
      const {result, status} = await syncLogsToOpenSearch();
      if (status) setOpenSearchStatus(status);
      await Promise.all([
        fetchAnalyses(historySearch, historySeverity, historyKevOnly, historySort, 1),
        refreshOpenSearchMeta()
      ]);
      setStatusMessage(
        `Synced ${result.indexed} of ${result.total} log report(s) to OpenSearch (${result.index}).`
      );
    } catch (e) {
      setUploadError(e.message || 'Failed to sync logs to OpenSearch.');
    } finally {
      setSyncingOpenSearch(false);
    }
  }

  async function handleSampleSubmit() {
    setUploadError('');
    setStatusMessage('');
    setBusy(true);
    try {
      const analysis = await ingestLogJson('sample-inventory.json', SAMPLE_LOG);
      applyCompletedAnalysis(analysis);
    } catch (e) {
      setUploadError(e.message || 'Unable to ingest sample log.');
    } finally {
      setBusy(false);
    }
  }

  async function handleFileUpload(file) {
    setUploadError('');
    setStatusMessage('');
    if (!file.name.toLowerCase().endsWith('.json')) {
      setUploadError('Choose a .json file using the documented asset structure.');
      return;
    }
    if (file.size > MAX_BYTES) {
      setUploadError('The maximum file size is 2 MB.');
      return;
    }

    setBusy(true);
    try {
      const analysis = await ingestLogFile(file);
      applyCompletedAnalysis(analysis);
    } catch (e) {
      setUploadError(e.message || 'Failed to upload log file.');
    } finally {
      setBusy(false);
    }
  }

  async function handleDeleteReport(id) {
    setUploadError('');
    try {
      await deleteLogAnalysis(id);
      setAnalyses((prev) => prev.filter((item) => item._id !== id));
      setAnalysesTotal((prev) => Math.max(0, prev - 1));
      if (activeReport?._id === id) {
        closeReportView();
      }
      setStatusMessage('Deleted analysis report.');
      refreshOpenSearchMeta();
    } catch (e) {
      setUploadError(e.message || 'Failed to delete analysis.');
    }
  }

  const activeIndex = activeReport
    ? analyses.findIndex((item) => item._id === activeReport._id)
    : -1;
  const prevReport = activeIndex > 0 ? analyses[activeIndex - 1] : null;
  const nextReport =
    activeIndex >= 0 && activeIndex < analyses.length - 1 ? analyses[activeIndex + 1] : null;

  return (
    <main>
      <div className={styles.wrapper}>
        <div className={styles.pageHeader}>
          <div>
            <h1>Log Explorer &amp; Ingestion</h1>
            <p className={styles.subtitle}>
              {currentUser
                ? `Signed in as ${currentUser.displayName || currentUser.email}. Your uploaded inventories are indexed and searchable.`
                : (
                  <>
                    Using a private guest session.{' '}
                    <Link href='/signin'>Sign in</Link> to keep your logs tied to your account across devices.
                  </>
                )}
            </p>
          </div>
          <div className={styles.actionGroup}>
            <button
              type='button'
              className='button'
              disabled={busy}
              onClick={handleSampleSubmit}
            >
              {busy ? 'Analyzing...' : 'Run sample inventory'}
            </button>
            <button
              type='button'
              className='button primary'
              onClick={() => {
                setActiveReport(null);
                setSelectedFinding(null);
                setWorkspaceTab((prev) => (prev === 'upload' ? 'browse' : 'upload'));
              }}
            >
              {workspaceTab === 'upload' ? 'Back to My Logs' : '+ Upload Log'}
            </button>
          </div>
        </div>

        {statusMessage && (
          <div className={styles.statusBanner} role='status'>
            <span>{statusMessage}</span>
            <button type='button' className={styles.smallBtn} onClick={() => setStatusMessage('')}>
              Dismiss
            </button>
          </div>
        )}

        {activeReport ? (
          <div>
            <div className={styles.reportTopBar}>
              <button type='button' className='button' onClick={closeReportView}>
                &larr; Back to My Logs ({analysesTotal})
              </button>
              {activeIndex >= 0 && analyses.length > 1 && (
                <div className={styles.actionGroup}>
                  <span className={styles.muted} style={{marginTop: 0}}>
                    Report {activeIndex + 1} of {analyses.length}
                  </span>
                  <button
                    type='button'
                    className={styles.smallBtn}
                    disabled={!prevReport}
                    onClick={() => prevReport && openReportView(prevReport)}
                  >
                    &larr; Previous
                  </button>
                  <button
                    type='button'
                    className={styles.smallBtn}
                    disabled={!nextReport}
                    onClick={() => nextReport && openReportView(nextReport)}
                  >
                    Next &rarr;
                  </button>
                </div>
              )}
            </div>

            <AnalysisResults
              key={`${activeReport._id}::${reportViewMeta.viewKey}`}
              report={activeReport}
              selectedFinding={selectedFinding}
              onSelectFinding={setSelectedFinding}
              onDownloadFile={downloadFile}
              initialSearch={reportViewMeta.search}
              initialSeverity={reportViewMeta.severity}
              initialKevOnly={reportViewMeta.kevOnly}
            />
          </div>
        ) : (
          <>
            <div className={styles.workspaceNav} role='tablist' aria-label='Log workspace views'>
              <div className={styles.tabGroup}>
                <button
                  type='button'
                  role='tab'
                  aria-selected={workspaceTab === 'browse'}
                  className={`${styles.tabBtn} ${workspaceTab === 'browse' ? styles.tabBtnActive : ''}`}
                  onClick={() => setWorkspaceTab('browse')}
                >
                  My Logs ({analysesTotal})
                </button>
                <button
                  type='button'
                  role='tab'
                  aria-selected={workspaceTab === 'upload'}
                  className={`${styles.tabBtn} ${workspaceTab === 'upload' ? styles.tabBtnActive : ''}`}
                  onClick={() => setWorkspaceTab('upload')}
                >
                  Upload JSON
                </button>
              </div>
            </div>

            {workspaceTab === 'upload' ? (
              <LogUploadCard
                busy={busy}
                uploadError={uploadError}
                onUploadFile={handleFileUpload}
                onDownloadSample={() =>
                  downloadFile('sample-inventory.json', JSON.stringify(SAMPLE_LOG, null, 2))
                }
              />
            ) : (
              <>
                <LogPostureSummary
                  analytics={analytics}
                  onFilterByTerm={(term) => {
                    setHistorySearch(term);
                    fetchAnalyses(term, historySeverity, historyKevOnly, historySort, 1);
                  }}
                />

                <AnalysisHistory
                  analyses={analyses}
                  total={analysesTotal}
                  page={historyPage}
                  limit={HISTORY_PAGE_SIZE}
                  loading={loadingHistory}
                  search={historySearch}
                  severity={historySeverity}
                  kevOnly={historyKevOnly}
                  sort={historySort}
                  searchBackend={searchBackend}
                  openSearchStatus={openSearchStatus}
                  syncingOpenSearch={syncingOpenSearch}
                  onSyncOpenSearch={handleSyncOpenSearch}
                  onSearchChange={setHistorySearch}
                  onSeverityChange={setHistorySeverity}
                  onKevOnlyChange={setHistoryKevOnly}
                  onSortChange={setHistorySort}
                  onApplyFilter={fetchAnalyses}
                  onPageChange={(nextPage) =>
                    fetchAnalyses(historySearch, historySeverity, historyKevOnly, historySort, nextPage)
                  }
                  onSelectReport={(report) => openReportView(report)}
                  onDeleteReport={handleDeleteReport}
                  onGoUpload={() => setWorkspaceTab('upload')}
                />
              </>
            )}
          </>
        )}
      </div>
    </main>
  );
}
