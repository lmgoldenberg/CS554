'use client';

import {useContext, useEffect, useState} from 'react';
import {AuthContext} from '@/context/AuthContext';
import {
  deleteLogAnalysis,
  ingestLogFile,
  ingestLogJson,
  listLogAnalyses
} from '@/lib/logsApi.js';
import styles from './LogIngestion.module.css';
import LogUploadCard from './LogUploadCard.jsx';
import AnalysisResults from './AnalysisResults.jsx';
import AnalysisHistory from './AnalysisHistory.jsx';
import FindingDetailDrawer from './FindingDetailDrawer.jsx';
import {CheckCircleIcon, CloseIcon, ShieldCheckIcon} from './Icons.jsx';

const MAX_BYTES = 2 * 1024 * 1024;

const SAMPLE_LOG = {
  assets: [
    {
      hostname: 'web-prod-01',
      os: 'Ubuntu 22.04',
      software: [
        {name: 'OpenSSH', version: '9.2p1'},
        {name: 'OpenSSL', version: '3.0.12'}
      ]
    },
    {
      hostname: 'app-prod-02',
      os: 'Ubuntu 22.04',
      software: [
        {name: 'Apache Log4j', version: '2.14.1'},
        {name: 'curl', version: '8.3.0'}
      ]
    }
  ]
};

export default function LogIngestionDashboard() {
  const {currentUser, loadingUser} = useContext(AuthContext);
  const [analyses, setAnalyses] = useState([]);
  const [activeReport, setActiveReport] = useState(null);
  const [selectedFinding, setSelectedFinding] = useState(null);
  const [showSchemaModal, setShowSchemaModal] = useState(false);

  const [busy, setBusy] = useState(false);
  const [loadingHistory, setLoadingHistory] = useState(true);
  const [uploadError, setUploadError] = useState('');
  const [toast, setToast] = useState('');

  const [historySearch, setHistorySearch] = useState('');
  const [historySeverity, setHistorySeverity] = useState('All severities');

  function downloadFile(fileName, content, mimeType = 'application/json', toastMessage = '') {
    const blob = new Blob([content], {type: mimeType});
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = fileName;
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    if (toastMessage) setToast(toastMessage);
  }

  async function fetchAnalyses(search = historySearch, severity = historySeverity) {
    setLoadingHistory(true);
    try {
      const items = await listLogAnalyses({search, severity});
      setAnalyses(items);
    } catch {
      //if the history fetch fails for whatever reason just leave whatever list is already showing
    } finally {
      setLoadingHistory(false);
    }
  }

  useEffect(() => {
    if (!loadingUser) {
      fetchAnalyses('', 'All severities');
    }
  }, [loadingUser, currentUser?.uid]);

  useEffect(() => {
    if (!toast) return;
    const timer = setTimeout(() => setToast(''), 4000);
    return () => clearTimeout(timer);
  }, [toast]);

  useEffect(() => {
    function onKeyDown(e) {
      if (e.key === 'Escape') {
        setSelectedFinding(null);
        setShowSchemaModal(false);
      }
    }
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  function applyCompletedAnalysis(analysis) {
    setActiveReport(analysis);
    setSelectedFinding(null);
    setAnalyses((prev) => [analysis, ...prev.filter((item) => item._id !== analysis._id)]);
    setToast('Analysis complete — review potential matches below');
  }

  async function handleSampleSubmit() {
    setUploadError('');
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
    try {
      await deleteLogAnalysis(id);
      setAnalyses((prev) => prev.filter((item) => item._id !== id));
      if (activeReport?._id === id) {
        setActiveReport(null);
        setSelectedFinding(null);
      }
      setToast('Analysis deleted');
    } catch (e) {
      setUploadError(e.message || 'Failed to delete analysis.');
    }
  }

  return (
    <div className={styles.page}>
      <main className={styles.main}>
        <div className={styles.pageHeading}>
          <div>
            <div className={styles.eyebrow}>
              <span className={styles.eyebrowDot} />
              VULNERABILITY INTELLIGENCE · SIEM LOG INGESTION
            </div>
            <h1 className={styles.title}>Log ingestion &amp; analysis</h1>
            <p className={styles.subtitle}>
              Upload structured JSON asset inventories to detect potential CVEs and compute prioritization risk scores.
            </p>
          </div>
          <div className={styles.headingActions}>
            <button
              type="button"
              className={styles.button}
              disabled={busy}
              onClick={handleSampleSubmit}
            >
              Run sample inventory
            </button>
          </div>
        </div>

        <LogUploadCard
          busy={busy}
          uploadError={uploadError}
          sampleLog={SAMPLE_LOG}
          onUploadFile={handleFileUpload}
          onDownloadSample={() =>
            downloadFile('sample-inventory.json', JSON.stringify(SAMPLE_LOG, null, 2))
          }
          onOpenSchemaModal={() => setShowSchemaModal(true)}
        />

        <div className={styles.infoCallout}>
          <ShieldCheckIcon size={19} />
          <div>
            <strong>A starting point for investigation.</strong>
            <p>
              Analysis matches structured asset software versions against supported CVE rules and database records.
              Vendor backports, host configuration, and runtime flags can affect applicability; unmatched software has not been assessed.
            </p>
          </div>
        </div>

        {activeReport && (
          <AnalysisResults
            key={activeReport._id}
            report={activeReport}
            onSelectFinding={setSelectedFinding}
            onDownloadFile={downloadFile}
          />
        )}

        <AnalysisHistory
          analyses={analyses}
          loading={loadingHistory}
          search={historySearch}
          severity={historySeverity}
          onSearchChange={setHistorySearch}
          onSeverityChange={setHistorySeverity}
          onApplyFilter={fetchAnalyses}
          onSelectReport={(report) => {
            setActiveReport(report);
            setSelectedFinding(null);
          }}
          onDeleteReport={handleDeleteReport}
        />
      </main>

      <FindingDetailDrawer finding={selectedFinding} onClose={() => setSelectedFinding(null)} />

      {showSchemaModal && (
        <div
          className={`${styles.overlay} ${styles.modalOverlay}`}
          onClick={() => setShowSchemaModal(false)}
        >
          <div
            className={styles.modal}
            role="dialog"
            aria-modal="true"
            aria-labelledby="schema-modal-title"
            onClick={(e) => e.stopPropagation()}
          >
            <div className={styles.drawerTop}>
              <h2 id="schema-modal-title" style={{margin: 0, fontSize: 17}}>
                Inventory JSON structure &amp; scope
              </h2>
              <button
                type="button"
                className={styles.iconBtn}
                aria-label="Close schema modal"
                onClick={() => setShowSchemaModal(false)}
              >
                <CloseIcon size={18} />
              </button>
            </div>
            <p style={{fontSize: 12.5, color: '#5b6f62', lineHeight: 1.6}}>
              Upload a <code>.json</code> file up to 2 MB containing 1–500 assets. Each asset must include a
              non-empty <code>hostname</code>, an <code>os</code> string, and a{' '}
              <code>software</code> array (up to 200 items) of <code>{`{ name, version }`}</code>.
            </p>
            <pre className={styles.preBlock}>{JSON.stringify(SAMPLE_LOG, null, 2)}</pre>
            <p style={{fontSize: 12.5, color: '#5b6f62', lineHeight: 1.6, marginTop: 14}}>
              <strong>Supported version rules:</strong> OpenSSH, Apache Log4j, XZ Utils, curl,
              libwebp, and Google Chrome. Matched CVEs are enriched with MongoDB CVE records when
              available and indexed to OpenSearch if <code>OPENSEARCH_URL</code> is configured.
            </p>
          </div>
        </div>
      )}

      {toast && (
        <div className={styles.toast} role="status">
          <CheckCircleIcon size={16} />
          <span>{toast}</span>
          <button
            type="button"
            className={styles.iconBtn}
            aria-label="Dismiss notification"
            onClick={() => setToast('')}
          >
            <CloseIcon size={14} />
          </button>
        </div>
      )}
    </div>
  );
}
