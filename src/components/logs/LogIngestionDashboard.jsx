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

  const [busy, setBusy] = useState(false);
  const [loadingHistory, setLoadingHistory] = useState(true);
  const [uploadError, setUploadError] = useState('');
  const [statusMessage, setStatusMessage] = useState('');

  const [historySearch, setHistorySearch] = useState('');
  const [historySeverity, setHistorySeverity] = useState('All severities');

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

  function applyCompletedAnalysis(analysis) {
    setActiveReport(analysis);
    setSelectedFinding(null);
    setAnalyses((prev) => [analysis, ...prev.filter((item) => item._id !== analysis._id)]);
    setStatusMessage(`Analyzed ${analysis.fileName}: ${analysis.findings.length} CVE matches found.`);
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
      if (activeReport?._id === id) {
        setActiveReport(null);
        setSelectedFinding(null);
      }
      setStatusMessage('Deleted analysis report.');
    } catch (e) {
      setUploadError(e.message || 'Failed to delete analysis.');
    }
  }

  return (
    <main>
      <div className={styles.wrapper}>
        <div className={styles.pageHeader}>
          <div>
            <h1>Log Ingestion</h1>
            <p className={styles.subtitle}>
              Upload JSON asset inventories to check software versions against CVE rules and NIST NVD.
            </p>
          </div>
          <button
            type='button'
            className='button primary'
            disabled={busy}
            onClick={handleSampleSubmit}
          >
            Run sample inventory
          </button>
        </div>

        {statusMessage && (
          <div className={styles.statusBanner} role='status'>
            <span>{statusMessage}</span>
            <button type='button' className={styles.smallBtn} onClick={() => setStatusMessage('')}>
              Dismiss
            </button>
          </div>
        )}

        <LogUploadCard
          busy={busy}
          uploadError={uploadError}
          onUploadFile={handleFileUpload}
          onDownloadSample={() =>
            downloadFile('sample-inventory.json', JSON.stringify(SAMPLE_LOG, null, 2))
          }
        />

        {activeReport && (
          <AnalysisResults
            key={activeReport._id}
            report={activeReport}
            selectedFinding={selectedFinding}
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
      </div>
    </main>
  );
}
