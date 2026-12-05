import {useState} from 'react';
import styles from './LogIngestion.module.css';
import SeverityBadge from './SeverityBadge.jsx';
import {ArrowUpRightIcon, DownloadIcon, ServerIcon, ShieldIcon} from './Icons.jsx';

function escapeCsvCell(value) {
  const str = String(value ?? '');
  const safe = /^[=+\-@\t\r]/.test(str) ? `'${str}` : str;
  return `"${safe.replaceAll('"', '""')}"`;
}

export default function AnalysisResults({report, onSelectFinding, onDownloadFile}) {
  const [resultTab, setResultTab] = useState('findings');

  function exportCsv() {
    const rows = [
      ['Hostname', 'OS', 'Software', 'Version', 'CVE ID', 'Title', 'Severity', 'CVSS', 'KEV'],
      ...report.findings.map((f) => [
        f.hostname,
        f.os,
        f.software,
        f.version,
        f.cveId,
        f.title,
        f.severity,
        f.score,
        f.kev ? 'Yes' : 'No'
      ])
    ];
    const csv = rows.map((row) => row.map(escapeCsvCell).join(',')).join('\r\n');
    onDownloadFile(`cve-log-findings-${report._id}.csv`, csv, 'text/csv', 'Findings exported to CSV');
  }

  return (
    <section className={`${styles.panel} ${styles.resultsPanel}`}>
      <div className={styles.panelHeader}>
        <div>
          <h2 className={styles.panelTitle}>
            Analysis results
            <span className={styles.countBadge}>
              {report.findings.length} potential matches
            </span>
          </h2>
          <p className={styles.panelDesc}>
            {report.fileName} · {report.assetsCount} assets analyzed
            {report.opensearch?.indexed ? ' · Indexed in OpenSearch' : ''}
          </p>
        </div>
        <div className={styles.headingActions}>
          <button type="button" className={styles.button} onClick={exportCsv}>
            <DownloadIcon size={14} />
            Export CSV
          </button>
          <button
            type="button"
            className={styles.button}
            onClick={() =>
              onDownloadFile(
                `analysis-${report._id}.json`,
                JSON.stringify(report, null, 2),
                'application/json'
              )
            }
          >
            <DownloadIcon size={14} />
            Export JSON
          </button>
        </div>
      </div>

      <div className={styles.resultStats}>
        <div className={styles.resultStat}>
          <span>Prioritization score</span>
          <strong>
            {report.riskScore === null ? '—' : report.riskScore}
            <small>/ 100</small>
          </strong>
        </div>
        <div className={styles.resultStat}>
          <span>Potential CVEs</span>
          <strong>{report.findings.length}</strong>
        </div>
        <div className={styles.resultStat}>
          <span>Unassessed entries</span>
          <strong>{report.unmatched.length}</strong>
        </div>
      </div>

      {Array.isArray(report.assetSummaries) && report.assetSummaries.length > 0 && (
        <div className={styles.assetStrip}>
          {report.assetSummaries.map((asset) => (
            <div className={styles.assetChip} key={asset.hostname}>
              <ServerIcon size={13} />
              <strong>{asset.hostname}</strong>
              <small>{asset.os}</small>
              <small>
                · {asset.findingsCount} match{asset.findingsCount === 1 ? '' : 'es'}
              </small>
            </div>
          ))}
        </div>
      )}

      <div className={styles.tabBar}>
        <div className={styles.tabs}>
          <button
            type="button"
            className={`${styles.tabBtn} ${resultTab === 'findings' ? styles.tabBtnActive : ''}`}
            onClick={() => setResultTab('findings')}
          >
            Matched CVEs ({report.findings.length})
          </button>
          <button
            type="button"
            className={`${styles.tabBtn} ${resultTab === 'unmatched' ? styles.tabBtnActive : ''}`}
            onClick={() => setResultTab('unmatched')}
          >
            Unassessed software ({report.unmatched.length})
          </button>
        </div>
      </div>

      {resultTab === 'findings' ? (
        report.findings.length ? (
          report.findings.map((finding, idx) => (
            <button
              type="button"
              className={styles.findingRow}
              key={`${finding.hostname}-${finding.cveId}-${idx}`}
              onClick={() => onSelectFinding(finding)}
            >
              <ServerIcon size={17} />
              <span className={styles.findingHost}>
                <strong>{finding.hostname}</strong>
                <small>
                  {finding.software} {finding.version}
                </small>
              </span>
              <span className={styles.mono}>{finding.cveId}</span>
              <SeverityBadge severity={finding.severity} />
              <ArrowUpRightIcon size={15} />
            </button>
          ))
        ) : (
          <div className={styles.emptyState}>
            <ShieldIcon size={24} />
            <h3>No matches in the supported rules</h3>
            <p>This does not establish that your assets are free of vulnerabilities.</p>
          </div>
        )
      ) : report.unmatched.length ? (
        report.unmatched.map((entry, idx) => (
          <div className={styles.unmatchedRow} key={`${entry.hostname}-${entry.software}-${idx}`}>
            <div>
              <strong>{entry.hostname}</strong>
              <small>{entry.os}</small>
            </div>
            <div>
              {entry.software} <span className={styles.mono}>{entry.version}</span>
            </div>
          </div>
        ))
      ) : (
        <div className={styles.emptyState}>
          <h3>All submitted software matched a rule</h3>
        </div>
      )}

      <p className={styles.resultsNote}>
        Prioritization score = highest matched CVSS score × 10. It is a prioritization aid, not a measured probability of compromise.
      </p>
    </section>
  );
}
