import {useState} from 'react';
import styles from './LogIngestion.module.css';
import SeverityBadge from './SeverityBadge.jsx';
import AnalysisOverview from './AnalysisOverview.jsx';
import FindingDetailDrawer from './FindingDetailDrawer.jsx';

const SEVERITY_OPTIONS = ['All levels', 'Critical', 'High', 'Medium', 'Low', 'Unknown'];

function escapeCsvCell(value) {
  const str = String(value ?? '');
  const safe = /^[=+\-@\t\r]/.test(str) ? `'${str}` : str;
  return `"${safe.replaceAll('"', '""')}"`;
}

export default function AnalysisResults({
  report,
  selectedFinding,
  onSelectFinding,
  onDownloadFile
}) {
  const [resultTab, setResultTab] = useState('findings');
  const [deviceFilter, setDeviceFilter] = useState('All devices');
  const [severityFilter, setSeverityFilter] = useState('All levels');

  const deviceOptions = [
    'All devices',
    ...new Set([
      ...(report.assetSummaries || []).map((a) => a.hostname),
      ...(report.findings || []).map((f) => f.hostname),
      ...(report.unmatched || []).map((u) => u.hostname)
    ])
  ];

  const filteredFindings = (report.findings || []).filter(
    (f) =>
      (deviceFilter === 'All devices' || f.hostname === deviceFilter) &&
      (severityFilter === 'All levels' ||
        (f.severity || 'Unknown').toLowerCase() === severityFilter.toLowerCase())
  );

  const filteredUnmatched = (report.unmatched || []).filter(
    (u) => deviceFilter === 'All devices' || u.hostname === deviceFilter
  );

  const hasActiveFilters = deviceFilter !== 'All devices' || severityFilter !== 'All levels';

  function resetFilters() {
    setDeviceFilter('All devices');
    setSeverityFilter('All levels');
  }

  function exportCsv() {
    const rows = [
      ['Hostname', 'OS', 'Software', 'Version', 'CVE ID', 'Title', 'Severity', 'CVSS', 'KEV'],
      ...filteredFindings.map((f) => [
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
    <section className={styles.card}>
      <div className={styles.cardHeader}>
        <div>
          <h2>
            Results: {report.fileName} (
            {hasActiveFilters
              ? `${filteredFindings.length} of ${report.findings.length} matches`
              : `${report.findings.length} matches`}
            )
          </h2>
          <p className={styles.muted}>
            {report.assetsCount} assets analyzed
            {report.nvdLookup?.queried > 0 ? ` | Checked NVD (${report.nvdLookup.queried})` : ''}
            {report.opensearch?.indexed ? ' | Indexed in OpenSearch' : ''}
          </p>
        </div>
        <div className={styles.actionGroup}>
          <button type='button' className='button' onClick={exportCsv}>
            Export CSV
          </button>
          <button
            type='button'
            className='button'
            onClick={() =>
              onDownloadFile(
                `analysis-${report._id}.json`,
                JSON.stringify(report, null, 2),
                'application/json'
              )
            }
          >
            Export JSON
          </button>
        </div>
      </div>

      <AnalysisOverview
        report={report}
        activeDevice={deviceFilter}
        activeSeverity={severityFilter}
        onSelectDevice={setDeviceFilter}
        onSelectSeverity={(sev) => {
          setSeverityFilter(sev);
          setResultTab('findings');
        }}
        onSelectFinding={onSelectFinding}
      />

      {Array.isArray(report.assetSummaries) && report.assetSummaries.length > 0 && (
        <div className={styles.chipStrip}>
          {report.assetSummaries.map((asset) => {
            const isSelected = deviceFilter === asset.hostname;
            return (
              <button
                type='button'
                key={asset.hostname}
                className={`${styles.deviceChip} ${isSelected ? styles.deviceChipActive : ''}`}
                aria-pressed={isSelected}
                onClick={() => setDeviceFilter(isSelected ? 'All devices' : asset.hostname)}
              >
                {asset.hostname} ({asset.findingsCount})
              </button>
            );
          })}
        </div>
      )}

      <div className={styles.toolbar}>
        <div className={styles.tabGroup}>
          <button
            type='button'
            className={`${styles.tabBtn} ${resultTab === 'findings' ? styles.tabBtnActive : ''}`}
            onClick={() => setResultTab('findings')}
          >
            Matched CVEs ({filteredFindings.length})
          </button>
          <button
            type='button'
            className={`${styles.tabBtn} ${resultTab === 'unmatched' ? styles.tabBtnActive : ''}`}
            onClick={() => setResultTab('unmatched')}
          >
            Unassessed software ({filteredUnmatched.length})
          </button>
        </div>

        <div className={styles.filterGroup}>
          <select
            className={styles.select}
            aria-label='Filter results by device'
            value={deviceFilter}
            onChange={(e) => setDeviceFilter(e.target.value)}
          >
            {deviceOptions.map((device) => (
              <option key={device} value={device}>
                {device}
              </option>
            ))}
          </select>

          {resultTab === 'findings' && (
            <select
              className={styles.select}
              aria-label='Filter results by vulnerability level'
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
            >
              {SEVERITY_OPTIONS.map((sev) => (
                <option key={sev} value={sev}>
                  {sev}
                </option>
              ))}
            </select>
          )}

          {hasActiveFilters && (
            <button type='button' className={styles.smallBtn} onClick={resetFilters}>
              Clear filters
            </button>
          )}
        </div>
      </div>

      {resultTab === 'findings' ? (
        filteredFindings.length ? (
          <div className={styles.tableWrap}>
            <table className={styles.table}>
              <thead>
                <tr>
                  <th>Device</th>
                  <th>Software</th>
                  <th>CVE ID</th>
                  <th>Severity</th>
                  <th>CVSS</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {filteredFindings.map((finding, idx) => (
                  <tr key={`${finding.hostname}-${finding.cveId}-${idx}`}>
                    <td>
                      <strong>{finding.hostname}</strong>
                      <div className={styles.muted} style={{marginTop: 0, fontSize: '0.78rem'}}>
                        {finding.os}
                      </div>
                    </td>
                    <td>
                      {finding.software} <span className={styles.mono}>{finding.version}</span>
                    </td>
                    <td className={styles.mono}>{finding.cveId}</td>
                    <td>
                      <SeverityBadge severity={finding.severity} />
                    </td>
                    <td>{Number(finding.score || 0).toFixed(1)}</td>
                    <td>
                      <button
                        type='button'
                        className={styles.smallBtn}
                        onClick={() => onSelectFinding(finding)}
                      >
                        Details
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <p className={styles.muted}>
            {report.findings.length
              ? 'No matches for the selected device or vulnerability level.'
              : 'No CVE matches found.'}
          </p>
        )
      ) : filteredUnmatched.length ? (
        <div className={styles.tableWrap}>
          <table className={styles.table}>
            <thead>
              <tr>
                <th>Device</th>
                <th>OS</th>
                <th>Software</th>
                <th>Version</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {filteredUnmatched.map((entry, idx) => (
                <tr key={`${entry.hostname}-${entry.software}-${idx}`}>
                  <td>{entry.hostname}</td>
                  <td>{entry.os}</td>
                  <td>{entry.software}</td>
                  <td className={styles.mono}>{entry.version}</td>
                  <td className={styles.muted} style={{marginTop: 0}}>
                    {entry.status || 'No matching CVE found'}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <p className={styles.muted}>
          {report.unmatched.length
            ? 'No unassessed software for this device.'
            : 'All submitted software matched a rule or CVE.'}
        </p>
      )}

      <FindingDetailDrawer finding={selectedFinding} onClose={() => onSelectFinding(null)} />

      <p className={styles.footnote}>
        Risk score = highest matched CVSS score * 10.
      </p>
    </section>
  );
}
