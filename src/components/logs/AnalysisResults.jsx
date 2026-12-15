import {useState} from 'react';
import styles from './LogIngestion.module.css';
import SeverityBadge from './SeverityBadge.jsx';
import AnalysisOverview from './AnalysisOverview.jsx';
import FindingDetailDrawer from './FindingDetailDrawer.jsx';
import HighlightText from './HighlightText.jsx';

const SEVERITY_OPTIONS = ['All levels', 'Critical', 'High', 'Medium', 'Low', 'Unknown'];

function escapeCsvCell(value) {
  const str = String(value ?? '');
  const safe = /^[=+\-@\t\r]/.test(str) ? `'${str}` : str;
  return `"${safe.replaceAll('"', '""')}"`;
}

function matchesEntryQuery(entry, query) {
  const q = typeof query === 'string' ? query.trim().toLowerCase() : '';
  if (!q) return true;
  const fields = [
    entry.hostname,
    entry.os,
    entry.software,
    entry.version,
    entry.cveId,
    entry.title,
    entry.description,
    entry.mitigation,
    entry.status
  ];
  return fields.some((val) => typeof val === 'string' && val.toLowerCase().includes(q));
}

export default function AnalysisResults({
  report,
  selectedFinding,
  onSelectFinding,
  onDownloadFile,
  initialSearch = '',
  initialSeverity = 'All levels',
  initialKevOnly = false
}) {
  const normalizedInitialSeverity =
    initialSeverity && initialSeverity !== 'All severities' ? initialSeverity : 'All levels';
  const normalizedInitialKev = initialKevOnly ? 'Known Exploited (KEV)' : 'All CVEs';

  const hasMatchedOffsets = Boolean(report.matchedOffsets);
  const findingOffsetSet = hasMatchedOffsets
    ? new Set(report.matchedOffsets?.findings || [])
    : null;
  const unmatchedOffsetSet = hasMatchedOffsets
    ? new Set(report.matchedOffsets?.unmatched || [])
    : null;
  const assetOffsetSet = hasMatchedOffsets
    ? new Set(report.matchedOffsets?.assets || [])
    : null;

  const initialFindingsCount = (report.findings || []).filter(
    (f, idx) =>
      (hasMatchedOffsets ? findingOffsetSet.has(idx) : matchesEntryQuery(f, initialSearch)) &&
      (normalizedInitialSeverity === 'All levels' ||
        (f.severity || 'Unknown').toLowerCase() === normalizedInitialSeverity.toLowerCase()) &&
      (!initialKevOnly || Boolean(f.kev))
  ).length;
  const initialUnmatchedCount = (report.unmatched || []).filter((u, idx) =>
    hasMatchedOffsets ? unmatchedOffsetSet.has(idx) : matchesEntryQuery(u, initialSearch)
  ).length;

  const [resultTab, setResultTab] = useState(
    initialSearch && initialFindingsCount === 0 && initialUnmatchedCount > 0
      ? 'unmatched'
      : 'findings'
  );
  const [showOverview, setShowOverview] = useState(!String(initialSearch || '').trim());
  const [searchFilter, setSearchFilter] = useState(initialSearch);
  const [deviceFilter, setDeviceFilter] = useState('All devices');
  const [severityFilter, setSeverityFilter] = useState(normalizedInitialSeverity);
  const [softwareFilter, setSoftwareFilter] = useState('All software');
  const [kevFilter, setKevFilter] = useState(normalizedInitialKev);

  const activeOffsetMatch =
    Boolean(report.matchedOffsets) &&
    searchFilter === initialSearch &&
    severityFilter === normalizedInitialSeverity &&
    kevFilter === normalizedInitialKev;

  const deviceOptions = [
    'All devices',
    ...new Set([
      ...(report.assetSummaries || []).map((a) => a.hostname),
      ...(report.findings || []).map((f) => f.hostname),
      ...(report.unmatched || []).map((u) => u.hostname)
    ])
  ];

  const softwareOptions = [
    'All software',
    ...new Set([
      ...(report.findings || []).map((f) => f.software),
      ...(report.unmatched || []).map((u) => u.software)
    ].filter(Boolean)).values()
  ].sort((a, b) => (a === 'All software' ? -1 : b === 'All software' ? 1 : a.localeCompare(b)));

  const filteredFindings = (report.findings || []).filter(
    (f, idx) =>
      (activeOffsetMatch ? findingOffsetSet.has(idx) : matchesEntryQuery(f, searchFilter)) &&
      (deviceFilter === 'All devices' || f.hostname === deviceFilter) &&
      (severityFilter === 'All levels' ||
        (f.severity || 'Unknown').toLowerCase() === severityFilter.toLowerCase()) &&
      (softwareFilter === 'All software' || f.software === softwareFilter) &&
      (kevFilter === 'All CVEs' ||
        (kevFilter === 'Known Exploited (KEV)' ? Boolean(f.kev) : !f.kev))
  );

  const filteredUnmatched = (report.unmatched || []).filter(
    (u, idx) =>
      (activeOffsetMatch ? unmatchedOffsetSet.has(idx) : matchesEntryQuery(u, searchFilter)) &&
      (deviceFilter === 'All devices' || u.hostname === deviceFilter) &&
      (softwareFilter === 'All software' || u.software === softwareFilter)
  );

  const matchingHostSet = new Set([
    ...filteredFindings.map((f) => f.hostname),
    ...filteredUnmatched.map((u) => u.hostname)
  ]);

  const visibleAssets = (report.assetSummaries || []).filter((asset, idx) => {
    if (!searchFilter.trim()) return true;
    if (activeOffsetMatch && assetOffsetSet?.has(idx)) return true;
    return matchesEntryQuery(asset, searchFilter) || matchingHostSet.has(asset.hostname);
  });

  const hasActiveFilters =
    Boolean(searchFilter.trim()) ||
    deviceFilter !== 'All devices' ||
    severityFilter !== 'All levels' ||
    softwareFilter !== 'All software' ||
    kevFilter !== 'All CVEs';

  const trimmedSearch = searchFilter.trim();
  const matchedFilenameOnly =
    Boolean(trimmedSearch) &&
    filteredFindings.length === 0 &&
    filteredUnmatched.length === 0 &&
    report.fileName?.toLowerCase().includes(trimmedSearch.toLowerCase());

  function resetFilters() {
    setSearchFilter('');
    setDeviceFilter('All devices');
    setSeverityFilter('All levels');
    setSoftwareFilter('All software');
    setKevFilter('All CVEs');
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
          <button
            type='button'
            className={styles.smallBtn}
            aria-expanded={showOverview}
            onClick={() => setShowOverview((prev) => !prev)}
          >
            {showOverview ? 'Hide charts' : 'Show charts'}
          </button>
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

      {trimmedSearch && (
        <div className={styles.statusBanner} role='status'>
          <span>
            {matchedFilenameOnly
              ? `No individual rows inside this report matched "${trimmedSearch}" (matched filename).`
              : `Showing only report entries matching "${trimmedSearch}".`}
          </span>
          <button type='button' className={styles.smallBtn} onClick={resetFilters}>
            Show full report
          </button>
        </div>
      )}

      {showOverview && (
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
      )}

      {visibleAssets.length > 0 && (
        <div className={styles.chipStrip}>
          {visibleAssets.map((asset) => {
            const isSelected = deviceFilter === asset.hostname;
            return (
              <button
                type='button'
                key={asset.hostname}
                className={`${styles.deviceChip} ${isSelected ? styles.deviceChipActive : ''}`}
                aria-pressed={isSelected}
                onClick={() => setDeviceFilter(isSelected ? 'All devices' : asset.hostname)}
              >
                <HighlightText text={asset.hostname} query={searchFilter} /> ({asset.findingsCount})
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
            className={`${styles.tabBtn} ${resultTab === 'byDevice' ? styles.tabBtnActive : ''}`}
            onClick={() => setResultTab('byDevice')}
          >
            By Device ({visibleAssets.length || matchingHostSet.size})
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
          <input
            type='text'
            className={styles.input}
            aria-label='Filter within report'
            placeholder='Filter within report (OS, host, software, CVE)...'
            value={searchFilter}
            onChange={(e) => setSearchFilter(e.target.value)}
          />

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

          <select
            className={styles.select}
            aria-label='Filter results by software'
            value={softwareFilter}
            onChange={(e) => setSoftwareFilter(e.target.value)}
          >
            {softwareOptions.map((sw) => (
              <option key={sw} value={sw}>
                {sw}
              </option>
            ))}
          </select>

          {resultTab !== 'unmatched' && (
            <>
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

              <select
                className={styles.select}
                aria-label='Filter results by exploit status'
                value={kevFilter}
                onChange={(e) => setKevFilter(e.target.value)}
              >
                <option value='All CVEs'>All CVEs</option>
                <option value='Known Exploited (KEV)'>Known Exploited (KEV)</option>
                <option value='Non-KEV'>Non-KEV</option>
              </select>
            </>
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
                      <strong>
                        <HighlightText text={finding.hostname} query={searchFilter} />
                      </strong>
                      <div className={styles.muted} style={{marginTop: 0, fontSize: '0.78rem'}}>
                        <HighlightText text={finding.os} query={searchFilter} />
                      </div>
                    </td>
                    <td>
                      <HighlightText text={finding.software} query={searchFilter} />{' '}
                      <span className={styles.mono}>
                        <HighlightText text={finding.version} query={searchFilter} />
                      </span>
                    </td>
                    <td className={styles.mono}>
                      <HighlightText text={finding.cveId} query={searchFilter} />
                      {finding.kev && (
                        <span className={styles.kevPill} style={{marginLeft: '0.45rem'}}>
                          KEV
                        </span>
                      )}
                    </td>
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
              ? 'No matches for the selected filters.'
              : 'No CVE matches found.'}
          </p>
        )
      ) : resultTab === 'byDevice' ? (
        (() => {
          const hostOrder = [
            ...new Set([
              ...visibleAssets.map((a) => a.hostname),
              ...filteredFindings.map((f) => f.hostname)
            ])
          ];
          const groupedHosts = hostOrder
            .map((hostname) => {
              const summary = (report.assetSummaries || []).find((a) => a.hostname === hostname);
              const hostFindings = filteredFindings.filter((f) => f.hostname === hostname);
              return {hostname, summary, hostFindings};
            })
            .filter((g) => g.hostFindings.length > 0 || !hasActiveFilters);

          if (!groupedHosts.length) {
            return <p className={styles.muted}>No devices match the selected filters.</p>;
          }

          return (
            <div className={styles.groupList}>
              {groupedHosts.map(({hostname, summary, hostFindings}) => (
                <details
                  key={hostname}
                  className={styles.groupDetails}
                  open={groupedHosts.length <= 5}
                >
                  <summary className={styles.groupSummary}>
                    <span>
                      <strong>
                        <HighlightText text={hostname} query={searchFilter} />
                      </strong>
                      {summary?.os && (
                        <span className={styles.muted} style={{marginLeft: '0.5rem'}}>
                          <HighlightText text={summary.os} query={searchFilter} />
                        </span>
                      )}
                    </span>
                    <span className={styles.actionGroup}>
                      <span className={styles.badge}>
                        {hostFindings.length} CVE{hostFindings.length === 1 ? '' : 's'}
                      </span>
                      {summary && Number.isFinite(summary.riskScore) && (
                        <span className={styles.badge}>Risk {summary.riskScore}</span>
                      )}
                    </span>
                  </summary>
                  {hostFindings.length > 0 ? (
                    <div className={styles.tableWrap}>
                      <table className={styles.table}>
                        <thead>
                          <tr>
                            <th>Software</th>
                            <th>CVE ID</th>
                            <th>Severity</th>
                            <th>CVSS</th>
                            <th>Action</th>
                          </tr>
                        </thead>
                        <tbody>
                          {hostFindings.map((finding, idx) => (
                            <tr key={`${hostname}-${finding.cveId}-${idx}`}>
                              <td>
                                <HighlightText text={finding.software} query={searchFilter} />{' '}
                                <span className={styles.mono}>
                                  <HighlightText text={finding.version} query={searchFilter} />
                                </span>
                              </td>
                              <td className={styles.mono}>
                                <HighlightText text={finding.cveId} query={searchFilter} />
                                {finding.kev && (
                                  <span className={styles.kevPill} style={{marginLeft: '0.45rem'}}>
                                    KEV
                                  </span>
                                )}
                              </td>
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
                    <p className={styles.muted} style={{padding: '0.75rem 1rem', margin: 0}}>
                      No CVE matches on this device.
                    </p>
                  )}
                </details>
              ))}
            </div>
          );
        })()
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
                  <td>
                    <HighlightText text={entry.hostname} query={searchFilter} />
                  </td>
                  <td>
                    <HighlightText text={entry.os} query={searchFilter} />
                  </td>
                  <td>
                    <HighlightText text={entry.software} query={searchFilter} />
                  </td>
                  <td className={styles.mono}>
                    <HighlightText text={entry.version} query={searchFilter} />
                  </td>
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
            ? 'No unassessed software matches the selected filters.'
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
