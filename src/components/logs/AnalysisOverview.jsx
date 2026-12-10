import styles from './LogIngestion.module.css';
import SeverityBadge from './SeverityBadge.jsx';

const SEVERITY_COLORS = {
  Critical: '#dc3545',
  High: '#fd7e14',
  Medium: '#eab308',
  Low: '#2b6a8c',
  Unknown: '#94a3b8'
};

//quick visual summary once a log report is loaded (KPI cards, per-device risk bars, severity stacked bar, top priorities)
export default function AnalysisOverview({
  report,
  activeDevice,
  activeSeverity,
  onSelectDevice,
  onSelectSeverity,
  onSelectFinding
}) {
  const findings = report.findings || [];
  const unmatched = report.unmatched || [];
  const assets = report.assetSummaries || [];

  const totalSoftware = assets.reduce((sum, a) => sum + (a.softwareCount || 0), 0);
  const affectedHosts = assets.filter((a) => a.findingsCount > 0).length;
  const kevCount = findings.filter((f) => f.kev).length;
  const criticalHighCount = findings.filter(
    (f) => f.severity === 'Critical' || f.severity === 'High'
  ).length;

  const severityCounts = ['Critical', 'High', 'Medium', 'Low', 'Unknown']
    .map((name) => ({
      name,
      count: findings.filter((f) => (f.severity || 'Unknown') === name).length,
      color: SEVERITY_COLORS[name]
    }))
    .filter((item) => item.count > 0 || ['Critical', 'High', 'Medium', 'Low'].includes(item.name));

  const rankedAssets = [...assets].sort(
    (a, b) => (b.riskScore || 0) - (a.riskScore || 0) || b.findingsCount - a.findingsCount
  );

  const topFindings = [...findings]
    .sort((a, b) => Number(b.kev) - Number(a.kev) || b.score - a.score)
    .slice(0, 3);

  return (
    <div className={styles.overviewBlock}>
      <div className={styles.kpiGrid}>
        <div className={styles.kpiCard}>
          <span className={styles.kpiLabel}>Risk Score</span>
          <strong className={styles.kpiValue}>
            {report.riskScore === null ? '0' : report.riskScore}
            <small> / 100</small>
          </strong>
          <div className={styles.progressTrack}>
            <span
              style={{
                width: `${report.riskScore || 0}%`,
                background:
                  (report.riskScore || 0) >= 90
                    ? '#dc3545'
                    : (report.riskScore || 0) >= 70
                    ? '#fd7e14'
                    : '#2b6a8c'
              }}
            />
          </div>
        </div>

        <div className={styles.kpiCard}>
          <span className={styles.kpiLabel}>Critical &amp; High CVEs</span>
          <strong className={styles.kpiValue}>{criticalHighCount}</strong>
          <span className={styles.kpiSub}>{kevCount} known exploited (CISA KEV)</span>
        </div>

        <div className={styles.kpiCard}>
          <span className={styles.kpiLabel}>Devices Affected</span>
          <strong className={styles.kpiValue}>
            {affectedHosts}
            <small> / {report.assetsCount}</small>
          </strong>
          <span className={styles.kpiSub}>
            {report.assetsCount - affectedHosts} without CVE matches
          </span>
        </div>

        <div className={styles.kpiCard}>
          <span className={styles.kpiLabel}>Software Checked</span>
          <strong className={styles.kpiValue}>{totalSoftware || unmatched.length}</strong>
          <span className={styles.kpiSub}>{unmatched.length} unmatched entries</span>
        </div>
      </div>

      <div className={styles.chartsRow}>
        <div className={styles.subPanel}>
          <div className={styles.subPanelHead}>
            <h3>Risk by Device</h3>
            <span>Click a host to filter</span>
          </div>
          <div className={styles.deviceBarList}>
            {rankedAssets.map((asset) => {
              const score = asset.riskScore || 0;
              const isSelected = activeDevice === asset.hostname;
              const barColor =
                score >= 90 ? '#dc3545' : score >= 70 ? '#fd7e14' : score > 0 ? '#eab308' : '#cbd5db';
              return (
                <button
                  type='button'
                  key={asset.hostname}
                  className={`${styles.deviceBarBtn} ${isSelected ? styles.deviceBarBtnActive : ''}`}
                  onClick={() => onSelectDevice(isSelected ? 'All devices' : asset.hostname)}
                >
                  <div className={styles.deviceBarTop}>
                    <strong>{asset.hostname}</strong>
                    <span>
                      {asset.findingsCount} CVE{asset.findingsCount === 1 ? '' : 's'} (Risk {score})
                    </span>
                  </div>
                  <div className={styles.progressTrack} style={{marginTop: 0}}>
                    <span style={{width: `${score}%`, background: barColor}} />
                  </div>
                </button>
              );
            })}
          </div>
        </div>

        <div className={styles.subPanel}>
          <div className={styles.subPanelHead}>
            <h3>Severity Breakdown</h3>
            <span>Click a level to filter</span>
          </div>
          <div className={styles.severityWrap}>
            <div className={styles.stackedBar} aria-label='Severity distribution bar'>
              {findings.length > 0 &&
                severityCounts
                  .filter((s) => s.count > 0)
                  .map((seg) => (
                    <span
                      key={seg.name}
                      style={{
                        width: `${(seg.count / findings.length) * 100}%`,
                        background: seg.color
                      }}
                      title={`${seg.name}: ${seg.count}`}
                      onClick={() =>
                        onSelectSeverity(activeSeverity === seg.name ? 'All levels' : seg.name)
                      }
                    />
                  ))}
            </div>

            <div className={styles.legendList}>
              {severityCounts.map((item) => {
                const isSelected = activeSeverity === item.name;
                const pct = findings.length ? Math.round((item.count / findings.length) * 100) : 0;
                return (
                  <button
                    type='button'
                    key={item.name}
                    className={`${styles.legendBtn} ${isSelected ? styles.legendBtnActive : ''}`}
                    onClick={() => onSelectSeverity(isSelected ? 'All levels' : item.name)}
                  >
                    <span className={styles.legendDot} style={{background: item.color}} />
                    <span className={styles.legendName}>{item.name}</span>
                    <strong>{item.count}</strong>
                    <span style={{color: '#5a6e79', minWidth: 32, textAlign: 'right'}}>{pct}%</span>
                  </button>
                );
              })}
            </div>
          </div>
        </div>
      </div>

      {topFindings.length > 0 && (
        <div className={styles.priorityRow}>
          <strong>Top priorities:</strong>
          {topFindings.map((f, idx) => (
            <button
              type='button'
              key={`${f.hostname}-${f.cveId}-${idx}`}
              className={styles.smallBtn}
              onClick={() => onSelectFinding(f)}
            >
              <SeverityBadge severity={f.severity} /> {f.cveId} on {f.hostname}
            </button>
          ))}
        </div>
      )}
    </div>
  );
}
