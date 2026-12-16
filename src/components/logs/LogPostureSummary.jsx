import {useState} from 'react';
import styles from './LogIngestion.module.css';

export default function LogPostureSummary({analytics, onFilterByTerm}) {
  const [showTopChips, setShowTopChips] = useState(false);

  if (!analytics || !analytics.totalReports) return null;

  const {
    totalReports,
    avgRiskScore,
    maxRiskScore,
    totalAssets,
    kevReports,
    severityTotals = {},
    totalFindings = 0,
    topCves = [],
    topSoftware = [],
    topHosts = [],
    source = 'mongodb'
  } = analytics;

  const hasBuckets = topCves.length > 0 || topSoftware.length > 0 || topHosts.length > 0;

  return (
    <section className={styles.postureBar}>
      <div className={styles.postureMetrics}>
        <div className={styles.postureStat}>
          <span className={styles.postureLabel}>Reports</span>
          <strong>{totalReports}</strong>
          <small>{kevReports} KEV</small>
        </div>
        <div className={styles.postureDivider} />
        <div className={styles.postureStat}>
          <span className={styles.postureLabel}>Avg / Peak Risk</span>
          <strong>
            {avgRiskScore} <small>/ {maxRiskScore}</small>
          </strong>
        </div>
        <div className={styles.postureDivider} />
        <div className={styles.postureStat}>
          <span className={styles.postureLabel}>Findings</span>
          <strong>{totalFindings}</strong>
          <small>
            {severityTotals.Critical || 0} Crit · {severityTotals.High || 0} High
          </small>
        </div>
        <div className={styles.postureDivider} />
        <div className={styles.postureStat}>
          <span className={styles.postureLabel}>Devices</span>
          <strong>{totalAssets}</strong>
          <small>{source === 'opensearch' ? 'OpenSearch aggs' : 'MongoDB'}</small>
        </div>

        {hasBuckets && (
          <button
            type='button'
            className={styles.smallBtn}
            style={{marginLeft: 'auto'}}
            aria-expanded={showTopChips}
            onClick={() => setShowTopChips((prev) => !prev)}
          >
            {showTopChips ? 'Hide quick filters' : 'Top CVEs & Hosts'}
          </button>
        )}
      </div>

      {showTopChips && hasBuckets && (
        <div className={styles.aggGrid} style={{marginTop: '0.85rem'}}>
          {topCves.length > 0 && (
            <div className={styles.subPanel}>
              <div className={styles.subPanelHead}>
                <h3>Top Recurring CVEs</h3>
                <span>Click to filter</span>
              </div>
              <div className={styles.chipStrip} style={{marginBottom: 0}}>
                {topCves.map((bucket) => (
                  <button
                    key={bucket.key}
                    type='button'
                    className={styles.deviceChip}
                    onClick={() => onFilterByTerm(bucket.key)}
                  >
                    <span className={styles.mono}>{bucket.key}</span> ({bucket.count})
                  </button>
                ))}
              </div>
            </div>
          )}

          {topSoftware.length > 0 && (
            <div className={styles.subPanel}>
              <div className={styles.subPanelHead}>
                <h3>Most Flagged Software</h3>
                <span>Click to filter</span>
              </div>
              <div className={styles.chipStrip} style={{marginBottom: 0}}>
                {topSoftware.map((bucket) => (
                  <button
                    key={bucket.key}
                    type='button'
                    className={styles.deviceChip}
                    onClick={() => onFilterByTerm(bucket.key)}
                  >
                    {bucket.key} ({bucket.count})
                  </button>
                ))}
              </div>
            </div>
          )}

          {topHosts.length > 0 && (
            <div className={styles.subPanel}>
              <div className={styles.subPanelHead}>
                <h3>Most Scanned Hosts</h3>
                <span>Click to filter</span>
              </div>
              <div className={styles.chipStrip} style={{marginBottom: 0}}>
                {topHosts.map((bucket) => (
                  <button
                    key={bucket.key}
                    type='button'
                    className={styles.deviceChip}
                    onClick={() => onFilterByTerm(bucket.key)}
                  >
                    {bucket.key} ({bucket.count})
                  </button>
                ))}
              </div>
            </div>
          )}
        </div>
      )}
    </section>
  );
}
