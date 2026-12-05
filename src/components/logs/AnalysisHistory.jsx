import styles from './LogIngestion.module.css';
import SeverityBadge from './SeverityBadge.jsx';
import {ClockIcon, FileJsonIcon, SearchIcon, TrashIcon} from './Icons.jsx';

export default function AnalysisHistory({
  analyses,
  loading,
  search,
  severity,
  onSearchChange,
  onSeverityChange,
  onApplyFilter,
  onSelectReport,
  onDeleteReport
}) {
  return (
    <section className={styles.panel}>
      <div className={styles.panelHeader}>
        <div>
          <h2 className={styles.panelTitle}>Recent analyses</h2>
          <p className={styles.panelDesc}>
            Saved analysis reports stored in MongoDB (and indexed in OpenSearch when configured).
          </p>
        </div>
        <ClockIcon size={17} />
      </div>

      <div className={styles.historyToolbar}>
        <div className={styles.searchInputWrap}>
          <SearchIcon size={14} />
          <input
            type="text"
            placeholder="Filter by file, hostname, software, or CVE ID…"
            value={search}
            onChange={(e) => onSearchChange(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter') {
                onApplyFilter(search, severity);
              }
            }}
          />
        </div>
        <select
          className={styles.select}
          aria-label="Filter analyses by severity"
          value={severity}
          onChange={(e) => {
            const next = e.target.value;
            onSeverityChange(next);
            onApplyFilter(search, next);
          }}
        >
          {['All severities', 'Critical', 'High', 'Medium', 'Low'].map((sev) => (
            <option key={sev} value={sev}>
              {sev}
            </option>
          ))}
        </select>
        <button
          type="button"
          className={styles.button}
          onClick={() => onApplyFilter(search, severity)}
        >
          Search
        </button>
      </div>

      {loading ? (
        <div className={styles.emptyState}>
          <p>Loading recent analyses…</p>
        </div>
      ) : !analyses.length ? (
        <div className={styles.emptyState}>
          <FileJsonIcon size={24} />
          <p>No ingested log analyses found yet.</p>
        </div>
      ) : (
        analyses.map((item) => (
          <div className={styles.historyRow} key={item._id}>
            <FileJsonIcon size={19} />
            <button
              type="button"
              className={styles.historyMainBtn}
              onClick={() => onSelectReport(item)}
            >
              <strong>{item.fileName}</strong>
              <small>
                {new Date(item.createdAt).toLocaleString()} · {item.assetsCount} assets
                {item.riskScore !== null ? ` · Risk ${item.riskScore}/100` : ''}
              </small>
            </button>
            <span className={styles.historyMeta}>
              {item.findings?.length ?? 0} potential matches
            </span>
            <SeverityBadge
              severity={
                item.severityCounts?.Critical
                  ? 'Critical'
                  : item.severityCounts?.High
                  ? 'High'
                  : item.severityCounts?.Medium
                  ? 'Medium'
                  : 'Low'
              }
            />
            <button
              type="button"
              className={styles.iconBtn}
              aria-label={`Delete analysis ${item.fileName}`}
              onClick={() => onDeleteReport(item._id)}
            >
              <TrashIcon size={15} />
            </button>
          </div>
        ))
      )}
    </section>
  );
}
