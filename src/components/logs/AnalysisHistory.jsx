import styles from './LogIngestion.module.css';
import SeverityBadge from './SeverityBadge.jsx';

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
    <section className={styles.card}>
      <div className={styles.cardHeader}>
        <div>
          <h2>Saved Analyses</h2>
          <p className={styles.muted}>Previously uploaded reports stored in MongoDB.</p>
        </div>
      </div>

      <div className={styles.filterGroup} style={{marginBottom: '1rem'}}>
        <input
          type='text'
          className={styles.input}
          placeholder='Search by file, device, software, or CVE ID...'
          value={search}
          onChange={(e) => onSearchChange(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === 'Enter') {
              onApplyFilter(search, severity);
            }
          }}
        />
        <select
          className={styles.select}
          aria-label='Filter analyses by severity'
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
          type='button'
          className='button primary'
          onClick={() => onApplyFilter(search, severity)}
        >
          Search
        </button>
      </div>

      {loading ? (
        <p className={styles.muted}>Loading saved analyses...</p>
      ) : !analyses.length ? (
        <p className={styles.muted}>No saved analyses yet.</p>
      ) : (
        <div className={styles.tableWrap}>
          <table className={styles.table}>
            <thead>
              <tr>
                <th>File</th>
                <th>Devices</th>
                <th>Matches</th>
                <th>Max Severity</th>
                <th>Risk Score</th>
                <th>Uploaded</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {analyses.map((item) => {
                const maxSeverity = item.severityCounts?.Critical
                  ? 'Critical'
                  : item.severityCounts?.High
                  ? 'High'
                  : item.severityCounts?.Medium
                  ? 'Medium'
                  : 'Low';
                return (
                  <tr key={item._id}>
                    <td>
                      <strong>{item.fileName}</strong>
                    </td>
                    <td>{item.assetsCount}</td>
                    <td>{item.findings?.length ?? 0}</td>
                    <td>
                      <SeverityBadge severity={maxSeverity} />
                    </td>
                    <td>{item.riskScore === null ? 'N/A' : `${item.riskScore} / 100`}</td>
                    <td>{new Date(item.createdAt).toLocaleString()}</td>
                    <td>
                      <div className={styles.actionGroup}>
                        <button
                          type='button'
                          className={styles.smallBtn}
                          onClick={() => onSelectReport(item)}
                        >
                          View
                        </button>
                        <button
                          type='button'
                          className={`${styles.smallBtn} ${styles.dangerBtn}`}
                          onClick={() => onDeleteReport(item._id)}
                        >
                          Delete
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
