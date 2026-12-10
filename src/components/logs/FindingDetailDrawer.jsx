import styles from './LogIngestion.module.css';
import SeverityBadge from './SeverityBadge.jsx';

function safeCveHref(baseUrl, cveId) {
  if (typeof cveId !== 'string' || !/^CVE-\d{4}-\d+$/i.test(cveId)) {
    return '#';
  }
  return `${baseUrl}${encodeURIComponent(cveId)}`;
}

//inline details box rendered below the results table when a user clicks "Details" on a matched CVE
export default function FindingDetailDrawer({finding, onClose}) {
  if (!finding) return null;

  return (
    <div className={styles.detailPanel} role='region' aria-label='CVE finding details'>
      <div className={styles.detailHead}>
        <div>
          <span className={styles.mono}>{finding.cveId}</span>{' '}
          <SeverityBadge severity={finding.severity} />
          <h3>{finding.title}</h3>
        </div>
        <button type='button' className={styles.smallBtn} onClick={onClose}>
          Close
        </button>
      </div>

      <p>
        <strong>Host:</strong> {finding.hostname} ({finding.os}) | <strong>Software:</strong>{' '}
        {finding.software} {finding.version} | <strong>CVSS:</strong>{' '}
        {Number(finding.score || 0).toFixed(1)} / 10
        {finding.kev ? ' | Known Exploited (CISA KEV)' : ''}
      </p>

      {finding.description && (
        <p>
          <strong>Description:</strong> {finding.description}
        </p>
      )}

      {finding.mitigation && (
        <p>
          <strong>Recommended remediation:</strong> {finding.mitigation}
        </p>
      )}

      {/* once we have a CVE detail/comments page (like /cves/${finding.cveId}), we can link finding.postId right here */}
      <div className={styles.linkRow}>
        {finding.kev && (
          <a
            href='https://www.cisa.gov/known-exploited-vulnerabilities-catalog'
            target='_blank'
            rel='noreferrer'
          >
            CISA KEV Catalog
          </a>
        )}
        <a
          href={safeCveHref('https://nvd.nist.gov/vuln/detail/', finding.cveId)}
          target='_blank'
          rel='noreferrer'
        >
          NVD Advisory ({finding.cveId})
        </a>
        <a
          href={safeCveHref('https://www.cve.org/CVERecord?id=', finding.cveId)}
          target='_blank'
          rel='noreferrer'
        >
          Official CVE Record
        </a>
      </div>
    </div>
  );
}
