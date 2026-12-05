import styles from './LogIngestion.module.css';
import SeverityBadge from './SeverityBadge.jsx';
import {ArrowUpRightIcon, CloseIcon} from './Icons.jsx';

function safeCveHref(baseUrl, cveId) {
  if (typeof cveId !== 'string' || !/^CVE-\d{4}-\d+$/i.test(cveId)) {
    return '#';
  }
  return `${baseUrl}${encodeURIComponent(cveId)}`;
}

export default function FindingDetailDrawer({finding, onClose}) {
  if (!finding) return null;

  return (
    <div className={styles.overlay} onClick={onClose}>
      <div
        className={styles.drawer}
        role="dialog"
        aria-modal="true"
        aria-labelledby="finding-drawer-title"
        onClick={(e) => e.stopPropagation()}
      >
        <div className={styles.drawerTop}>
          <span className={styles.eyebrow}>FINDING DETAILS</span>
          <button
            type="button"
            className={styles.iconBtn}
            aria-label="Close finding details"
            onClick={onClose}
          >
            <CloseIcon size={18} />
          </button>
        </div>

        <div className={styles.drawerHeading}>
          <span className={styles.mono}>{finding.cveId}</span>
          <h2 id="finding-drawer-title">{finding.title}</h2>
          <SeverityBadge severity={finding.severity} />
        </div>

        <div className={styles.drawerStats}>
          <div>
            <span>CVSS score</span>
            <strong>{Number(finding.score || 0).toFixed(1)} / 10</strong>
          </div>
          <div>
            <span>Asset</span>
            <strong>{finding.hostname}</strong>
          </div>
          <div>
            <span>Detected software</span>
            <strong>
              {finding.software} {finding.version}
            </strong>
          </div>
        </div>

        {finding.description && (
          <div className={styles.drawerSection}>
            <h3>What you need to know</h3>
            <p>{finding.description}</p>
          </div>
        )}

        {finding.mitigation && (
          <div className={styles.drawerSection}>
            <h3>Recommended remediation</h3>
            <p>{finding.mitigation}</p>
          </div>
        )}

        {/* once we have a CVE detail/comments page (like /cves/${finding.cveId}), we can link finding.postId right here */}
        <div className={styles.drawerSection}>
          <h3>Advisory references</h3>
          <a
            className={styles.advisoryLink}
            href={safeCveHref('https://nvd.nist.gov/vuln/detail/', finding.cveId)}
            target="_blank"
            rel="noreferrer"
          >
            <span>National Vulnerability Database ({finding.cveId})</span>
            <ArrowUpRightIcon size={14} />
          </a>
          <a
            className={styles.advisoryLink}
            href={safeCveHref('https://www.cve.org/CVERecord?id=', finding.cveId)}
            target="_blank"
            rel="noreferrer"
          >
            <span>Official CVE Record</span>
            <ArrowUpRightIcon size={14} />
          </a>
        </div>
      </div>
    </div>
  );
}
