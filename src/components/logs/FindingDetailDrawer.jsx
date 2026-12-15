import {useEffect} from 'react';
import styles from './LogIngestion.module.css';
import SeverityBadge from './SeverityBadge.jsx';

function safeCveHref(baseUrl, cveId) {
  if (typeof cveId !== 'string' || !/^CVE-\d{4}-\d+$/i.test(cveId)) {
    return '#';
  }
  return `${baseUrl}${encodeURIComponent(cveId)}`;
}

//centered popup modal when a user clicks "Details" on any CVE row or priority chip
export default function FindingDetailDrawer({finding, onClose}) {
  useEffect(() => {
    if (!finding) return;
    const prevOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';

    function onKeyDown(e) {
      if (e.key === 'Escape') {
        onClose();
      }
    }
    window.addEventListener('keydown', onKeyDown);
    return () => {
      document.body.style.overflow = prevOverflow;
      window.removeEventListener('keydown', onKeyDown);
    };
  }, [finding, onClose]);

  if (!finding) return null;

  return (
    <div className={styles.modalBackdrop} onClick={onClose}>
      <div
        className={styles.modalCard}
        role='dialog'
        aria-modal='true'
        aria-labelledby='finding-modal-title'
        onClick={(e) => e.stopPropagation()}
      >
        <div className={styles.detailHead}>
          <div>
            <span className={styles.mono}>{finding.cveId}</span>{' '}
            <SeverityBadge severity={finding.severity} />
            <h3 id='finding-modal-title'>{finding.title}</h3>
          </div>
          <button type='button' className={styles.smallBtn} onClick={onClose}>
            Close
          </button>
        </div>

        <div className={styles.modalMetaGrid}>
          <div>
            <span>Host</span>
            <strong>
              {finding.hostname} ({finding.os})
            </strong>
          </div>
          <div>
            <span>Software</span>
            <strong>
              {finding.software} {finding.version}
            </strong>
          </div>
          <div>
            <span>CVSS Score</span>
            <strong>
              {Number(finding.score || 0).toFixed(1)} / 10
              {finding.kev ? ' (CISA KEV)' : ''}
            </strong>
          </div>
        </div>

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
    </div>
  );
}
