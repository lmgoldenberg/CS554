
import SeverityBadge from '@/components/logs/SeverityBadge';
import styles from '@/components/logs/LogIngestion.module.css';

//severity is saved as 'CRITICAL', the badge expects 'Critical'
function formatSeverity(severity){
  const clean = String(severity || '').toLowerCase()
  if(!clean || clean === 'unknown') return 'Unknown'
  return clean[0].toUpperCase() + clean.slice(1)
}

export default function CveBadges({cve}){
  return (
    <>
      {cve.known_exploited && <span className={styles.kevPill}>CISA KEV</span>}
      <SeverityBadge severity={formatSeverity(cve.severity)} />
      <span className={styles.badge}>{typeof cve.cvss_score === 'number' ? `CVSS ${cve.cvss_score.toFixed(1)}` : 'Not scored'}</span>
    </>
  )
}