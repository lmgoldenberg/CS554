import styles from './LogIngestion.module.css';

//reusable severity pill so teammates can use the same styling on CVE browse/watchlist pages
export default function SeverityBadge({severity}) {
  const label = severity || 'Unknown';
  return (
    <span className={styles.badge} data-severity={label}>
      {label}
    </span>
  );
}
