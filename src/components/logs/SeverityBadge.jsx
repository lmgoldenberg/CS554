import styles from './LogIngestion.module.css';

//reusable severity pill so teammates can use the same styling on CVE browse/watchlist pages
export default function SeverityBadge({severity, count}) {
  const label = severity || 'Unknown';
  return (
    <span className={styles.badge} data-severity={label}>
      {count !== undefined ? `${count} ${label}` : label}
    </span>
  );
}
