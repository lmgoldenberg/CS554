import styles from './LogIngestion.module.css';

//pulled this out into its own component so anyone doing the CVE table or watchlist can reuse the same severity badges
export default function SeverityBadge({severity}) {
  const label = severity || 'Unknown';
  return (
    <span className={styles.badge} data-severity={label}>
      <span className={styles.badgeDot} />
      {label}
    </span>
  );
}
