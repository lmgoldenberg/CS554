import styles from './LogIngestion.module.css';

export default function OpenSearchStatusPill({
  status,
  backend = 'mongodb',
  syncing = false,
  onSync,
  countLabel = 'indexed'
}) {
  const connected = Boolean(status?.connected);
  const configured = Boolean(status?.configured);

  let label = 'MongoDB';
  let dotClass = styles.statusDot;

  if (connected) {
    const countText = Number.isFinite(status?.documentCount)
      ? ` · ${status.documentCount.toLocaleString()} ${countLabel}`
      : '';
    label = `${backend === 'opensearch' ? 'OpenSearch' : 'MongoDB'}${countText}`;
    dotClass = `${styles.statusDot} ${styles.statusDotConnected}`;
  } else if (configured) {
    label = 'MongoDB fallback';
    dotClass = `${styles.statusDot} ${styles.statusDotError}`;
  }

  return (
    <span className={styles.statusPill} title={connected ? `Index: ${status.index}` : undefined}>
      <span className={dotClass} aria-hidden='true' />
      <span>{label}</span>
      {connected && onSync && (
        <button
          type='button'
          className={styles.linkBtn}
          disabled={syncing}
          onClick={onSync}
        >
          {syncing ? 'Syncing…' : 'Sync'}
        </button>
      )}
    </span>
  );
}
