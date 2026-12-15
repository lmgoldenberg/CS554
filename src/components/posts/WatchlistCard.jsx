import Link from 'next/link';
import CveBadges from './CveBadges';
import styles from '@/components/logs/LogIngestion.module.css';
import postStyles from './posts.module.css';

export default function WatchlistCard({post, onRemove, disabled}){
  const {cve} = post

  return (
    <article className={styles.cveCard}>
      <div className={styles.cveCardHead}>
        <Link href={`/posts/${post._id}`} className={`${styles.mono} ${postStyles.link}`}><strong>{cve.cve_id}</strong></Link>
        <div className={styles.actionGroup}>
          <CveBadges cve={cve} />
        </div>
      </div>
      <p className={`${styles.muted} ${postStyles.summary}`}>{cve.description || 'No description available.'}</p>
      <div className={postStyles.cardAction}>
        <button
          type='button'
          className={`${styles.smallBtn} ${styles.dangerBtn}`}
          onClick={() => onRemove(post._id)}
          disabled={disabled}
          aria-label={`Remove ${cve.cve_id} from watchlist`}
        >
          Remove
        </button>
      </div>
    </article>
  )
}