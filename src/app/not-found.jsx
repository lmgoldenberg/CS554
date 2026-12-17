import Link from 'next/link';
import styles from '@/components/logs/LogIngestion.module.css';

export const metadata = {title: 'Page not found | CVE Tracker'}

export default function NotFound(){
  return (
    <main>
      <div className={styles.wrapper}>
        <h1>Page not found</h1>
        <p className={styles.subtitle}>There is nothing at this address. <Link href='/'>Back to CVE search</Link></p>
      </div>
    </main>
  )
}