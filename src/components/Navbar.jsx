import Link from 'next/link';
import styles from './Navbar.module.css';
import { ShieldIcon } from './logs/Icons.jsx';


const NAV_LINKS = [
  { href: '/', label: 'Home' },
  { href: '/logs', label: 'Log Ingestion' }
];

export default function Navbar({ currentPage = 'Home' }) {
  return (
    <header className={styles.topbar}>
      <div className={styles.brandRow}>
        <Link href="/" className={styles.brandLink}>
          <span className={styles.brandBadge}>
            <ShieldIcon size={17} />
          </span>
          <span>CVE Tracker</span>
        </Link>
        {currentPage && (
          <>
            <span className={styles.crumbSep}>/</span>
            <span className={styles.crumbCurrent}>{currentPage}</span>
          </>
        )}
      </div>

      <nav className={styles.navLinks} aria-label="Main navigation">
        {NAV_LINKS.map((item) => (
          <Link
            key={item.href}
            href={item.href}
            className={`${styles.navButton} ${currentPage === item.label ? styles.navButtonActive : ''
              }`}
          >
            {item.label}
          </Link>
        ))}
      </nav>
    </header>
  );
}
