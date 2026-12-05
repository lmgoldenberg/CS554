import Link from 'next/link';
import Navbar from '@/components/Navbar.jsx';

export default function Home() {
  return (
    <div style={{minHeight: '100vh', background: '#f7f9f8', color: '#253c34', fontFamily: 'system-ui, sans-serif'}}>
      <Navbar currentPage="Home" />
      <main style={{maxWidth: 1260, margin: '0 auto', padding: '2rem 28px'}}>
        <h1 style={{marginTop: 0}}>CVE Tracker</h1>
        <p style={{color: '#586b5f'}}>
          CS554 Vulnerability &amp; SIEM Log Ingestion workspace.
        </p>
        <p>
          <Link href="/logs" style={{color: '#24755b', fontWeight: 600}}>
            Open SIEM Log Ingestion &amp; Analysis
          </Link>
        </p>
      </main>
    </div>
  );
}
