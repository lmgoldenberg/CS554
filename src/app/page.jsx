import Link from 'next/link';

export default function Home() {
  return (
    <main>
      <h1>CVE Tracker</h1>
      <p>
        <Link href="/logs">Open Log Ingestion &amp; Analysis</Link>
      </p>
    </main>
  );
}
