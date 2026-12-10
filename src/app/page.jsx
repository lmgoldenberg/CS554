import Link from 'next/link';

export default function Home() {
  return (
    <main>
      <h1>CVE Tracker</h1>
      <p>
        <Link className='button primary' href='/logs'>
          Open Log Ingestion
        </Link>
      </p>
    </main>
  );
}
