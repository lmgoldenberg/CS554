'use client';

import {useContext, useEffect, useRef, useState} from 'react';
import Link from 'next/link';
import {AuthContext} from '@/context/AuthContext';
import {searchCves, syncCvesToOpenSearch} from '@/lib/cvesApi';
import styles from '@/components/logs/LogIngestion.module.css';
import postStyles from '@/components/posts/posts.module.css';
import SeverityBadge from '@/components/logs/SeverityBadge.jsx';
import HighlightText from '@/components/logs/HighlightText.jsx';
import OpenSearchStatusPill from '@/components/logs/OpenSearchStatusPill.jsx';

const SEVERITY_OPTIONS = [
  {value: 'ALL', label: 'All'},
  {value: 'CRITICAL', label: 'Critical'},
  {value: 'HIGH', label: 'High'},
  {value: 'MEDIUM', label: 'Medium'},
  {value: 'LOW', label: 'Low'}
];

function formatDisplaySeverity(raw) {
  const clean = String(raw || '').trim().toLowerCase();
  if (!clean || clean === 'unknown') return 'Unknown';
  return clean.charAt(0).toUpperCase() + clean.slice(1);
}

function readInitialCveUrlFilters() {
  if (typeof window === 'undefined') {
    return {search: '', severity: 'ALL', kevOnly: false, minScore: '', sort: '', page: 1};
  }
  const params = new URLSearchParams(window.location.search);
  const pageNum = Number(params.get('page') || 1);
  return {
    search: params.get('q') || '',
    severity: params.get('severity') || 'ALL',
    kevOnly: params.get('kev') === 'true',
    minScore: params.get('minScore') || '',
    sort: params.get('sort') || '',
    page: Number.isFinite(pageNum) && pageNum >= 1 ? Math.floor(pageNum) : 1
  };
}

function syncCveUrlFilters({search, severity, kevOnly, minScore, sort, page}) {
  if (typeof window === 'undefined') return;
  const params = new URLSearchParams();
  if (search && search.trim()) params.set('q', search.trim());
  if (severity && severity !== 'ALL') params.set('severity', severity);
  if (kevOnly) params.set('kev', 'true');
  if (minScore !== '' && Number(minScore) > 0) params.set('minScore', String(minScore));
  if (sort) params.set('sort', sort);
  if (page > 1) params.set('page', String(page));
  const qs = params.toString();
  const nextUrl = qs ? `${window.location.pathname}?${qs}` : window.location.pathname;
  window.history.replaceState(null, '', nextUrl);
}

export default function CveExplorer() {
  const [search, setSearch] = useState('');
  const [severity, setSeverity] = useState('ALL');
  const [kevOnly, setKevOnly] = useState(false);
  const [minScore, setMinScore] = useState('');
  const [sort, setSort] = useState('');
  const [page, setPage] = useState(1);

  const [posts, setPosts] = useState([]);
  const [total, setTotal] = useState(0);
  const [limit, setLimit] = useState(18);
  const [facets, setFacets] = useState({severity: {}, kevCount: 0});
  const [backend, setBackend] = useState('mongodb');
  const [openSearchStatus, setOpenSearchStatus] = useState(null);
  const [loading, setLoading] = useState(true);
  const [hasLoadedOnce, setHasLoadedOnce] = useState(false);
  const {isAdmin} = useContext(AuthContext);
  const [syncing, setSyncing] = useState(false);
  const [statusMessage, setStatusMessage] = useState('');
  const [error, setError] = useState('');

  const lastDebouncedSearchRef = useRef('');
  const abortRef = useRef(null);

  async function runSearch(
    nextSearch = search,
    nextSeverity = severity,
    nextKevOnly = kevOnly,
    nextMinScore = minScore,
    nextSort = sort,
    nextPage = page,
    {updateUrl = true} = {}
  ) {
    if (abortRef.current) {
      abortRef.current.abort();
    }
    const controller = new AbortController();
    abortRef.current = controller;

    if (updateUrl) {
      syncCveUrlFilters({
        search: nextSearch,
        severity: nextSeverity,
        kevOnly: nextKevOnly,
        minScore: nextMinScore,
        sort: nextSort,
        page: nextPage
      });
    }

    setLoading(true);
    setError('');
    try {
      const data = await searchCves({
        search: nextSearch,
        severity: nextSeverity,
        kevOnly: nextKevOnly,
        minScore: nextMinScore,
        sort: nextSort,
        page: nextPage,
        limit: 18,
        signal: controller.signal
      });
      setPosts(data.posts || []);
      setTotal(data.total || 0);
      setPage(data.page || nextPage);
      setLimit(data.limit || 18);
      setFacets(data.facets || {severity: {}, kevCount: 0});
      setBackend(data.backend || 'mongodb');
      if (data.openSearchStatus) {
        setOpenSearchStatus(data.openSearchStatus);
      }
      setHasLoadedOnce(true);
    } catch (e) {
      if (e?.name === 'AbortError') return;
      setError(e.message || 'Failed to load CVEs.');
    } finally {
      if (abortRef.current === controller) {
        setLoading(false);
      }
    }
  }

  useEffect(() => {
    const initial = readInitialCveUrlFilters();
    lastDebouncedSearchRef.current = initial.search;
    setSearch(initial.search);
    setSeverity(initial.severity);
    setKevOnly(initial.kevOnly);
    setMinScore(initial.minScore);
    setSort(initial.sort);
    setPage(initial.page);
    runSearch(
      initial.search,
      initial.severity,
      initial.kevOnly,
      initial.minScore,
      initial.sort,
      initial.page,
      {updateUrl: false}
    );
    return () => {
      if (abortRef.current) {
        abortRef.current.abort();
      }
    };
  }, []);

  useEffect(() => {
    if (search === lastDebouncedSearchRef.current) return;
    const timer = setTimeout(() => {
      lastDebouncedSearchRef.current = search;
      runSearch(search, severity, kevOnly, minScore, sort, 1);
    }, 250);
    return () => clearTimeout(timer);
  }, [search]);

  async function handleSync() {
    setSyncing(true);
    setError('');
    setStatusMessage('');
    try {
      const {result, status} = await syncCvesToOpenSearch();
      if (status) setOpenSearchStatus(status);
      setStatusMessage(`Synced ${result.indexed.toLocaleString()} CVE(s) to OpenSearch.`);
      await runSearch(search, severity, kevOnly, minScore, sort, 1);
    } catch (e) {
      setError(e.message || 'Failed to sync CVEs to OpenSearch.');
    } finally {
      setSyncing(false);
    }
  }

  function resetAllFilters() {
    lastDebouncedSearchRef.current = '';
    setSearch('');
    setSeverity('ALL');
    setKevOnly(false);
    setMinScore('');
    setSort('');
    runSearch('', 'ALL', false, '', '', 1);
  }

  const hasFilters = Boolean(search || severity !== 'ALL' || kevOnly || minScore || sort);
  const totalPages = Math.max(1, Math.ceil(total / limit));

  return (
    <main>
      <div className={styles.wrapper}>
        <div className={styles.pageHeader}>
          <div>
            <h1>CVE Tracker</h1>
            <p className={styles.subtitle}>
              Search known vulnerabilities by CVE ID, software, or description.
            </p>
          </div>
          <Link className='button primary' href='/logs'>
            Open Log Ingestion
          </Link>
        </div>

        {statusMessage && (
          <div className={styles.statusBanner} role='status'>
            <span>{statusMessage}</span>
            <button type='button' className={styles.smallBtn} onClick={() => setStatusMessage('')}>
              Dismiss
            </button>
          </div>
        )}

        {error && (
          <div className='error' role='alert' style={{maxWidth: '100%', marginBottom: '1rem'}}>
            <span>{error}</span>
          </div>
        )}

        <section className={styles.card}>
          <div className={styles.cardHeader}>
            <div>
              <h2>CVE Knowledge Base ({total.toLocaleString()})</h2>
            </div>
            <OpenSearchStatusPill
              status={openSearchStatus}
              backend={backend}
              syncing={syncing}
              onSync={isAdmin ? handleSync : undefined}
              countLabel='CVEs'
            />
          </div>

          <div className={styles.searchWrap}>
            <input
              type='text'
              className={styles.searchInput}
              aria-label='Search CVEs'
              placeholder='Search CVE ID, product (e.g. OpenSSH, Redis), or keyword…'
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter') {
                  lastDebouncedSearchRef.current = search;
                  runSearch(search, severity, kevOnly, minScore, sort, 1);
                }
              }}
            />
            {search && (
              <button
                type='button'
                className={styles.searchClearBtn}
                aria-label='Clear search'
                onClick={() => {
                  lastDebouncedSearchRef.current = '';
                  setSearch('');
                  runSearch('', severity, kevOnly, minScore, sort, 1);
                }}
              >
                &times;
              </button>
            )}
          </div>

          <div className={styles.filterBar}>
            <div className={styles.pillGroup} role='group' aria-label='Filter CVEs by severity'>
              {SEVERITY_OPTIONS.map((opt) => {
                const active = severity === opt.value;
                const count = opt.value !== 'ALL' ? facets.severity?.[opt.value] : null;
                return (
                  <button
                    key={opt.value}
                    type='button'
                    className={`${styles.pillBtn} ${active ? styles.pillBtnActive : ''}`}
                    aria-pressed={active}
                    onClick={() => {
                      const next = active && opt.value !== 'ALL' ? 'ALL' : opt.value;
                      setSeverity(next);
                      runSearch(search, next, kevOnly, minScore, sort, 1);
                    }}
                  >
                    {opt.label}
                    {count ? ` (${count.toLocaleString()})` : ''}
                  </button>
                );
              })}
              <button
                type='button'
                className={`${styles.pillBtn} ${kevOnly ? styles.pillBtnActive : ''}`}
                aria-pressed={kevOnly}
                onClick={() => {
                  const next = !kevOnly;
                  setKevOnly(next);
                  runSearch(search, severity, next, minScore, sort, 1);
                }}
              >
                KEV{facets.kevCount ? ` (${facets.kevCount.toLocaleString()})` : ''}
              </button>
            </div>

            <div className={styles.filterRight}>
              <select
                className={styles.select}
                aria-label='Minimum CVSS score'
                value={minScore}
                onChange={(e) => {
                  const next = e.target.value;
                  setMinScore(next);
                  runSearch(search, severity, kevOnly, next, sort, 1);
                }}
              >
                <option value=''>CVSS: Any</option>
                <option value='9'>CVSS: 9.0+</option>
                <option value='7'>CVSS: 7.0+</option>
                <option value='4'>CVSS: 4.0+</option>
              </select>
              <select
                className={styles.select}
                aria-label='Sort CVEs'
                value={sort}
                onChange={(e) => {
                  const next = e.target.value;
                  setSort(next);
                  runSearch(search, severity, kevOnly, minScore, next, 1);
                }}
              >
                <option value=''>Sort: Auto</option>
                <option value='score'>Sort: KEV &amp; Score</option>
                <option value='newest'>Sort: Newest</option>
                <option value='relevance'>Sort: Relevance</option>
              </select>
              {hasFilters && (
                <button type='button' className={styles.linkBtn} onClick={resetAllFilters}>
                  Reset
                </button>
              )}
            </div>
          </div>

          {!hasLoadedOnce && loading ? (
            <p className={styles.muted}>Searching CVE records...</p>
          ) : !posts.length ? (
            <p className={styles.muted}>
              No CVE posts found yet. Run a log inventory scan on{' '}
              <Link href='/logs'>Log Ingestion</Link> to auto-cache matching NVD CVEs, or adjust your filters.
            </p>
          ) : (
            <div className={loading ? styles.resultsUpdating : undefined} aria-busy={loading}>
              <div className={styles.cveGrid}>
                {posts.map((post) => {
                  const cve = post.cve || {};
                  const displaySeverity = formatDisplaySeverity(cve.severity);
                  const score = Number.isFinite(Number(cve.cvss_score))
                    ? Number(cve.cvss_score).toFixed(1)
                    : 'N/A';

                  return (
                    <article key={post._id} className={styles.cveCard}>
                      <div className={styles.cveCardHead}>
                          <Link href={`/posts/${post._id}`} className={`${styles.mono} ${postStyles.link}`}><strong>{cve.cve_id || post.title}</strong></Link>                        <div className={styles.actionGroup}>
                          {cve.known_exploited && <span className={styles.kevPill}>CISA KEV</span>}
                          <SeverityBadge severity={displaySeverity} />
                          <span className={styles.badge}>CVSS {score}</span>
                        </div>
                      </div>

                      {Array.isArray(post.matchedHighlights) && post.matchedHighlights.length > 0 ? (
                        <div className={styles.highlightList} style={{marginTop: 0}}>
                          {post.matchedHighlights.map((hl, idx) => (
                            <p key={`${hl.field}-${idx}`} style={{margin: 0}}>
                              <strong>{hl.label}:</strong> <HighlightText text={hl.snippet} />
                            </p>
                          ))}
                        </div>
                      ) : (
                        <p className={styles.muted} style={{margin: 0}}>
                          {String(cve.description || 'No description available.').slice(0, 220)}
                          {String(cve.description || '').length > 220 ? '…' : ''}
                        </p>
                      )}

                      {cve.mitigation && (
                        <p className={styles.muted} style={{margin: 0}}>
                          <strong>Mitigation:</strong> {cve.mitigation}
                        </p>
                      )}
                    </article>
                  );
                })}
              </div>

              {totalPages > 1 && (
                <div className={styles.paginationRow}>
                  <span>
                    Page {page} of {totalPages.toLocaleString()} ({total.toLocaleString()} total CVEs)
                  </span>
                  <div className={styles.actionGroup}>
                    <button
                      type='button'
                      className={styles.smallBtn}
                      disabled={page <= 1}
                      onClick={() => runSearch(search, severity, kevOnly, minScore, sort, page - 1)}
                    >
                      Previous
                    </button>
                    <button
                      type='button'
                      className={styles.smallBtn}
                      disabled={page >= totalPages}
                      onClick={() => runSearch(search, severity, kevOnly, minScore, sort, page + 1)}
                    >
                      Next
                    </button>
                  </div>
                </div>
              )}
            </div>
          )}
        </section>
      </div>
    </main>
  );
}
