import {useEffect, useRef, useState} from 'react';
import styles from './LogIngestion.module.css';
import SeverityBadge from './SeverityBadge.jsx';
import HighlightText from './HighlightText.jsx';
import OpenSearchStatusPill from './OpenSearchStatusPill.jsx';

const SEVERITY_PILLS = ['All severities', 'Critical', 'High', 'Medium', 'Low'];

export default function AnalysisHistory({
  analyses,
  total = 0,
  page = 1,
  limit = 20,
  loading,
  search,
  severity,
  kevOnly = false,
  sort = '',
  searchBackend = 'mongodb',
  openSearchStatus = null,
  syncingOpenSearch = false,
  onSyncOpenSearch,
  onSearchChange,
  onSeverityChange,
  onKevOnlyChange,
  onSortChange,
  onApplyFilter,
  onPageChange,
  onSelectReport,
  onDeleteReport,
  onGoUpload
}) {
  const [hasLoadedOnce, setHasLoadedOnce] = useState(false);
  const lastDebouncedSearchRef = useRef(search);

  useEffect(() => {
    if (!loading) {
      setHasLoadedOnce(true);
    }
  }, [loading]);

  // Debounced live search-as-you-type when search input changes
  useEffect(() => {
    if (search === lastDebouncedSearchRef.current) return;
    const timer = setTimeout(() => {
      lastDebouncedSearchRef.current = search;
      onApplyFilter(search, severity, kevOnly, sort, 1);
    }, 250);
    return () => clearTimeout(timer);
  }, [search]);

  const totalCount = Math.max(total, analyses.length);
  const totalPages = Math.max(1, Math.ceil(totalCount / limit));
  const rangeStart = totalCount === 0 ? 0 : (page - 1) * limit + 1;
  const rangeEnd = Math.min(totalCount, (page - 1) * limit + analyses.length);
  const hasFilters = Boolean(search || severity !== 'All severities' || kevOnly || sort);

  function resetAllFilters() {
    lastDebouncedSearchRef.current = '';
    onSearchChange('');
    onSeverityChange('All severities');
    if (onKevOnlyChange) onKevOnlyChange(false);
    if (onSortChange) onSortChange('');
    onApplyFilter('', 'All severities', false, '', 1);
  }

  return (
    <section className={styles.card}>
      <div className={styles.cardHeader}>
        <div>
          <h2>Saved Logs ({totalCount})</h2>
        </div>
        <OpenSearchStatusPill
          status={openSearchStatus}
          backend={searchBackend}
          syncing={syncingOpenSearch}
          onSync={onSyncOpenSearch}
          countLabel='indexed'
        />
      </div>

      <div className={styles.searchWrap}>
        <input
          type='text'
          className={styles.searchInput}
          aria-label='Search saved logs'
          placeholder='Search by file, device, OS, software, CVE ID, or mitigation…'
          value={search}
          onChange={(e) => onSearchChange(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === 'Enter') {
              lastDebouncedSearchRef.current = search;
              onApplyFilter(search, severity, kevOnly, sort, 1);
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
              onSearchChange('');
              onApplyFilter('', severity, kevOnly, sort, 1);
            }}
          >
            &times;
          </button>
        )}
      </div>

      <div className={styles.filterBar}>
        <div className={styles.pillGroup} role='group' aria-label='Filter logs by severity'>
          {SEVERITY_PILLS.map((sev) => {
            const active = severity === sev;
            const label = sev === 'All severities' ? 'All' : sev;
            return (
              <button
                key={sev}
                type='button'
                className={`${styles.pillBtn} ${active ? styles.pillBtnActive : ''}`}
                aria-pressed={active}
                onClick={() => {
                  const next = active && sev !== 'All severities' ? 'All severities' : sev;
                  onSeverityChange(next);
                  onApplyFilter(search, next, kevOnly, sort, 1);
                }}
              >
                {label}
              </button>
            );
          })}
          {onKevOnlyChange && (
            <button
              type='button'
              className={`${styles.pillBtn} ${kevOnly ? styles.pillBtnActive : ''}`}
              aria-pressed={kevOnly}
              onClick={() => {
                const next = !kevOnly;
                onKevOnlyChange(next);
                onApplyFilter(search, severity, next, sort, 1);
              }}
            >
              KEV only
            </button>
          )}
        </div>

        <div className={styles.filterRight}>
          {onSortChange && (
            <select
              className={styles.select}
              aria-label='Sort analyses'
              value={sort}
              onChange={(e) => {
                const next = e.target.value;
                onSortChange(next);
                onApplyFilter(search, severity, kevOnly, next, 1);
              }}
            >
              <option value=''>Sort: Auto</option>
              <option value='newest'>Sort: Newest</option>
              <option value='risk'>Sort: Highest Risk</option>
              <option value='relevance'>Sort: Relevance</option>
            </select>
          )}
          {hasFilters && (
            <button type='button' className={styles.linkBtn} onClick={resetAllFilters}>
              Reset
            </button>
          )}
        </div>
      </div>

      {!hasLoadedOnce && loading ? (
        <p className={styles.muted}>Loading saved logs...</p>
      ) : !analyses.length ? (
        <div className={styles.muted}>
          {hasFilters ? (
            'No saved logs match your current search filters.'
          ) : (
            <span>
              No uploaded logs yet.{' '}
              {onGoUpload && (
                <button type='button' className={styles.smallBtn} onClick={onGoUpload}>
                  Upload your first JSON inventory
                </button>
              )}
            </span>
          )}
        </div>
      ) : (
        <div className={loading ? styles.resultsUpdating : undefined} aria-busy={loading}>
          <div className={styles.tableWrap}>
            <table className={styles.table}>
              <thead>
                <tr>
                  <th>Log File</th>
                  <th>Scope</th>
                  <th>Severities</th>
                  <th>Risk</th>
                  <th>Uploaded</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {analyses.map((item) => {
                  const counts = item.severityCounts || {};
                  const sevParts = [
                    {name: 'Critical', count: counts.Critical || 0},
                    {name: 'High', count: counts.High || 0},
                    {name: 'Medium', count: counts.Medium || 0},
                    {name: 'Low', count: counts.Low || 0}
                  ].filter((s) => s.count > 0);

                  const primaryHighlight = Array.isArray(item.matchedHighlights)
                    ? item.matchedHighlights[0]
                    : null;

                  return (
                    <tr
                      key={item._id}
                      className={styles.clickableRow}
                      onClick={() => onSelectReport(item)}
                    >
                      <td>
                        <strong>{item.fileName}</strong>
                        {primaryHighlight && (
                          <div className={styles.highlightSnippet}>
                            <strong>{primaryHighlight.label}:</strong>{' '}
                            <HighlightText text={primaryHighlight.snippet} />
                          </div>
                        )}
                      </td>
                      <td>
                        <div>{item.assetsCount} device{item.assetsCount === 1 ? '' : 's'}</div>
                        <div className={styles.muted} style={{marginTop: 0, fontSize: '0.78rem'}}>
                          {item.findings?.length ?? 0} CVE{item.findings?.length === 1 ? '' : 's'}
                        </div>
                      </td>
                      <td>
                        {sevParts.length > 0 ? (
                          <div className={styles.sevMiniRow}>
                            {sevParts.map((s) => (
                              <SeverityBadge key={s.name} severity={s.name} count={s.count} />
                            ))}
                          </div>
                        ) : (
                          <span className={styles.muted}>Clean</span>
                        )}
                      </td>
                      <td>{item.riskScore === null ? 'N/A' : `${item.riskScore} / 100`}</td>
                      <td>{new Date(item.createdAt).toLocaleDateString()}</td>
                      <td onClick={(e) => e.stopPropagation()}>
                        <div className={styles.actionGroup}>
                          <button
                            type='button'
                            className={styles.smallBtn}
                            onClick={() => onSelectReport(item)}
                          >
                            View
                          </button>
                          <button
                            type='button'
                            className={`${styles.smallBtn} ${styles.dangerBtn}`}
                            onClick={() => onDeleteReport(item._id)}
                          >
                            Delete
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>

          {totalPages > 1 && onPageChange && (
            <div className={styles.paginationRow}>
              <span>
                Showing {rangeStart}–{rangeEnd} of {totalCount}
              </span>
              <div className={styles.actionGroup}>
                <button
                  type='button'
                  className={styles.smallBtn}
                  disabled={page <= 1}
                  onClick={() => onPageChange(page - 1)}
                >
                  Previous
                </button>
                <span>
                  Page {page} of {totalPages}
                </span>
                <button
                  type='button'
                  className={styles.smallBtn}
                  disabled={page >= totalPages}
                  onClick={() => onPageChange(page + 1)}
                >
                  Next
                </button>
              </div>
            </div>
          )}
        </div>
      )}
    </section>
  );
}
