import styles from './LogIngestion.module.css';

const TOKEN_RE = /(\[\[MATCH\]\][\s\S]*?\[\[\/MATCH\]\])/g;

function escapeRegExp(str) {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/**
 * Safely renders OpenSearch `[[MATCH]]...[[/MATCH]]` snippets or plain-text substring matches as `<mark>` elements.
 */
export default function HighlightText({ text, query = '' }) {
  if (text === null || text === undefined) return null;
  const raw = String(text);
  if (!raw) return null;

  if (raw.includes('[[MATCH]]')) {
    const parts = raw.split(TOKEN_RE);
    return (
      <>
        {parts.map((part, idx) => {
          if (part.startsWith('[[MATCH]]') && part.endsWith('[[/MATCH]]')) {
            return (
              <mark key={idx} className={styles.highlightMark}>
                {part.slice(9, -10)}
              </mark>
            );
          }
          return <span key={idx}>{part}</span>;
        })}
      </>
    );
  }

  const trimmedQuery = typeof query === 'string' ? query.trim() : '';
  if (!trimmedQuery) return <>{raw}</>;

  const matchRe = new RegExp(`(${escapeRegExp(trimmedQuery)})`, 'gi');
  const parts = raw.split(matchRe);
  if (parts.length === 1) return <>{raw}</>;

  return (
    <>
      {parts.map((part, idx) =>
        idx % 2 === 1 ? (
          <mark key={idx} className={styles.highlightMark}>
            {part}
          </mark>
        ) : (
          <span key={idx}>{part}</span>
        )
      )}
    </>
  );
}
