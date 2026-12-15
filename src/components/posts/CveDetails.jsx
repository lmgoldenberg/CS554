import SeverityBadge from '@/components/logs/SeverityBadge';
import styles from '@/components/logs/LogIngestion.module.css';
import postStyles from './posts.module.css';

//severity is saved as 'CRITICAL', the badge expects 'Critical'
function formatSeverity(severity){
  const clean = String(severity || '').toLowerCase()
  if(!clean || clean === 'unknown') return 'Unknown'
  return clean[0].toUpperCase() + clean.slice(1)
}

function productName({vendor, product, packageName}){
  const name = product && product !== 'n/a' ? product : packageName
  if(!name) return 'Product not named'
  //skip the vendor when the name already has it, like 'Red Hat' and 'Red Hat Enterprise Linux 9'
  if(!vendor || vendor === 'n/a' || name.toLowerCase().startsWith(vendor.toLowerCase())) return name
  return `${vendor} ${name}`
}

//turns an nvd version range into plain words, like 'before 2.15.0' or '2.0 through 2.4'
function describeVersion(v, defaultStatus){
  const noStart = !v.version || v.version === '0' || v.version === '*' || v.version === v.lessThan
  if(v.lessThan) return noStart ? `before ${v.lessThan}` : `${v.version} up to ${v.lessThan}`
  if(v.lessThanOrEqual) return v.lessThanOrEqual === '*' ? `${v.version} and later` : `${v.version} through ${v.lessThanOrEqual}`
  return defaultStatus === 'affected' ? `${v.version} and later unless patched` : v.version
}

//linux lists git commits next to its normal versions, those are skipped
function affectedVersions({versions = [], defaultStatus}){
  return versions
    .filter((v) => v.status === 'affected' && v.versionType !== 'git')
    .map((v) => describeVersion(v, defaultStatus))
}

//nvd can list one product many times, so group them by name and join their versions
function groupProducts(products){
  const groups = new Map()
  for(const product of products){
    const name = productName(product)
    groups.set(name, [...(groups.get(name) ?? []), ...affectedVersions(product)])
  }
  return [...groups]
}

function listVersions(versions){
  const unique = [...new Set(versions)]
  if(unique.length === 0) return 'Versions not listed'
  if(unique.length <= 5) return unique.join(', ')
  return `${unique.slice(0, 5).join(', ')} and ${unique.length - 5} more`
}

//references come from outside data, so only show normal web links
function isWebLink(url){
  try{
    const {protocol} = new URL(url)
    return protocol === 'http:' || protocol === 'https:'
  }catch{
    return false
  }
}

export default function CveDetails({cve, action}){
  const score = typeof cve.cvss_score === 'number' ? `CVSS ${cve.cvss_score.toFixed(1)}` : 'Not scored'
  const published = cve.published_date
    ? new Date(cve.published_date).toLocaleDateString(undefined, {year: 'numeric', month: 'long', day: 'numeric'})
    : 'Unknown date'
  const products = groupProducts(Array.isArray(cve.affected_products) ? cve.affected_products : [])
  //nvd often lists the same link twice, once per source
  const references = (Array.isArray(cve.references) ? cve.references : [])
    .filter((ref, i, all) => isWebLink(ref.url) && all.findIndex((other) => other.url === ref.url) === i)

  return (
    <>
      <div className={styles.pageHeader}>
        <div>
          <h1 className={styles.mono}>{cve.cve_id}</h1>
          <p className={styles.subtitle}>Published {published}</p>
          <div className={postStyles.headerBadges}>
            {cve.known_exploited && <span className={styles.kevPill}>CISA KEV</span>}
            <SeverityBadge severity={formatSeverity(cve.severity)} />
            <span className={styles.badge}>{score}</span>
          </div>
        </div>
        {action}
      </div>

      <section className={styles.card}>
        <div className={styles.cardHeader}>
          <h2>Description</h2>
        </div>
        <p className={postStyles.description}>{cve.description || 'No description available.'}</p>
      </section>

      {cve.mitigation && (
        <section className={styles.card}>
          <div className={styles.cardHeader}>
            <h2>Recommended action</h2>
          </div>
          <p className={postStyles.description}>{cve.mitigation}</p>
        </section>
      )}

      <section className={styles.card}>
        <div className={styles.cardHeader}>
          <h2>Affected products ({products.length})</h2>
        </div>
        {products.length === 0 ? (
          <p className={styles.muted}>No affected products listed for this CVE.</p>
        ) : (
          <ul className={postStyles.plainList}>
            {products.map(([name, versions]) => (
              <li key={name}>
                <strong>{name}</strong>
                <p className={styles.muted}>{listVersions(versions)}</p>
              </li>
            ))}
          </ul>
        )}
      </section>

      <section className={styles.card}>
        <div className={styles.cardHeader}>
          <div>
            <h2>References ({references.length})</h2>
            <p className={styles.muted}>
              Full record on{' '}
              <a className={postStyles.link} href={`https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cve.cve_id)}`} target='_blank' rel='noopener noreferrer'>NIST NVD</a>
            </p>
          </div>
        </div>
        {references.length === 0 ? (
          <p className={styles.muted}>No references listed.</p>
        ) : (
          <ul className={postStyles.plainList}>
            {references.map((ref) => (
              <li key={ref.url} className={postStyles.reference}>
                <a className={postStyles.link} href={ref.url} target='_blank' rel='noopener noreferrer'>{ref.url}</a>
                {(ref.tags ?? []).map((tag) => <span key={tag} className={styles.badge}>{tag}</span>)}
              </li>
            ))}
          </ul>
        )}
      </section>
    </>
  )
}