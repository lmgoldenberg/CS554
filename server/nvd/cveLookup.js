const NVD_API_URL = 'https://services.nvd.nist.gov/rest/json/cves/2.0';
const NVD_TIMEOUT_MS = 5000;
const PAGE_SIZE = 50;

function normalizeToken(value) {
  return String(value || '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, ' ')
    .trim();
}

//some common aliases so software names like "Apache HTTP Server" match CPE product "http_server"
const PRODUCT_ALIASES = {
  'apache http server': ['http server', 'httpd', 'apache http server'],
  'apache log4j': ['log4j', 'apache log4j'],
  'xz utils': ['xz', 'xz utils', 'liblzma'],
  'google chrome': ['chrome', 'google chrome'],
  'docker engine': ['docker', 'docker engine'],
  'spring framework': ['spring framework', 'spring'],
  'microsoft exchange server': ['exchange server', 'microsoft exchange server'],
  'microsoft iis': ['internet information services', 'iis'],
  'linux kernel': ['linux kernel']
};

function getCandidateNames(softwareName) {
  const norm = normalizeToken(softwareName);
  const aliases = PRODUCT_ALIASES[norm] || [];
  return [...new Set([norm, ...aliases])].filter((s) => s.length >= 2);
}

//parses a CPE 2.3 string like "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"
export function parseCpe23(criteria) {
  if (typeof criteria !== 'string' || !criteria.startsWith('cpe:2.3:')) {
    return null;
  }
  const parts = criteria.split(':');
  if (parts.length < 6) return null;
  return {
    part: parts[2],
    vendor: parts[3],
    product: parts[4],
    version: parts[5]
  };
}

export function parseCpe22(criteria) {
  if (typeof criteria !== 'string' || !criteria.startsWith('cpe:/')) {
    return null;
  }
  const parts = criteria.slice(5).split(':');
  if (parts.length < 3) return null;
  return {
    part: parts[0],
    vendor: parts[1],
    product: parts[2],
    version: parts[3] || ''
  };
}

const DISTRO_VENDORS = new Set([
  'fedoraproject',
  'fedora',
  'debian',
  'ubuntu',
  'canonical',
  'redhat',
  'red hat',
  'oracle',
  'netapp',
  'siemens',
  'suse',
  'opensuse',
  'alpine',
  'almalinux',
  'rocky',
  'centos'
]);

function cpeProductMatches(cpe, softwareName) {
  const candidates = getCandidateNames(softwareName);
  const cpeProduct = normalizeToken(cpe.product);
  const cpeVendorProduct = normalizeToken(`${cpe.vendor} ${cpe.product}`);
  const cpeVendor = normalizeToken(cpe.vendor);

  if (cpe.part === 'o' && DISTRO_VENDORS.has(cpeVendor)) {
    return false;
  }

  for (const cand of candidates) {
    if (cpeProduct === cand || cpeVendorProduct === cand) return true;
    if (cand.includes(' ') && cpeVendorProduct === cand) return true;
  }
  return false;
}

function cleanVersionValue(raw) {
  return String(raw || '')
    .trim()
    .replace(/^v(?=\d)/i, '');
}

function isNumericVersionBound(raw) {
  const cleaned = cleanVersionValue(raw);
  if (!cleaned || cleaned === '*' || cleaned === '-') return false;
  // Ignore git commit SHAs (e.g. 8be23943c7e3231f66d226ca931c76f93be98412)
  if (/^[0-9a-f]{12,40}$/i.test(cleaned)) return false;
  return /^\d+(?:[.p-][a-z0-9]+)*$/i.test(cleaned);
}

function cve5ProductMatches(entry, softwareName) {
  const vendorNorm = normalizeToken(entry.vendor);
  if (DISTRO_VENDORS.has(vendorNorm)) {
    return false;
  }
  if (
    typeof entry.collectionURL === 'string' &&
    /redhat\.com|debian\.org|ubuntu\.com/i.test(entry.collectionURL)
  ) {
    return false;
  }

  const candidates = getCandidateNames(softwareName);
  const entryNames = [
    normalizeToken(entry.product),
    normalizeToken(entry.packageName),
    normalizeToken(`${entry.vendor || ''} ${entry.product || ''}`)
  ].filter(Boolean);

  for (const cand of candidates) {
    if (entryNames.includes(cand)) return true;
  }

  if (Array.isArray(entry.cpes)) {
    for (const cpeStr of entry.cpes) {
      const parsed = parseCpe23(cpeStr) || parseCpe22(cpeStr);
      if (parsed && cpeProductMatches(parsed, softwareName)) return true;
    }
  }

  return false;
}

function cve5VersionMatches(versions, softwareVersion, compareFn) {
  if (!Array.isArray(versions) || !versions.length) return false;

  for (const ver of versions) {
    if (!ver || String(ver.status || '').toLowerCase() !== 'affected') continue;
    if (String(ver.versionType || '').toLowerCase() === 'git') continue;

    const rawVer = String(ver.version || '').trim();
    const opMatch = /^(<=|<|>=|>|=)\s*(.+)$/.exec(rawVer);
    if (opMatch) {
      const [, op, boundRaw] = opMatch;
      if (!isNumericVersionBound(boundRaw)) continue;
      const bound = cleanVersionValue(boundRaw);
      const cmp = compareFn(softwareVersion, bound);
      if (op === '<=' && cmp <= 0) return true;
      if (op === '<' && cmp < 0) return true;
      if (op === '>=' && cmp >= 0) return true;
      if (op === '>' && cmp > 0) return true;
      if (op === '=' && cmp === 0) return true;
      continue;
    }

    const hasUpperBound =
      (ver.lessThan && ver.lessThan !== '*') ||
      (ver.lessThanOrEqual && ver.lessThanOrEqual !== '*');

    if (hasUpperBound) {
      const lowerOk =
        rawVer && rawVer !== '0' && isNumericVersionBound(rawVer)
          ? compareFn(softwareVersion, cleanVersionValue(rawVer)) >= 0
          : true;

      let upperOk = false;
      if (ver.lessThan && isNumericVersionBound(ver.lessThan)) {
        upperOk = compareFn(softwareVersion, cleanVersionValue(ver.lessThan)) < 0;
      } else if (ver.lessThanOrEqual && isNumericVersionBound(ver.lessThanOrEqual)) {
        upperOk = compareFn(softwareVersion, cleanVersionValue(ver.lessThanOrEqual)) <= 0;
      }

      if (lowerOk && upperOk) return true;
      continue;
    }

    if (rawVer && rawVer !== '0' && isNumericVersionBound(rawVer)) {
      if (compareFn(softwareVersion, cleanVersionValue(rawVer)) === 0) {
        return true;
      }
    }
  }

  return false;
}

//checks whether a list of NVD cpeMatch or CVE 5.x affected_products entries affects (softwareName, softwareVersion)
export function cpeMatchesSoftware(cpeList, softwareName, softwareVersion, compareFn) {
  if (!Array.isArray(cpeList) || !cpeList.length) return false;

  for (const entry of cpeList) {
    if (!entry || entry.vulnerable === false) continue;

    //CVE 5.x format ({ vendor, product, packageName, versions, cpes })
    if (!entry.criteria && (entry.product || entry.packageName || Array.isArray(entry.versions))) {
      if (!cve5ProductMatches(entry, softwareName)) continue;
      if (cve5VersionMatches(entry.versions, softwareVersion, compareFn)) {
        return true;
      }
      continue;
    }

    const parsed = parseCpe23(entry.criteria);
    if (!parsed) continue;
    if (!cpeProductMatches(parsed, softwareName)) continue;

    //exact version encoded directly in the CPE string
    if (parsed.version && parsed.version !== '*' && parsed.version !== '-') {
      if (compareFn(softwareVersion, parsed.version) === 0) {
        return true;
      }
      continue;
    }

    //version range bounds on the cpeMatch object
    const hasBound =
      entry.versionStartIncluding ||
      entry.versionStartExcluding ||
      entry.versionEndIncluding ||
      entry.versionEndExcluding;
    if (!hasBound) continue;

    if (entry.versionStartIncluding && compareFn(softwareVersion, entry.versionStartIncluding) < 0) {
      continue;
    }
    if (entry.versionStartExcluding && compareFn(softwareVersion, entry.versionStartExcluding) <= 0) {
      continue;
    }
    if (entry.versionEndIncluding && compareFn(softwareVersion, entry.versionEndIncluding) > 0) {
      continue;
    }
    if (entry.versionEndExcluding && compareFn(softwareVersion, entry.versionEndExcluding) >= 0) {
      continue;
    }

    return true;
  }

  return false;
}

//extracts CVSS severity/score using the same priority order from server/mongodb/posts.js
function extractMetrics(metrics = {}) {
  const order = ['cvssMetricV40', 'cvssMetricV31', 'cvssMetricV30', 'cvssMetricV2'];
  for (const key of order) {
    const list = metrics[key];
    if (!Array.isArray(list) || !list.length) continue;
    const item = list[0];
    const score = Number(item?.cvssData?.baseScore);
    const severity = item?.cvssData?.baseSeverity || item?.baseSeverity;
    if (Number.isFinite(score) && severity) {
      return { score, severity };
    }
  }
  return { score: 0, severity: 'Unknown' };
}

//turns a raw NVD 2.0 cve object into our internal catalog + posts.js compatible format
export function normalizeNvdCve(cveObj) {
  if (!cveObj?.id) return null;

  const descriptions = Array.isArray(cveObj.descriptions) ? cveObj.descriptions : [];
  const eng = descriptions.find((d) => d.lang === 'en');
  const description = eng?.value || 'No English description available.';

  const { score, severity } = extractMetrics(cveObj.metrics);

  const cpeMatches = [];
  for (const config of cveObj.configurations || []) {
    for (const node of config.nodes || []) {
      for (const match of node.cpeMatch || []) {
        if (match?.vulnerable !== false && match?.criteria) {
          cpeMatches.push({
            vulnerable: true,
            criteria: match.criteria,
            ...(match.versionStartIncluding ? { versionStartIncluding: match.versionStartIncluding } : {}),
            ...(match.versionStartExcluding ? { versionStartExcluding: match.versionStartExcluding } : {}),
            ...(match.versionEndIncluding ? { versionEndIncluding: match.versionEndIncluding } : {}),
            ...(match.versionEndExcluding ? { versionEndExcluding: match.versionEndExcluding } : {})
          });
        }
      }
    }
  }

  const firstProduct = cpeMatches.length ? parseCpe23(cpeMatches[0].criteria) : null;

  return {
    cveId: cveObj.id,
    title: cveObj.cisaVulnerabilityName || cveObj.id,
    product: firstProduct?.product?.replace(/_/g, ' ') || '',
    vendor: firstProduct?.vendor?.replace(/_/g, ' ') || '',
    score,
    severity,
    publishedDate: cveObj.published || '',
    references: Array.isArray(cveObj.references) ? cveObj.references : [],
    kev: Boolean(cveObj.cisaExploitAdd),
    description,
    mitigation: cveObj.cisaRequiredAction || '',
    affectedProducts: cpeMatches
  };
}

function escapeRegExp(text) {
  return text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function descriptionMentionsVersion(description, softwareName, softwareVersion) {
  if (typeof description !== 'string') return false;
  const lower = description.toLowerCase();
  const candidates = getCandidateNames(softwareName);
  const nameHit = candidates.some((c) => lower.includes(c));
  if (!nameHit) return false;

  const versionRx = new RegExp(`(^|[^\\d.])${escapeRegExp(softwareVersion)}([^\\d.]|$)`);
  return versionRx.test(description);
}

async function fetchNvdQuery(queryParams, fetchFn) {
  console.log("Lookup 1 start")
  const headers = {};
  if (process.env.NVD_API_KEY?.trim()) {
    headers.apiKey = process.env.NVD_API_KEY.trim();
  }
  const url = `${NVD_API_URL}?${queryParams}`;
  const response = await fetchFn(url, {
    headers,
    signal: AbortSignal.timeout(NVD_TIMEOUT_MS)
  });

  if (response.status === 429 || response.status === 403) {
    return { rateLimited: true, totalResults: 0, vulnerabilities: [] };
  }
  if (!response.ok) {
    return { rateLimited: false, totalResults: 0, vulnerabilities: [] };
  }

  const data = await response.json();
  console.log("Lookup 1 End")
  return {
    rateLimited: false,
    totalResults: Number(data?.totalResults) || 0,
    vulnerabilities: Array.isArray(data?.vulnerabilities) ? data.vulnerabilities : []
  };
}

//queries NIST NVD by product name (jumping to the newest CVEs when there are >50 results) 
export async function lookupNvdForProduct(softwareName, { fetchFn = fetch } = {}) {
  console.log("Lookup 2 start")
  const cleanName = String(softwareName || '').trim();
  if (!cleanName) return { cves: [], rateLimited: false };

  try {
    const firstPage = await fetchNvdQuery(
      `keywordSearch=${encodeURIComponent(cleanName)}&resultsPerPage=${PAGE_SIZE}`,
      fetchFn
    );
    if (firstPage.rateLimited) {
      return { cves: [], rateLimited: true };
    }

    let rawVulns = firstPage.vulnerabilities;

    //NVD returns oldest CVEs  
    if (firstPage.totalResults > PAGE_SIZE) {
      const tailStart = Math.max(0, firstPage.totalResults - PAGE_SIZE);
      const newestPage = await fetchNvdQuery(
        `keywordSearch=${encodeURIComponent(cleanName)}&startIndex=${tailStart}&resultsPerPage=${PAGE_SIZE}`,
        fetchFn
      );
      if (newestPage.rateLimited) {
        return { cves: rawVulns.map((v) => normalizeNvdCve(v?.cve)).filter(Boolean), rateLimited: true };
      }
      if (newestPage.vulnerabilities.length) {
        rawVulns = newestPage.vulnerabilities;
      }
    }

    const byId = new Map();
    for (const entry of rawVulns) {
      const normalized = normalizeNvdCve(entry?.cve);
      if (normalized) {
        byId.set(normalized.cveId, normalized);
      }
    }
    console.log("Lookup 2 end")
    return { cves: [...byId.values()], rateLimited: false };
  } catch {
    return { cves: [], rateLimited: false };
  }
}

//backwards-compatible single-software helper that fetches product CVEs (plus exact version query if needed) and filters to matching CPE/versions
export async function lookupNvdForSoftware(
  softwareName,
  softwareVersion,
  compareFn,
  { fetchFn = fetch } = {}
) {
  console.log("Lookup 3 start")
  const productResult = await lookupNvdForProduct(softwareName, { fetchFn });
  const candidates = [...productResult.cves];

  //also do a quick exact "<product> <version>" query in case an older CVE mentions the exact version string
  if (!productResult.rateLimited && softwareVersion) {
    try {
      const exactRes = await fetchNvdQuery(
        `keywordSearch=${encodeURIComponent(`${softwareName} ${softwareVersion}`)}&resultsPerPage=10`,
        fetchFn
      );
      for (const entry of exactRes.vulnerabilities) {
        const normalized = normalizeNvdCve(entry?.cve);
        if (normalized && !candidates.some((c) => c.cveId === normalized.cveId)) {
          candidates.push(normalized);
        }
      }
    } catch {
    }
  }

  const matches = candidates.filter((cve) => {
    const cpeHit = cpeMatchesSoftware(
      cve.affectedProducts,
      softwareName,
      softwareVersion,
      compareFn
    );
    const descHit =
      !cve.affectedProducts.length &&
      descriptionMentionsVersion(cve.description, softwareName, softwareVersion);
    return cpeHit || descHit;
  });
  console.log("Lookup 3 end")
  return {
    cves: candidates,
    matches,
    rateLimited: productResult.rateLimited
  };
}
