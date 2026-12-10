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

function cpeProductMatches(cpe, softwareName) {
  const candidates = getCandidateNames(softwareName);
  const cpeProduct = normalizeToken(cpe.product);
  const cpeVendorProduct = normalizeToken(`${cpe.vendor} ${cpe.product}`);
  const cpeVendor = normalizeToken(cpe.vendor);

  //skip OS-distro wrapper CPEs unless the user actually passed an OS name
  const distroVendors = new Set([
    'fedoraproject',
    'debian',
    'ubuntu',
    'canonical',
    'redhat',
    'oracle',
    'netapp',
    'siemens'
  ]);
  if (cpe.part === 'o' && distroVendors.has(cpeVendor)) {
    return false;
  }

  for (const cand of candidates) {
    if (cpeProduct === cand || cpeVendorProduct === cand) return true;
    if (cand.includes(' ') && cpeVendorProduct === cand) return true;
  }
  return false;
}

//checks whether a list of NVD cpeMatch entries affects (softwareName, softwareVersion)
export function cpeMatchesSoftware(cpeList, softwareName, softwareVersion, compareFn) {
  if (!Array.isArray(cpeList) || !cpeList.length) return false;

  for (const entry of cpeList) {
    if (!entry || entry.vulnerable === false) continue;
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
      return {score, severity};
    }
  }
  return {score: 0, severity: 'Unknown'};
}

//turns a raw NVD 2.0 cve object into our internal catalog + posts.js compatible format
export function normalizeNvdCve(cveObj) {
  if (!cveObj?.id) return null;

  const descriptions = Array.isArray(cveObj.descriptions) ? cveObj.descriptions : [];
  const eng = descriptions.find((d) => d.lang === 'en');
  const description = eng?.value || 'No English description available.';

  const {score, severity} = extractMetrics(cveObj.metrics);

  const cpeMatches = [];
  for (const config of cveObj.configurations || []) {
    for (const node of config.nodes || []) {
      for (const match of node.cpeMatch || []) {
        if (match?.vulnerable !== false && match?.criteria) {
          cpeMatches.push({
            vulnerable: true,
            criteria: match.criteria,
            ...(match.versionStartIncluding ? {versionStartIncluding: match.versionStartIncluding} : {}),
            ...(match.versionStartExcluding ? {versionStartExcluding: match.versionStartExcluding} : {}),
            ...(match.versionEndIncluding ? {versionEndIncluding: match.versionEndIncluding} : {}),
            ...(match.versionEndExcluding ? {versionEndExcluding: match.versionEndExcluding} : {})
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
    return {rateLimited: true, totalResults: 0, vulnerabilities: []};
  }
  if (!response.ok) {
    return {rateLimited: false, totalResults: 0, vulnerabilities: []};
  }

  const data = await response.json();
  return {
    rateLimited: false,
    totalResults: Number(data?.totalResults) || 0,
    vulnerabilities: Array.isArray(data?.vulnerabilities) ? data.vulnerabilities : []
  };
}

//queries NIST NVD by product name (jumping to the newest CVEs when there are >50 results) so range-based CVEs with CPEs match accurately
export async function lookupNvdForProduct(softwareName, {fetchFn = fetch} = {}) {
  const cleanName = String(softwareName || '').trim();
  if (!cleanName) return {cves: [], rateLimited: false};

  try {
    const firstPage = await fetchNvdQuery(
      `keywordSearch=${encodeURIComponent(cleanName)}&resultsPerPage=${PAGE_SIZE}`,
      fetchFn
    );
    if (firstPage.rateLimited) {
      return {cves: [], rateLimited: true};
    }

    let rawVulns = firstPage.vulnerabilities;

    //NVD returns oldest CVEs at startIndex=0, so grab the newest page when there are more than PAGE_SIZE results
    if (firstPage.totalResults > PAGE_SIZE) {
      const tailStart = Math.max(0, firstPage.totalResults - PAGE_SIZE);
      const newestPage = await fetchNvdQuery(
        `keywordSearch=${encodeURIComponent(cleanName)}&startIndex=${tailStart}&resultsPerPage=${PAGE_SIZE}`,
        fetchFn
      );
      if (newestPage.rateLimited) {
        return {cves: rawVulns.map((v) => normalizeNvdCve(v?.cve)).filter(Boolean), rateLimited: true};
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

    return {cves: [...byId.values()], rateLimited: false};
  } catch {
    return {cves: [], rateLimited: false};
  }
}

//backwards-compatible single-software helper that fetches product CVEs (plus exact version query if needed) and filters to matching CPE/versions
export async function lookupNvdForSoftware(
  softwareName,
  softwareVersion,
  compareFn,
  {fetchFn = fetch} = {}
) {
  const productResult = await lookupNvdForProduct(softwareName, {fetchFn});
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
      //non-fatal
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

  return {
    cves: candidates,
    matches,
    rateLimited: productResult.rateLimited
  };
}
