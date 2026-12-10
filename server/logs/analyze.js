import {cpeMatchesSoftware} from '../nvd/cveLookup.js';

export const MAX_LOG_FILE_BYTES = 2 * 1024 * 1024;
export const MAX_ASSETS = 500;
export const MAX_SOFTWARE_PER_ASSET = 200;

export const SAMPLE_LOG_PAYLOAD = {
  assets: [
    {
      hostname: 'web-prod-01',
      os: 'Ubuntu 22.04',
      software: [
        { name: 'OpenSSH', version: '9.2p1' },
        { name: 'OpenSSL', version: '3.0.12' }
      ]
    },
    {
      hostname: 'app-prod-02',
      os: 'Ubuntu 22.04',
      software: [
        { name: 'Apache Log4j', version: '2.14.1' },
        { name: 'curl', version: '8.3.0' }
      ]
    }
  ]
};

export const BUILTIN_CVE_CATALOG = [
  {
    cveId: 'CVE-2024-6387',
    title: 'OpenSSH signal handler race condition',
    product: 'OpenSSH',
    vendor: 'OpenBSD',
    score: 8.1,
    severity: 'High',
    publishedDate: '2024-07-01',
    kev: false,
    description:
      'A signal handler race condition in sshd can allow unauthenticated remote code execution on certain glibc-based Linux systems. Exploitability depends on platform and configuration.',
    mitigation:
      'Upgrade to OpenSSH 9.8p1 or a vendor-patched release. A distribution may backport the fix without changing the upstream version; consult its advisory.'
  },
  {
    cveId: 'CVE-2023-48795',
    title: 'SSH Terrapin prefix truncation attack',
    product: 'OpenSSH',
    vendor: 'Multiple vendors',
    score: 5.9,
    severity: 'Medium',
    publishedDate: '2023-12-18',
    kev: false,
    description:
      'An active man-in-the-middle attacker may truncate parts of an SSH handshake when certain encryption modes are negotiated, affecting channel integrity.',
    mitigation:
      'Update SSH clients and servers to releases supporting strict key exchange, such as OpenSSH 9.6 or vendor-patched equivalents.'
  },
  {
    cveId: 'CVE-2021-44228',
    title: 'Log4Shell remote code execution',
    product: 'Apache Log4j',
    vendor: 'Apache',
    score: 10.0,
    severity: 'Critical',
    publishedDate: '2021-12-10',
    kev: true,
    description:
      'Log4j 2 can resolve attacker-controlled JNDI endpoints through logged content, allowing arbitrary code execution in affected configurations.',
    mitigation:
      'Upgrade to the latest supported Log4j release (2.17.1+ for Java 8). Inventory transitive dependencies and investigate signs of exploitation.'
  },
  {
    cveId: 'CVE-2024-3094',
    title: 'XZ Utils supply chain backdoor',
    product: 'XZ Utils',
    vendor: 'Tukaani',
    score: 10.0,
    severity: 'Critical',
    publishedDate: '2024-03-29',
    kev: false,
    description:
      'Malicious code in XZ Utils versions 5.6.0 and 5.6.1 can interfere with authentication through liblzma on affected Linux distributions.',
    mitigation:
      'Remove XZ Utils 5.6.0 and 5.6.1. Downgrade to a trusted, vendor-provided release, investigate affected hosts, and follow distribution security guidance.'
  },
  {
    cveId: 'CVE-2023-38545',
    title: 'curl SOCKS5 heap buffer overflow',
    product: 'curl',
    vendor: 'curl',
    score: 9.8,
    severity: 'Critical',
    publishedDate: '2023-10-11',
    kev: false,
    description:
      'A heap buffer overflow can occur during a SOCKS5 proxy handshake with a long hostname under specific conditions.',
    mitigation:
      'Update curl and libcurl to 8.4.0 or a vendor-patched version. Review applications bundling their own libcurl.'
  },
  {
    cveId: 'CVE-2023-4863',
    title: 'WebP heap buffer overflow',
    product: 'libwebp',
    vendor: 'Google',
    score: 8.8,
    severity: 'High',
    publishedDate: '2023-09-12',
    kev: true,
    description:
      'A heap buffer overflow in WebP processing may allow a crafted image to corrupt memory. Many browsers and applications bundle the affected library.',
    mitigation:
      'Upgrade libwebp to 1.3.2 or a vendor-patched package. Update applications that embed the library, including browsers.'
  },
  {
    cveId: 'CVE-2024-2883',
    title: 'Chrome ANGLE use after free',
    product: 'Google Chrome',
    vendor: 'Google',
    score: 8.8,
    severity: 'High',
    publishedDate: '2024-03-26',
    kev: false,
    description:
      'A use after free in ANGLE in Google Chrome prior to 123.0.6312.86 may allow heap corruption through a crafted HTML page.',
    mitigation:
      'Update Chrome to a current supported release and restart the browser to apply the update.'
  },
  {
    cveId: 'CVE-2021-41773',
    title: 'Apache HTTP Server path traversal and RCE',
    product: 'Apache HTTP Server',
    vendor: 'Apache',
    score: 9.8,
    severity: 'Critical',
    publishedDate: '2021-10-05',
    kev: true,
    description:
      'A flaw in path normalization in Apache HTTP Server 2.4.49 allowed an attacker to map URLs to files outside expected directories and execute CGI scripts.',
    mitigation:
      'Upgrade Apache HTTP Server to 2.4.51 or newer and verify directory access controls.'
  },
  {
    cveId: 'CVE-2021-4034',
    title: 'Polkit pkexec local privilege escalation (PwnKit)',
    product: 'polkit',
    vendor: 'Polkit Project',
    score: 7.8,
    severity: 'High',
    publishedDate: '2022-01-28',
    kev: true,
    description:
      'A memory corruption vulnerability in polkit pkexec allows any unprivileged local user to gain root privileges on affected Linux hosts.',
    mitigation:
      'Update polkit to a patched distribution release (0.120+ / vendor security errata).'
  },
  {
    cveId: 'CVE-2022-22965',
    title: 'Spring Framework RCE via Data Binding (Spring4Shell)',
    product: 'Spring Framework',
    vendor: 'VMware',
    score: 9.8,
    severity: 'Critical',
    publishedDate: '2022-04-01',
    kev: true,
    description:
      'A Spring MVC or Spring WebFlux application running on JDK 9+ may be vulnerable to remote code execution via classLoader manipulation.',
    mitigation:
      'Upgrade Spring Framework to 5.3.18+ or 5.2.20+ (and Spring Boot 2.6.6+ / 2.5.12+).'
  },
  {
    cveId: 'CVE-2024-23897',
    title: 'Jenkins CLI arbitrary file read and RCE',
    product: 'Jenkins',
    vendor: 'Jenkins',
    score: 9.8,
    severity: 'Critical',
    publishedDate: '2024-01-24',
    kev: true,
    description:
      'Jenkins CLI command parser expands @ arguments from files on the controller filesystem, allowing unauthenticated attackers to read arbitrary files.',
    mitigation:
      'Update Jenkins to 2.442 or LTS 2.426.3+ (or disable CLI access per vendor advisory).'
  },
  {
    cveId: 'CVE-2021-23017',
    title: 'nginx resolver off-by-one heap write',
    product: 'nginx',
    vendor: 'F5',
    score: 7.7,
    severity: 'High',
    publishedDate: '2021-06-01',
    kev: false,
    description:
      'A 1-byte memory overwrite in nginx DNS resolver processing may allow remote attackers to cause a crash or potential code execution when resolver is configured.',
    mitigation:
      'Upgrade nginx to 1.20.1, 1.21.0, or a vendor-patched distribution release.'
  },
  {
    cveId: 'CVE-2023-0286',
    title: 'OpenSSL X.400 address type confusion',
    product: 'OpenSSL',
    vendor: 'OpenSSL',
    score: 7.4,
    severity: 'High',
    publishedDate: '2023-02-07',
    kev: false,
    description:
      'A type confusion vulnerability when verifying X.509 certificate CRL distribution points in OpenSSL can allow reading arbitrary memory or crashing.',
    mitigation:
      'Upgrade OpenSSL to 3.0.8+, 1.1.1t+, 1.0.2zg+, or apply your OS vendor security update.'
  }
];

export const VERSION_RULES = [
  {
    name: /^(openssh|sshd)$/i,
    from: '8.5',
    to: '9.8',
    cveId: 'CVE-2024-6387',
    os: /linux|ubuntu|debian|centos|red hat|rocky|alpine/i
  },
  {
    name: /^(openssh|sshd)$/i,
    from: '0',
    to: '9.6',
    cveId: 'CVE-2023-48795'
  },
  {
    name: /^(apache[ -]?)?log4j$/i,
    from: '2.0',
    to: '2.15',
    cveId: 'CVE-2021-44228'
  },
  {
    name: /^(xz|xz utils|liblzma)$/i,
    exact: ['5.6.0', '5.6.1'],
    cveId: 'CVE-2024-3094'
  },
  {
    name: /^(curl|libcurl)$/i,
    from: '7.69.0',
    to: '8.4.0',
    cveId: 'CVE-2023-38545'
  },
  {
    name: /^(libwebp|webp)$/i,
    from: '0.5.0',
    to: '1.3.2',
    cveId: 'CVE-2023-4863'
  },
  {
    name: /^(google chrome|chrome)$/i,
    from: '0',
    to: '123.0.6312.86',
    cveId: 'CVE-2024-2883'
  },
  {
    name: /^(apache http server|httpd|apache2)$/i,
    exact: ['2.4.49'],
    cveId: 'CVE-2021-41773'
  },
  {
    name: /^polkit$/i,
    from: '0',
    to: '0.120',
    cveId: 'CVE-2021-4034',
    os: /linux|ubuntu|debian|centos|red hat|rocky|alpine/i
  },
  {
    name: /^(spring framework|spring)$/i,
    from: '5.3.0',
    to: '5.3.18',
    cveId: 'CVE-2022-22965'
  },
  {
    name: /^(spring framework|spring)$/i,
    from: '5.0.0',
    to: '5.2.20',
    cveId: 'CVE-2022-22965'
  },
  {
    name: /^jenkins$/i,
    from: '0',
    to: '2.442',
    cveId: 'CVE-2024-23897'
  },
  {
    name: /^nginx$/i,
    from: '0.6.18',
    to: '1.20.1',
    cveId: 'CVE-2021-23017'
  },
  {
    name: /^openssl$/i,
    from: '3.0.0',
    to: '3.0.8',
    cveId: 'CVE-2023-0286'
  },
  {
    name: /^openssl$/i,
    from: '1.1.1',
    to: '1.1.1t',
    cveId: 'CVE-2023-0286'
  }
];

const SEVERITY_MAP = {
  critical: 'Critical',
  high: 'High',
  medium: 'Medium',
  low: 'Low',
  unknown: 'Unknown'
};

export function normalizeSeverity(severity) {
  if (typeof severity !== 'string') return 'Unknown';
  return SEVERITY_MAP[severity.trim().toLowerCase()] ?? 'Unknown';
}

export function parseVersion(v) {
  return String(v)
    .replace(/p(?=\d)/i, '.')
    .split(/[.-]/)
    .slice(0, 4)
    .map((part) => {
      const match = /^(\d+)([a-z]*)$/i.exec(part.trim());
      if (!match) return {num: 0, suffix: ''};
      return {num: parseInt(match[1], 10) || 0, suffix: match[2].toLowerCase()};
    });
}

export function compareVersions(a, b) {
  const x = parseVersion(a);
  const y = parseVersion(b);
  const length = Math.max(x.length, y.length);
  for (let i = 0; i < length; i++) {
    const left = x[i] || {num: 0, suffix: ''};
    const right = y[i] || {num: 0, suffix: ''};
    if (left.num !== right.num) return left.num - right.num;
    if (left.suffix !== right.suffix) {
      return left.suffix < right.suffix ? -1 : 1;
    }
  }
  return 0;
}

function badRequest(message) {
  const err = new Error(message);
  err.status = 400;
  err.error = message;
  return err;
}

//checks that the uploaded json has the {assets: [{hostname, os, software: [{name, version}]}]} shape before we run any matching, lmk if we need to bump the 500 asset / 200 software limits
export function validateLogPayload(input) {
  if (
    !input ||
    typeof input !== 'object' ||
    !Array.isArray(input.assets) ||
    input.assets.length < 1 ||
    input.assets.length > MAX_ASSETS
  ) {
    throw badRequest(`Provide an assets array containing 1–${MAX_ASSETS} assets.`);
  }

  const normalizedAssets = [];
  for (const [index, asset] of input.assets.entries()) {
    if (
      !asset ||
      typeof asset.hostname !== 'string' ||
      !asset.hostname.trim() ||
      asset.hostname.length > 200 ||
      typeof asset.os !== 'string' ||
      asset.os.length > 200 ||
      !Array.isArray(asset.software) ||
      asset.software.length > MAX_SOFTWARE_PER_ASSET
    ) {
      throw badRequest(
        `Asset ${index + 1} needs a hostname, os, and a software array (up to ${MAX_SOFTWARE_PER_ASSET} entries).`
      );
    }

    const hostname = asset.hostname.trim();
    const os = asset.os.trim();
    const softwareList = [];

    for (const entry of asset.software) {
      if (
        !entry ||
        typeof entry.name !== 'string' ||
        !entry.name.trim() ||
        typeof entry.version !== 'string' ||
        !/^\d+(?:[.p-][\w]+)*$/.test(entry.version.trim()) ||
        entry.name.length > 100 ||
        entry.version.length > 100
      ) {
        throw badRequest(
          `Each software entry on ${hostname} needs a name and a numeric version string.`
        );
      }

      softwareList.push({
        name: entry.name.trim(),
        version: entry.version.trim()
      });
    }

    normalizedAssets.push({
      hostname,
      os,
      software: softwareList
    });
  }

  return { assets: normalizedAssets };
}

function matchesVersionRange(version, os, rule) {
  if (rule.os && !rule.os.test(os)) return false;
  if (Array.isArray(rule.exact)) {
    return rule.exact.includes(version);
  }
  const lowerOk = rule.from !== undefined ? compareVersions(version, rule.from) >= 0 : true;
  const upperOk = rule.to !== undefined ? compareVersions(version, rule.to) < 0 : true;
  return lowerOk && upperOk;
}

function createCatalogIndex(cveCatalog) {
  const map = new Map();
  for (const item of cveCatalog) {
    if (!item) continue;
    const cveId = item.cveId || item.id;
    if (!cveId) continue;
    map.set(cveId, {
      cveId,
      postId: item.postId ?? null,
      title: item.title || cveId,
      product: item.product || '',
      vendor: item.vendor || '',
      score: Number.isFinite(Number(item.score)) ? Number(item.score) : 0,
      severity: normalizeSeverity(item.severity),
      publishedDate: item.publishedDate || item.date || '',
      kev: Boolean(item.kev),
      description: item.description || '',
      mitigation: item.mitigation || '',
      affectedProducts: Array.isArray(item.affectedProducts) ? item.affectedProducts : [],
      fromNvdOrPosts: Boolean(item.fromNvdOrPosts)
    });
  }
  return map;
}

function escapeRegExp(text) {
  return text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function descriptionMatchesSoftware(description, softwareName, softwareVersion) {
  if (typeof description !== 'string' || !description) return false;
  const lower = description.toLowerCase();
  const cleanName = softwareName.toLowerCase().trim();
  if (!cleanName || !lower.includes(cleanName)) return false;
  const versionRx = new RegExp(`(^|[^\\d.])${escapeRegExp(softwareVersion)}([^\\d.]|$)`);
  return versionRx.test(description);
}

//runs each asset's software list through our version rules + cve catalog (including NVD/MongoDB CPEs) and computes the risk score (highest cvss * 10, capped at 100)
export function analyzeLogs(input, cveCatalog = BUILTIN_CVE_CATALOG) {
  const validated = validateLogPayload(input);
  const catalogById = createCatalogIndex(cveCatalog);
  const dynamicCatalogEntries = [...catalogById.values()].filter(
    (item) => item.affectedProducts.length > 0 || item.fromNvdOrPosts
  );

  const findings = [];
  const unmatched = [];
  const assetSummaries = [];

  for (const asset of validated.assets) {
    let assetFindingCount = 0;
    let assetMaxScore = 0;

    for (const sw of asset.software) {
      const matchedCves = [];
      const matchedIds = new Set();

      //check our local version rules first
      const matchedRules = VERSION_RULES.filter(
        (rule) => rule.name.test(sw.name) && matchesVersionRange(sw.version, asset.os, rule)
      );
      for (const rule of matchedRules) {
        const cve = catalogById.get(rule.cveId);
        if (cve && !matchedIds.has(cve.cveId)) {
          matchedIds.add(cve.cveId);
          matchedCves.push(cve);
        }
      }

      //also check any dynamic CVEs from MongoDB posts or live NIST NVD lookups
      for (const item of dynamicCatalogEntries) {
        if (matchedIds.has(item.cveId)) continue;
        const cpeHit = cpeMatchesSoftware(item.affectedProducts, sw.name, sw.version, compareVersions);
        const descHit =
          !item.affectedProducts.length &&
          item.fromNvdOrPosts &&
          descriptionMatchesSoftware(item.description, sw.name, sw.version);
        if (cpeHit || descHit) {
          matchedIds.add(item.cveId);
          matchedCves.push(item);
        }
      }

      for (const cve of matchedCves) {
        const alreadyRecorded = findings.some(
          (f) => f.hostname === asset.hostname && f.cveId === cve.cveId && f.version === sw.version
        );
        if (!alreadyRecorded) {
          const {affectedProducts, fromNvdOrPosts, ...publicCve} = cve;
          findings.push({
            ...publicCve,
            hostname: asset.hostname,
            os: asset.os,
            software: sw.name,
            version: sw.version
          });
          assetFindingCount++;
          if (cve.score > assetMaxScore) {
            assetMaxScore = cve.score;
          }
        }
      }

      if (!matchedCves.length) {
        const isKnownRuleProduct = VERSION_RULES.some((rule) => rule.name.test(sw.name));
        unmatched.push({
          hostname: asset.hostname,
          os: asset.os,
          software: sw.name,
          version: sw.version,
          status: isKnownRuleProduct
            ? 'Patched / no match in supported rules'
            : 'No matching CVE found'
        });
      }
    }

    assetSummaries.push({
      hostname: asset.hostname,
      os: asset.os,
      softwareCount: asset.software.length,
      findingsCount: assetFindingCount,
      riskScore: assetFindingCount ? Math.min(100, Math.round(assetMaxScore * 10)) : null
    });
  }

  findings.sort((a, b) => b.score - a.score);

  const severityCounts = {
    Critical: 0,
    High: 0,
    Medium: 0,
    Low: 0,
    Unknown: 0
  };
  for (const finding of findings) {
    const key = normalizeSeverity(finding.severity);
    severityCounts[key] = (severityCounts[key] || 0) + 1;
  }

  const maxScore = findings.length ? Math.max(...findings.map((f) => f.score)) : 0;
  const riskScore = findings.length ? Math.min(100, Math.round(maxScore * 10)) : null;

  return {
    assetsCount: validated.assets.length,
    assetSummaries,
    findings,
    unmatched,
    severityCounts,
    riskScore
  };
}
