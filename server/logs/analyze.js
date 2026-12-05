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
    .map((part) => parseInt(part, 10) || 0);
}

export function compareVersions(a, b) {
  const x = parseVersion(a);
  const y = parseVersion(b);
  const length = Math.max(x.length, y.length);
  for (let i = 0; i < length; i++) {
    const left = x[i] || 0;
    const right = y[i] || 0;
    if (left !== right) return left - right;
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
      mitigation: item.mitigation || ''
    });
  }
  return map;
}

//runs each asset's software list through our version rules + cve catalog and computes the risk score (highest cvss * 10, capped at 100)
export function analyzeLogs(input, cveCatalog = BUILTIN_CVE_CATALOG) {
  const validated = validateLogPayload(input);
  const catalogById = createCatalogIndex(cveCatalog);

  const findings = [];
  const unmatched = [];
  const assetSummaries = [];

  for (const asset of validated.assets) {
    let assetFindingCount = 0;
    let assetMaxScore = 0;

    for (const sw of asset.software) {
      const matchedRules = VERSION_RULES.filter(
        (rule) => rule.name.test(sw.name) && matchesVersionRange(sw.version, asset.os, rule)
      );

      let matchedAnyCatalog = false;
      for (const rule of matchedRules) {
        const cve = catalogById.get(rule.cveId);
        if (!cve) continue;
        matchedAnyCatalog = true;

        const alreadyRecorded = findings.some(
          (f) => f.hostname === asset.hostname && f.cveId === cve.cveId && f.version === sw.version
        );
        if (!alreadyRecorded) {
          findings.push({
            ...cve,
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

      if (!matchedAnyCatalog) {
        unmatched.push({
          hostname: asset.hostname,
          os: asset.os,
          software: sw.name,
          version: sw.version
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
