import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  BUILTIN_CVE_CATALOG,
  SAMPLE_LOG_PAYLOAD,
  analyzeLogs,
  compareVersions
} from '../logs/analyze.js';
import {cpeMatchesSoftware} from '../nvd/cveLookup.js';

const runSingle = (name, version, os = 'Ubuntu 22.04') =>
  analyzeLogs(
    {
      assets: [{ hostname: 'prod-1', os, software: [{ name, version }] }]
    },
    BUILTIN_CVE_CATALOG
  );

test('OpenSSH remote execution bounds and OS requirements', () => {
  assert.ok(runSingle('OpenSSH', '8.5p1').findings.some((x) => x.cveId === 'CVE-2024-6387'));
  assert.ok(runSingle('OpenSSH', '9.7p1').findings.some((x) => x.cveId === 'CVE-2024-6387'));
  assert.ok(!runSingle('OpenSSH', '9.8p1').findings.some((x) => x.cveId === 'CVE-2024-6387'));
  assert.ok(
    !runSingle('OpenSSH', '9.2p1', 'Windows').findings.some((x) => x.cveId === 'CVE-2024-6387')
  );
});

test('version comparison treats minor versions numerically and normalizes p-releases', () => {
  assert.ok(compareVersions('9.10', '9.8') > 0);
  assert.equal(compareVersions('9.8p1', '9.8.1'), 0);
});

test('XZ Utils matches only affected versions', () => {
  assert.equal(runSingle('XZ Utils', '5.6.1').findings.length, 1);
  assert.equal(runSingle('XZ Utils', '5.4.6').findings.length, 0);
});

test('Log4j range and bounded risk score', () => {
  assert.equal(runSingle('Log4j', '2.14.1').riskScore, 100);
  assert.equal(runSingle('Log4j', '2.17.1').findings.length, 0);
});

test('unknown products are reported as unassessed with null risk score', () => {
  const result = runSingle('UnknownApp', '1.0');
  assert.equal(result.riskScore, null);
  assert.equal(result.unmatched.length, 1);
  assert.equal(result.unmatched[0].software, 'UnknownApp');
});

test('malformed or excessive inventories are rejected', () => {
  assert.throws(() => analyzeLogs({}, BUILTIN_CVE_CATALOG), { status: 400 });
  assert.throws(() => analyzeLogs({ assets: [] }, BUILTIN_CVE_CATALOG), { status: 400 });
  assert.throws(
    () =>
      analyzeLogs(
        { assets: [{ hostname: 'a', os: 'Linux', software: [{ name: 'curl', version: 8 }] }] },
        BUILTIN_CVE_CATALOG
      ),
    { status: 400 }
  );
  assert.throws(() => analyzeLogs({ assets: Array(501).fill({}) }, BUILTIN_CVE_CATALOG), {
    status: 400
  });
});

test('duplicates cannot inflate findings and results sort descending by CVSS score', () => {
  const result = analyzeLogs(
    {
      assets: [
        {
          hostname: 'a',
          os: 'Ubuntu',
          software: [
            { name: 'Log4j', version: '2.14.1' },
            { name: 'Log4j', version: '2.14.1' },
            { name: 'OpenSSH', version: '9.2p1' }
          ]
        }
      ]
    },
    BUILTIN_CVE_CATALOG
  );
  assert.equal(result.findings.length, 3);
  assert.equal(result.findings[0].score, 10);
});

test('sample log payload yields expected findings and unassessed OpenSSL entry', () => {
  const result = analyzeLogs(SAMPLE_LOG_PAYLOAD, BUILTIN_CVE_CATALOG);
  assert.equal(result.assetsCount, 2);
  assert.equal(result.riskScore, 100);
  assert.equal(result.unmatched.length, 1);
  assert.equal(result.unmatched[0].software, 'OpenSSL');
  assert.ok(result.findings.some((f) => f.cveId === 'CVE-2021-44228'));
  assert.ok(result.findings.some((f) => f.cveId === 'CVE-2023-38545'));
});

test('expanded rules match Apache HTTP Server, nginx, OpenSSL, polkit, Spring, and Jenkins', () => {
  assert.ok(compareVersions('1.1.1k', '1.1.1t') < 0);
  const result = analyzeLogs(
    {
      assets: [
        {
          hostname: 'stack-01',
          os: 'Ubuntu 22.04',
          software: [
            {name: 'Apache HTTP Server', version: '2.4.49'},
            {name: 'nginx', version: '1.18.0'},
            {name: 'OpenSSL', version: '1.1.1k'},
            {name: 'polkit', version: '0.115'},
            {name: 'Spring Framework', version: '5.3.17'},
            {name: 'Jenkins', version: '2.441'}
          ]
        }
      ]
    },
    BUILTIN_CVE_CATALOG
  );
  const ids = result.findings.map((f) => f.cveId);
  assert.ok(ids.includes('CVE-2021-41773'));
  assert.ok(ids.includes('CVE-2021-23017'));
  assert.ok(ids.includes('CVE-2023-0286'));
  assert.ok(ids.includes('CVE-2021-4034'));
  assert.ok(ids.includes('CVE-2022-22965'));
  assert.ok(ids.includes('CVE-2024-23897'));
});

test('cpeMatchesSoftware matches NVD CPE exact and range criteria', () => {
  const cpes = [
    {vulnerable: true, criteria: 'cpe:2.3:a:redis:redis:*:*:*:*:*:*:*:*', versionEndExcluding: '6.2.7'},
    {vulnerable: true, criteria: 'cpe:2.3:o:fedoraproject:fedora:35:*:*:*:*:*:*:*'}
  ];
  assert.equal(cpeMatchesSoftware(cpes, 'Redis', '6.2.5', compareVersions), true);
  assert.equal(cpeMatchesSoftware(cpes, 'Redis', '6.2.7', compareVersions), false);
});

test('cpeMatchesSoftware matches seeded CVE 5.x product/versions and skips git SHAs and distro wrappers', () => {
  const roxyAffected = [
    {vendor: 'roxy-wi', product: 'roxy-wi', versions: [{version: '<= 8.2.6.4', status: 'affected'}]}
  ];
  assert.equal(cpeMatchesSoftware(roxyAffected, 'roxy-wi', '8.2.6.4', compareVersions), true);
  assert.equal(cpeMatchesSoftware(roxyAffected, 'roxy-wi', '8.2.7', compareVersions), false);

  const routerAffected = [
    {
      vendor: 'decolua',
      product: '9router',
      versions: [
        {version: '0', lessThan: '0.4.44', versionType: 'semver', status: 'affected'},
        {version: '0.4.44', versionType: 'semver', status: 'unaffected'}
      ]
    }
  ];
  assert.equal(cpeMatchesSoftware(routerAffected, '9router', '0.4.43', compareVersions), true);
  assert.equal(cpeMatchesSoftware(routerAffected, '9router', '0.4.44', compareVersions), false);

  const gitShaOnly = [
    {
      vendor: 'hestiacp',
      product: 'hestiacp',
      versions: [
        {
          version: '0',
          lessThan: '8be23943c7e3231f66d226ca931c76f93be98412',
          versionType: 'git',
          status: 'affected'
        }
      ]
    }
  ];
  assert.equal(cpeMatchesSoftware(gitShaOnly, 'hestiacp', '1.0.0', compareVersions), false);

  const distroOnly = [
    {
      vendor: 'Red Hat',
      product: 'Red Hat Enterprise Linux 10',
      packageName: 'sssd',
      defaultStatus: 'affected',
      versions: [{version: '0:2.12.0-3.el10_2.1', lessThan: '*', status: 'unaffected'}]
    }
  ];
  assert.equal(cpeMatchesSoftware(distroOnly, 'sssd', '2.10.0', compareVersions), false);
});
