import { after, beforeEach, test } from 'node:test';
import assert from 'node:assert/strict';
import { ObjectId } from 'mongodb';
import { logs, posts } from '../mongodb/mongoCollections.js';
import { closeConnection } from '../mongodb/mongoConnections.js';
import {
  delete_log_analysis,
  get_log_analyses,
  get_log_analysis_by_id,
  ingest_log_analysis
} from '../mongodb/logs.js';
import { SAMPLE_LOG_PAYLOAD } from '../logs/analyze.js';

beforeEach(async () => {
  const logsCollection = await logs();
  const postsCollection = await posts();
  assert.equal(logsCollection.dbName, 'final_project_test');
  assert.equal(postsCollection.dbName, 'final_project_test');
  await logsCollection.deleteMany({});
  await postsCollection.deleteMany({});
});

after(async () => {
  await closeConnection();
});

test('ingest_log_analysis analyzes, persists to MongoDB, and links matching CVE posts', async () => {
  const postsCollection = await posts();
  const postId = new ObjectId();
  await postsCollection.insertOne({
    _id: postId,
    title: 'CVE-2024-6387',
    cve: {
      cve_id: 'CVE-2024-6387',
      description: 'Live NVD description from MongoDB post',
      severity: 'HIGH',
      cvss_score: 8.1,
      affected_products: [],
      published_date: '2024-07-01T00:00:00Z',
      references: [],
      known_exploited: true
    },
    comments: [],
    upvotes: [],
    downvotes: [],
    watchlist: []
  });

  const saved = await ingest_log_analysis({
    fileName: 'prod-inventory.json',
    payload: SAMPLE_LOG_PAYLOAD,
    userId: 'user-123'
  });

  assert.equal(typeof saved._id, 'string');
  assert.equal(saved.fileName, 'prod-inventory.json');
  assert.equal(saved.userId, 'user-123');
  assert.equal(saved.assetsCount, 2);
  assert.equal(saved.riskScore, 100);
  assert.equal(saved.unmatched.length, 1);

  const opensshFinding = saved.findings.find((f) => f.cveId === 'CVE-2024-6387');
  assert.ok(opensshFinding);
  assert.equal(opensshFinding.postId, postId.toString());
  assert.equal(opensshFinding.description, 'Live NVD description from MongoDB post');
  assert.equal(opensshFinding.kev, true);

  const fetched = await get_log_analysis_by_id(saved._id, 'user-123');
  assert.equal(fetched._id, saved._id);
  assert.equal(fetched.findings.length, saved.findings.length);
});

test('get_log_analyses filters by userId, search text, and severity', async () => {
  await ingest_log_analysis({
    fileName: 'edge-routers.json',
    payload: SAMPLE_LOG_PAYLOAD,
    userId: 'alice'
  });
  await ingest_log_analysis({
    fileName: 'clean-host.json',
    payload: {
      assets: [{ hostname: 'clean-01', os: 'Ubuntu 24.04', software: [{ name: 'OpenSSH', version: '9.8p1' }] }]
    },
    userId: 'alice'
  });
  await ingest_log_analysis({
    fileName: 'bob-host.json',
    payload: SAMPLE_LOG_PAYLOAD,
    userId: 'bob'
  });

  const aliceAll = await get_log_analyses({ userId: 'alice' });
  assert.equal(aliceAll.length, 2);

  const aliceCritical = await get_log_analyses({ userId: 'alice', severity: 'Critical' });
  assert.equal(aliceCritical.length, 1);
  assert.equal(aliceCritical[0].fileName, 'edge-routers.json');

  const aliceSearch = await get_log_analyses({ userId: 'alice', search: 'clean-01' });
  assert.equal(aliceSearch.length, 1);
  assert.equal(aliceSearch[0].fileName, 'clean-host.json');
});

test('get_log_analysis_by_id and delete_log_analysis enforce ID validation and ownership', async () => {
  const saved = await ingest_log_analysis({
    fileName: 'owned.json',
    payload: SAMPLE_LOG_PAYLOAD,
    userId: 'owner-1'
  });

  await assert.rejects(get_log_analysis_by_id('not-an-object-id', 'owner-1'), { status: 400 });
  await assert.rejects(get_log_analysis_by_id(saved._id, 'other-user'), { status: 403 });
  await assert.rejects(delete_log_analysis(saved._id, 'other-user'), { status: 403 });

  const deleted = await delete_log_analysis(saved._id, 'owner-1');
  assert.deepEqual(deleted, { deleted: true, _id: saved._id });
  assert.equal(await get_log_analysis_by_id(saved._id, 'owner-1'), null);
});

test('ingest_log_analysis queries NVD for unassessed software and caches matches into posts', async () => {
  const mockFetch = async () => ({
    ok: true,
    status: 200,
    json: async () => ({
      totalResults: 1,
      vulnerabilities: [
        {
          cve: {
            id: 'CVE-2022-24735',
            published: '2022-04-27T00:00:00Z',
            descriptions: [{ lang: 'en', value: 'Redis Lua sandbox escape before 6.2.7.' }],
            metrics: {
              cvssMetricV31: [{ cvssData: { baseScore: 7.8, baseSeverity: 'HIGH' } }]
            },
            cisaExploitAdd: '2022-05-01',
            cisaRequiredAction: 'Upgrade Redis to 6.2.7 or newer.',
            configurations: [
              {
                nodes: [
                  {
                    cpeMatch: [
                      {
                        vulnerable: true,
                        criteria: 'cpe:2.3:a:redis:redis:*:*:*:*:*:*:*:*',
                        versionEndExcluding: '6.2.7'
                      }
                    ]
                  }
                ]
              }
            ]
          }
        }
      ]
    })
  });

  const saved = await ingest_log_analysis({
    fileName: 'redis-scan.json',
    payload: {
      assets: [{ hostname: 'db-01', os: 'Ubuntu 20.04', software: [{ name: 'Redis', version: '6.2.5' }] }]
    },
    userId: 'user-nvd',
    fetchNvd: mockFetch
  });

  assert.equal(saved.nvdLookup.queried, 1);
  assert.equal(saved.nvdLookup.matched, 1);
  assert.equal(saved.findings.length, 1);
  assert.equal(saved.findings[0].cveId, 'CVE-2022-24735');
  assert.equal(saved.findings[0].mitigation, 'Upgrade Redis to 6.2.7 or newer.');
  assert.ok(saved.findings[0].postId);

  const postsCollection = await posts();
  const cachedPost = await postsCollection.findOne({ 'cve.cve_id': 'CVE-2022-24735' });
  assert.ok(cachedPost);
  assert.equal(cachedPost.cve.affected_products.length, 1);
});
