import {after, afterEach, before, beforeEach, test} from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import {ObjectId} from 'mongodb';
import {logs, posts} from '../mongodb/mongoCollections.js';
import {closeConnection} from '../mongodb/mongoConnections.js';
import {
  build_cve_catalog,
  delete_log_analysis,
  get_log_analyses_with_source,
  get_log_analytics,
  getOpenSearchStatus,
  ingest_log_analysis,
  sync_logs_to_opensearch
} from '../mongodb/logs.js';
import {
  search_cve_posts,
  sync_cves_to_opensearch
} from '../mongodb/posts.js';
import {
  LOG_INDEX_MAPPING,
  getOpenSearchConfig,
  resetEnsuredIndexesCache,
  searchLogAnalyses
} from '../opensearch/logIndex.js';
import {isOpenSearchCircuitOpen} from '../opensearch/client.js';
import {CVE_INDEX_MAPPING} from '../opensearch/cveIndex.js';
import {SAMPLE_LOG_PAYLOAD} from '../logs/analyze.js';

let server;
let serverUrl;
let requests = [];
let indexes = new Map();

function readBody(req) {
  return new Promise((resolve) => {
    const chunks = [];
    req.on('data', (chunk) => chunks.push(chunk));
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
  });
}

function resetOpenSearchEnv() {
  delete process.env.OPENSEARCH_URL;
  delete process.env.OPENSEARCH_LOG_INDEX;
  delete process.env.OPENSEARCH_CVE_INDEX;
  delete process.env.OPENSEARCH_USERNAME;
  delete process.env.OPENSEARCH_PASSWORD;
  delete process.env.OPENSEARCH_API_KEY;
  resetEnsuredIndexesCache();
}

before(async () => {
  server = http.createServer(async (req, res) => {
    const rawBody = await readBody(req);
    const urlObj = new URL(req.url, serverUrl);
    const pathname = urlObj.pathname;

    requests.push({
      method: req.method,
      path: pathname,
      auth: req.headers.authorization || '',
      contentType: req.headers['content-type'] || '',
      body: rawBody
    });

    const json = (status, payload) => {
      res.writeHead(status, {'Content-Type': 'application/json'});
      res.end(JSON.stringify(payload));
    };

    if (req.method === 'GET' && pathname === '/_cluster/health') {
      return json(200, {cluster_name: 'local-test-cluster', status: 'green'});
    }

    if (req.method === 'POST' && pathname === '/_bulk') {
      const lines = rawBody.trim().split('\n').filter(Boolean);
      const items = [];
      for (let i = 0; i < lines.length; i += 2) {
        const meta = JSON.parse(lines[i]);
        const doc = JSON.parse(lines[i + 1]);
        const idx = meta.index._index;
        const id = meta.index._id;
        if (!indexes.has(idx)) indexes.set(idx, {mapping: null, docs: new Map()});
        indexes.get(idx).docs.set(id, doc);
        items.push({index: {_index: idx, _id: id, status: 201}});
      }
      return json(200, {errors: false, items});
    }

    const parts = pathname.split('/').filter(Boolean);
    const indexName = decodeURIComponent(parts[0] || '');

    if (parts.length === 1 && req.method === 'HEAD') {
      res.writeHead(indexes.has(indexName) ? 200 : 404);
      return res.end();
    }

    if (parts.length === 1 && req.method === 'PUT') {
      if (!indexes.has(indexName)) {
        indexes.set(indexName, {mapping: JSON.parse(rawBody), docs: new Map()});
      }
      return json(200, {acknowledged: true, index: indexName});
    }

    if (parts.length === 1 && req.method === 'DELETE') {
      const existed = indexes.delete(indexName);
      return json(existed ? 200 : 404, {acknowledged: existed});
    }

    if (parts.length === 2 && parts[1] === '_mapping' && req.method === 'GET') {
      const idx = indexes.get(indexName);
      if (!idx) return json(404, {error: 'index_not_found_exception'});
      return json(200, {[indexName]: {mappings: idx.mapping?.mappings || {}}});
    }

    if (parts.length === 2 && parts[1] === '_count' && (req.method === 'GET' || req.method === 'POST')) {
      const idx = indexes.get(indexName);
      if (!idx) return json(404, {error: 'index_not_found_exception'});
      if (req.method === 'POST' && rawBody) {
        const parsed = JSON.parse(rawBody);
        const filters = parsed?.query?.bool?.filter || [];
        let docs = [...idx.docs.values()];
        for (const f of filters) {
          if (f?.bool?.should?.some((s) => s.term?.userId !== undefined)) {
            const targetUser = f.bool.should.find((s) => s.term?.userId !== undefined).term.userId;
            docs = docs.filter((d) => d.userId === targetUser);
          }
        }
        return json(200, {count: docs.length});
      }
      return json(200, {count: idx.docs.size});
    }

    if (parts.length === 2 && parts[1] === '_delete_by_query' && req.method === 'POST') {
      const idx = indexes.get(indexName);
      if (!idx) return json(404, {error: 'index_not_found_exception'});
      const parsed = JSON.parse(rawBody);
      const filters = parsed?.query?.bool?.filter || [];
      let targetUser = null;
      let targetId = null;
      for (const f of filters) {
        if (f?.bool?.should?.some((s) => s.term?.userId !== undefined)) {
          targetUser = f.bool.should.find((s) => s.term?.userId !== undefined).term.userId;
        }
        if (f?.bool?.should?.some((s) => s.term?._id !== undefined || s.term?.id !== undefined)) {
          const hit = f.bool.should.find((s) => s.term?._id !== undefined || s.term?.id !== undefined);
          targetId = hit.term?._id ?? hit.term?.id;
        }
      }
      let deleted = 0;
      for (const [docId, doc] of idx.docs.entries()) {
        if ((targetUser === null || doc.userId === targetUser) && (targetId === null || docId === targetId || doc.id === targetId)) {
          idx.docs.delete(docId);
          deleted++;
        }
      }
      return json(200, {deleted});
    }

    if (parts.length === 3 && parts[1] === '_doc') {
      const docId = decodeURIComponent(parts[2]);
      if (!indexes.has(indexName)) return json(404, {error: 'index_not_found_exception'});
      const docsMap = indexes.get(indexName).docs;

      if (req.method === 'PUT') {
        docsMap.set(docId, JSON.parse(rawBody));
        return json(201, {_index: indexName, _id: docId, result: 'created'});
      }

      if (req.method === 'DELETE') {
        const existed = docsMap.delete(docId);
        return json(existed ? 200 : 404, {result: existed ? 'deleted' : 'not_found'});
      }
    }

    if (parts.length === 2 && parts[1] === '_search' && req.method === 'POST') {
      const idx = indexes.get(indexName);
      if (!idx) return json(404, {error: 'index_not_found_exception'});

      const queryBody = JSON.parse(rawBody);
      const filters = queryBody?.query?.bool?.filter || [];
      const postFilters = queryBody?.post_filter?.bool?.filter || [];
      const must = queryBody?.query?.bool?.must || [];
      const shouldClauses = queryBody?.query?.bool?.should || [];

      const extractQueryTerms = (node) => {
        const terms = [];
        if (!node || typeof node !== 'object') return terms;
        if (node.multi_match?.query) terms.push(String(node.multi_match.query));
        if (node.match) {
          for (const v of Object.values(node.match)) {
            if (typeof v === 'string') terms.push(v);
            else if (v?.query) terms.push(String(v.query));
          }
        }
        if (node.term?.cve_id?.value) terms.push(String(node.term.cve_id.value));
        if (Array.isArray(node.should)) {
          for (const s of node.should) terms.push(...extractQueryTerms(s));
        }
        if (Array.isArray(node.must)) {
          for (const m of node.must) terms.push(...extractQueryTerms(m));
        }
        if (node.bool) terms.push(...extractQueryTerms(node.bool));
        if (node.nested?.query) terms.push(...extractQueryTerms(node.nested.query));
        return terms;
      };

      const matchesFindingFilters = (finding, filterArr) =>
        filterArr.every((cl) => {
          if (cl?.term?.['findings.kev'] === true) return finding.kev === true;
          if (cl?.bool?.should?.some((s) => s.term?.['findings.severity'] !== undefined)) {
            const targetSev = cl.bool.should.find((s) => s.term?.['findings.severity'] !== undefined)
              .term['findings.severity'];
            return finding.severity === targetSev;
          }
          return true;
        });

      const applyFilters = (list, filterArr) => {
        let out = list;
        for (const f of filterArr) {
          if (f?.bool?.must_not?.[0]?.exists?.field === 'userId') {
            out = out.filter((d) => d.userId === null || d.userId === undefined);
          } else if (f?.bool?.should?.some((s) => s.term?.userId !== undefined)) {
            const targetUser = f.bool.should.find((s) => s.term?.userId !== undefined).term.userId;
            out = out.filter((d) => d.userId === targetUser);
          } else if (f?.nested?.path === 'findings') {
            const nestedFilters = f.nested?.query?.bool?.filter || [];
            out = out.filter((d) =>
              (d.findings || []).some((finding) => matchesFindingFilters(finding, nestedFilters))
            );
          } else if (f?.term?.severity !== undefined) {
            out = out.filter((d) => d.severity === f.term.severity);
          } else if (f?.term?.known_exploited === true) {
            out = out.filter((d) => d.known_exploited === true);
          } else if (f?.range?.cvss_score?.gte !== undefined) {
            out = out.filter((d) => Number(d.cvss_score) >= f.range.cvss_score.gte);
          }
        }
        return out;
      };

      let docs = applyFilters([...idx.docs.values()], filters);

      const searchClause = must.find((m) => m?.bool?.should);
      let queryText = '';
      if (searchClause) {
        const terms = extractQueryTerms(searchClause);
        queryText = String(terms[0] || '').toLowerCase();
        if (queryText) {
          docs = docs.filter((d) => JSON.stringify(d).toLowerCase().includes(queryText));
        }
      } else if (shouldClauses.length) {
        docs = docs.filter((d) =>
          shouldClauses.some((clause) => {
            if (clause.terms?.cve_id) {
              return clause.terms.cve_id.includes(d.cve_id);
            }
            if (clause.multi_match?.query) {
              return JSON.stringify(d).toLowerCase().includes(clause.multi_match.query.toLowerCase());
            }
            return false;
          })
        );
      }

      const aggregations = {};
      if (queryBody.aggs) {
        if (queryBody.aggs.avgRiskScore) {
          const scores = docs.map((d) => d.riskScore).filter((s) => Number.isFinite(s));
          aggregations.avgRiskScore = {
            value: scores.length ? scores.reduce((a, b) => a + b, 0) / scores.length : null
          };
        }
        if (queryBody.aggs.maxRiskScore) {
          const scores = docs.map((d) => d.riskScore).filter((s) => Number.isFinite(s));
          aggregations.maxRiskScore = {value: scores.length ? Math.max(...scores) : null};
        }
        if (queryBody.aggs.totalAssets) {
          aggregations.totalAssets = {
            value: docs.reduce((sum, d) => sum + (d.assetsCount || 0), 0)
          };
        }
        for (const [aggKey, sevName] of [
          ['criticalFindings', 'Critical'],
          ['highFindings', 'High'],
          ['mediumFindings', 'Medium'],
          ['lowFindings', 'Low']
        ]) {
          if (queryBody.aggs[aggKey]) {
            aggregations[aggKey] = {
              value: docs.reduce((sum, d) => sum + (d.severityCounts?.[sevName] || 0), 0)
            };
          }
        }
        if (queryBody.aggs.kevNested) {
          aggregations.kevNested = {
            kevOnly: {
              reports: {
                doc_count: docs.filter((d) => d.findings?.some((f) => f.kev)).length
              }
            }
          };
        }
        const bucketTop = (extractor, nestedShape = false) => {
          const counts = new Map();
          for (const d of docs) {
            for (const key of new Set(extractor(d).filter(Boolean))) {
              counts.set(key, (counts.get(key) || 0) + 1);
            }
          }
          return {
            buckets: [...counts.entries()]
              .sort((a, b) => b[1] - a[1])
              .slice(0, 5)
              .map(([key, doc_count]) =>
                nestedShape
                  ? {key, doc_count, reportCount: {doc_count}}
                  : {key, doc_count}
              )
          };
        };
        if (queryBody.aggs.findingsAgg) {
          aggregations.findingsAgg = {
            topCves: bucketTop((d) => (d.findings || []).map((f) => f.cveId), true),
            topSoftware: bucketTop((d) => (d.findings || []).map((f) => f.software), true)
          };
        }
        if (queryBody.aggs.assetsAgg) {
          aggregations.assetsAgg = {
            topHosts: bucketTop((d) => (d.assetSummaries || []).map((a) => a.hostname), true)
          };
        }
        if (queryBody.aggs.bySeverity) {
          aggregations.bySeverity = bucketTop((d) => [d.severity]);
        }
        if (queryBody.aggs.kevCount) {
          aggregations.kevCount = {
            doc_count: docs.filter((d) => d.known_exploited === true).length
          };
        }
      }

      if (postFilters.length) {
        docs = applyFilters(docs, postFilters);
      }

      if (indexName.includes('cve')) {
        docs.sort((a, b) => Number(b.cvss_score || 0) - Number(a.cvss_score || 0));
      } else {
        docs.sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt));
      }

      const from = Number(queryBody.from || 0);
      const size = Number(queryBody.size ?? 50);
      const pageDocs = size === 0 ? [] : docs.slice(from, from + size);

      return json(200, {
        hits: {
          total: {value: docs.length},
          hits: pageDocs.map((doc) => {
            const inner_hits = {};
            if (queryText) {
              const findOffsets = (arr) =>
                (arr || [])
                  .map((item, idx) =>
                    JSON.stringify(item).toLowerCase().includes(queryText) ? idx : -1
                  )
                  .filter((idx) => idx >= 0);

              const fOffsets = findOffsets(doc.findings);
              const uOffsets = findOffsets(doc.unmatched);
              const aOffsets = findOffsets(doc.assetSummaries);

              inner_hits.matched_findings = {
                hits: {
                  hits: fOffsets.map((offset) => ({
                    _nested: {field: 'findings', offset},
                    ...(doc.findings[offset]?.os?.toLowerCase().includes(queryText)
                      ? {highlight: {'findings.os': [`[[MATCH]]${doc.findings[offset].os}[[/MATCH]]`]}}
                      : {})
                  }))
                }
              };
              inner_hits.matched_unmatched = {
                hits: {
                  hits: uOffsets.map((offset) => ({
                    _nested: {field: 'unmatched', offset},
                    ...(doc.unmatched[offset]?.os?.toLowerCase().includes(queryText)
                      ? {highlight: {'unmatched.os': [`[[MATCH]]${doc.unmatched[offset].os}[[/MATCH]]`]}}
                      : {})
                  }))
                }
              };
              inner_hits.matched_assets = {
                hits: {
                  hits: aOffsets.map((offset) => ({
                    _nested: {field: 'assetSummaries', offset}
                  }))
                }
              };
            }

            return {
              _id: doc.id,
              _source: doc,
              ...(Object.keys(inner_hits).length ? {inner_hits} : {}),
              ...(queryBody.highlight && queryText
                ? {
                    highlight: {
                      ...(doc.fileName?.toLowerCase().includes(queryText)
                        ? {fileName: [`[[MATCH]]${doc.fileName}[[/MATCH]]`]}
                        : {}),
                      ...(doc.description?.toLowerCase().includes(queryText)
                        ? {description: [`[[MATCH]]${doc.description}[[/MATCH]]`]}
                        : {})
                    }
                  }
                : {})
            };
          })
        },
        ...(Object.keys(aggregations).length ? {aggregations} : {})
      });
    }

    return json(404, {error: 'Unhandled test OpenSearch route'});
  });

  await new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      serverUrl = `http://127.0.0.1:${addr.port}`;
      resolve();
    });
  });
});

beforeEach(async () => {
  requests = [];
  indexes = new Map();
  resetOpenSearchEnv();
  const logsCollection = await logs();
  const postsCollection = await posts();
  assert.equal(logsCollection.dbName, 'final_project_test');
  assert.equal(postsCollection.dbName, 'final_project_test');
  await logsCollection.deleteMany({});
  await postsCollection.deleteMany({});
});

afterEach(() => {
  resetOpenSearchEnv();
});

after(async () => {
  await closeConnection();
  await new Promise((resolve) => server.close(resolve));
});

test('OpenSearch gracefully falls back to MongoDB when OPENSEARCH_URL is not configured', async () => {
  assert.equal(getOpenSearchConfig(), null);
  const status = await getOpenSearchStatus();
  assert.equal(status.configured, false);
  assert.equal(status.connected, false);
  assert.equal(status.mode, 'mongodb-fallback');

  const saved = await ingest_log_analysis({
    fileName: 'fallback-only.json',
    payload: SAMPLE_LOG_PAYLOAD,
    userId: 'user-os-1'
  });
  assert.equal(saved.opensearch.skipped, true);

  const result = await get_log_analyses_with_source({userId: 'user-os-1'});
  assert.equal(result.searchBackend, 'mongodb');
  assert.equal(result.analyses.length, 1);
});

test('OpenSearch builds Basic/ApiKey auth headers and handles explicit index creation, indexing, search, and delete', async () => {
  process.env.OPENSEARCH_URL = `${serverUrl}/`;
  process.env.OPENSEARCH_LOG_INDEX = 'custom-siem-logs';
  process.env.OPENSEARCH_USERNAME = 'admin';
  process.env.OPENSEARCH_PASSWORD = 'secret-password';

  const config = getOpenSearchConfig();
  assert.equal(config.url, serverUrl);
  assert.equal(config.index, 'custom-siem-logs');
  assert.equal(
    config.headers.Authorization,
    `Basic ${Buffer.from('admin:secret-password').toString('base64')}`
  );

  const saved = await ingest_log_analysis({
    fileName: 'aws-edge.json',
    payload: SAMPLE_LOG_PAYLOAD,
    userId: 'alice-os'
  });

  assert.equal(saved.opensearch.indexed, true);
  assert.equal(saved.opensearch.index, 'custom-siem-logs');

  const createReq = requests.find((r) => r.method === 'PUT' && r.path === '/custom-siem-logs');
  assert.ok(createReq);
  assert.deepEqual(JSON.parse(createReq.body), LOG_INDEX_MAPPING);

  const status = await getOpenSearchStatus();
  assert.equal(status.configured, true);
  assert.equal(status.connected, true);
  assert.equal(status.indexExists, true);
  assert.equal(status.documentCount, 1);
  assert.equal(status.mode, 'opensearch');

  const searchRes = await get_log_analyses_with_source({
    userId: 'alice-os',
    search: 'web-prod-01',
    severity: 'critical'
  });
  assert.equal(searchRes.searchBackend, 'opensearch');
  assert.equal(searchRes.analyses.length, 1);
  assert.equal(searchRes.analyses[0].fileName, 'aws-edge.json');

  //verify user isolation
  const bobRes = await searchLogAnalyses({userId: 'bob-os', search: 'web-prod-01'});
  assert.equal(bobRes.length, 0);

  await delete_log_analysis(saved._id, 'alice-os');
  const afterDeleteStatus = await getOpenSearchStatus();
  assert.equal(afterDeleteStatus.documentCount, 0);
});

test('sync_logs_to_opensearch bulk indexes existing MongoDB analyses into OpenSearch', async () => {
  //first ingest while OpenSearch is disabled
  const preExisting = await ingest_log_analysis({
    fileName: 'preexisting-mongo.json',
    payload: SAMPLE_LOG_PAYLOAD,
    userId: 'migrator-1'
  });
  assert.equal(preExisting.opensearch.skipped, true);

  //now enable OpenSearch (e.g., turning on local Docker or AWS OpenSearch)
  process.env.OPENSEARCH_URL = serverUrl;
  process.env.OPENSEARCH_API_KEY = 'os-test-api-key';

  const syncResult = await sync_logs_to_opensearch({userId: 'migrator-1'});
  assert.equal(syncResult.configured, true);
  assert.equal(syncResult.total, 1);
  assert.equal(syncResult.indexed, 1);
  assert.equal(syncResult.errors, 0);

  const bulkReq = requests.find((r) => r.method === 'POST' && r.path === '/_bulk');
  assert.ok(bulkReq);
  assert.equal(bulkReq.auth, 'ApiKey os-test-api-key');
  assert.equal(bulkReq.contentType, 'application/x-ndjson');

  const postSyncList = await get_log_analyses_with_source({userId: 'migrator-1'});
  assert.equal(postSyncList.searchBackend, 'opensearch');
  assert.equal(postSyncList.analyses.length, 1);
  assert.equal(postSyncList.analyses[0].opensearch.indexed, true);
});

test('OpenSearch returns matchedHighlights, supports kevOnly + pagination, and computes SIEM analytics', async () => {
  process.env.OPENSEARCH_URL = serverUrl;

  await ingest_log_analysis({
    fileName: 'edge-alpha.json',
    payload: SAMPLE_LOG_PAYLOAD,
    userId: 'analyst-1'
  });
  await ingest_log_analysis({
    fileName: 'clean-beta.json',
    payload: {
      assets: [
        {
          hostname: 'clean-node-01',
          os: 'Ubuntu 24.04',
          software: [{name: 'OpenSSH', version: '9.8p1'}]
        }
      ]
    },
    userId: 'analyst-1'
  });

  const kevPage = await get_log_analyses_with_source({
    userId: 'analyst-1',
    search: 'edge-alpha',
    kevOnly: true,
    page: 1,
    limit: 1
  });
  assert.equal(kevPage.searchBackend, 'opensearch');
  assert.equal(kevPage.total, 1);
  assert.equal(kevPage.analyses.length, 1);
  assert.equal(kevPage.analyses[0].fileName, 'edge-alpha.json');
  assert.ok(kevPage.analyses[0].matchedHighlights?.length >= 1);
  assert.ok(kevPage.analyses[0].matchedHighlights[0].snippet.includes('[[MATCH]]'));

  const analytics = await get_log_analytics({userId: 'analyst-1'});
  assert.equal(analytics.source, 'opensearch');
  assert.equal(analytics.totalReports, 2);
  assert.equal(analytics.kevReports, 1);
  assert.equal(analytics.totalAssets, 3);
  assert.ok(analytics.topCves.length >= 1);
  assert.ok(analytics.topHosts.some((h) => h.key === 'web-prod-01'));

  //verify MongoDB fallback for analytics when OpenSearch is turned off
  resetOpenSearchEnv();
  const fallbackAnalytics = await get_log_analytics({userId: 'analyst-1'});
  assert.equal(fallbackAnalytics.source, 'mongodb');
  assert.equal(fallbackAnalytics.totalReports, 2);
  assert.equal(fallbackAnalytics.kevReports, 1);
});

test('CVE posts sync to OpenSearch, support faceted search, and accelerate build_cve_catalog', async () => {
  const postsCollection = await posts();
  await postsCollection.insertMany([
    {
      _id: new ObjectId(),
      title: 'CVE-2024-9999',
      cve: {
        cve_id: 'CVE-2024-9999',
        description: 'Remote execution vulnerability in CustomProxyServer 1.x',
        severity: 'CRITICAL',
        cvss_score: 9.8,
        known_exploited: true,
        published_date: '2024-08-15T00:00:00Z',
        affected_products: [{criteria: 'cpe:2.3:a:vendor:customproxyserver:*:*:*:*:*:*:*:*'}],
        references: []
      },
      comments: [],
      upvotes: [],
      downvotes: [],
      watchlist: []
    },
    {
      _id: new ObjectId(),
      title: 'CVE-2023-1111',
      cve: {
        cve_id: 'CVE-2023-1111',
        description: 'Minor info leak in OtherTool',
        severity: 'LOW',
        cvss_score: 3.1,
        known_exploited: false,
        published_date: '2023-01-10T00:00:00Z',
        affected_products: [],
        references: []
      },
      comments: [],
      upvotes: [],
      downvotes: [],
      watchlist: []
    }
  ]);

  process.env.OPENSEARCH_URL = serverUrl;
  process.env.OPENSEARCH_CVE_INDEX = 'test-cve-posts';

  const syncRes = await sync_cves_to_opensearch();
  assert.equal(syncRes.configured, true);
  assert.equal(syncRes.total, 2);
  assert.equal(syncRes.indexed, 2);
  assert.equal(syncRes.errors, 0);

  const cveCreateReq = requests.find((r) => r.method === 'PUT' && r.path === '/test-cve-posts');
  assert.ok(cveCreateReq);
  assert.deepEqual(JSON.parse(cveCreateReq.body), CVE_INDEX_MAPPING);

  const searchRes = await search_cve_posts({
    search: 'CustomProxyServer',
    severity: 'CRITICAL',
    kevOnly: true,
    minScore: 9
  });
  assert.equal(searchRes.backend, 'opensearch');
  assert.equal(searchRes.total, 1);
  assert.equal(searchRes.posts[0].cve.cve_id, 'CVE-2024-9999');
  assert.ok(searchRes.posts[0].matchedHighlights.length >= 1);

  const catalog = await build_cve_catalog(['CustomProxyServer']);
  assert.ok(catalog.some((item) => item.cveId === 'CVE-2024-9999'));
});

test('OpenSearch queries nested findings.os / unmatched.os, returns matchedOffsets, and short-circuits on failures', async () => {
  process.env.OPENSEARCH_URL = serverUrl;

  await ingest_log_analysis({
    fileName: 'mixed-fleet.json',
    payload: {
      assets: [
        {
          hostname: 'win-dc-01',
          os: 'Windows Server 2022',
          software: [
            {name: 'Log4j', version: '2.14.1'},
            {name: 'OpenSSH', version: '9.6p1'}
          ]
        },
        {
          hostname: 'linux-web-01',
          os: 'Ubuntu 22.04',
          software: [{name: 'curl', version: '8.5.0'}]
        }
      ]
    },
    userId: 'os-analyst'
  });

  const hits = await searchLogAnalyses({userId: 'os-analyst', search: 'Windows'});
  assert.equal(hits.length, 1);
  assert.equal(hits[0].fileName, 'mixed-fleet.json');
  assert.ok(hits[0].matchedOffsets?.findings?.length >= 1);
  assert.ok(hits[0].matchedOffsets?.unmatched?.length >= 1);
  assert.ok(hits[0].matchedOffsets?.assets?.includes(0));
  assert.ok(!hits[0].matchedOffsets?.assets?.includes(1));

  const searchReq = requests.find(
    (r) => r.method === 'POST' && r.path.endsWith('/_search') && r.body.includes('Windows')
  );
  assert.ok(searchReq);
  const parsedBody = JSON.parse(searchReq.body);
  const shouldArr = parsedBody.query.bool.must[0].bool.should;
  assert.ok(shouldArr.some((s) => s.nested?.path === 'findings'));
  assert.ok(shouldArr.some((s) => s.nested?.path === 'unmatched'));
  assert.equal(parsedBody.sort[0], '_score');

  //verify circuit breaker opens after consecutive connection failures
  process.env.OPENSEARCH_URL = 'http://127.0.0.1:1';
  resetEnsuredIndexesCache();
  assert.equal(isOpenSearchCircuitOpen('http://127.0.0.1:1'), false);
  await searchLogAnalyses({userId: 'os-analyst', search: 'Windows'});
  await searchLogAnalyses({userId: 'os-analyst', search: 'Windows'});
  assert.equal(isOpenSearchCircuitOpen('http://127.0.0.1:1'), true);
});

test('CVE post_filter keeps facet counts across all severities and schema upgrades outdated v1 indexes', async () => {
  const postsCollection = await posts();
  await postsCollection.insertMany([
    {
      _id: new ObjectId(),
      title: 'CVE-2025-1000',
      cve: {
        cve_id: 'CVE-2025-1000',
        description: 'FacetTest software critical issue',
        severity: 'CRITICAL',
        cvss_score: 9.8,
        known_exploited: true,
        published_date: '2025-01-01T00:00:00Z',
        affected_products: [],
        references: []
      },
      comments: [],
      upvotes: [],
      downvotes: [],
      watchlist: []
    },
    {
      _id: new ObjectId(),
      title: 'CVE-2025-2000',
      cve: {
        cve_id: 'CVE-2025-2000',
        description: 'FacetTest software low issue',
        severity: 'LOW',
        cvss_score: 2.5,
        known_exploited: false,
        published_date: '2025-01-02T00:00:00Z',
        affected_products: [],
        references: []
      },
      comments: [],
      upvotes: [],
      downvotes: [],
      watchlist: []
    }
  ]);

  //seed an outdated v1 index (no _meta.schemaVersion)
  indexes.set('upgrade-cve-posts', {
    mapping: {mappings: {properties: {cve_id: {type: 'keyword'}}}},
    docs: new Map()
  });

  process.env.OPENSEARCH_URL = serverUrl;
  process.env.OPENSEARCH_CVE_INDEX = 'upgrade-cve-posts';

  const syncRes = await sync_cves_to_opensearch();
  assert.equal(syncRes.indexed, 2);
  assert.equal(
    indexes.get('upgrade-cve-posts')?.mapping?.mappings?._meta?.schemaVersion,
    2
  );

  const filtered = await search_cve_posts({
    search: 'FacetTest',
    severity: 'CRITICAL'
  });
  assert.equal(filtered.total, 1);
  assert.equal(filtered.facets.severity.CRITICAL, 1);
  assert.equal(filtered.facets.severity.LOW, 1);
});
