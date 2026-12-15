import {after, afterEach, beforeEach, test} from 'node:test';
import assert from 'node:assert/strict';
import {ObjectId} from 'mongodb';
import {logs} from '../mongodb/mongoCollections.js';
import {closeConnection} from '../mongodb/mongoConnections.js';
import {
  delete_log_analysis,
  get_log_analyses_with_source,
  get_log_analytics,
  get_log_analysis_by_id,
  ingest_log_analysis,
  sync_logs_to_opensearch
} from '../mongodb/logs.js';
import {
  GUEST_COOKIE_NAME,
  createGuestSession,
  formatGuestSetCookie,
  parseCookieHeader,
  verifyGuestSessionToken
} from '../logs/guestSession.js';
import {SAMPLE_LOG_PAYLOAD} from '../logs/analyze.js';
import {
  deleteIndexedLogAnalysis,
  getOpenSearchStatus,
  searchLogAnalyses
} from '../opensearch/logIndex.js';

let prevSecret;

beforeEach(async () => {
  prevSecret = process.env.GUEST_SESSION_SECRET;
  process.env.GUEST_SESSION_SECRET = 'test-guest-secret-key';
  const logsCollection = await logs();
  assert.equal(logsCollection.dbName, 'final_project_test');
  await logsCollection.deleteMany({});
});

afterEach(() => {
  if (prevSecret === undefined) {
    delete process.env.GUEST_SESSION_SECRET;
  } else {
    process.env.GUEST_SESSION_SECRET = prevSecret;
  }
});

after(async () => {
  await closeConnection();
});

test('signed guest session tokens verify validly and reject tampering', () => {
  const {guestId, token} = createGuestSession();
  assert.match(guestId, /^guest:/);
  assert.equal(verifyGuestSessionToken(token), guestId);

  const cookieHeader = `other=123; ${GUEST_COOKIE_NAME}=${encodeURIComponent(token)}`;
  const parsed = parseCookieHeader(cookieHeader);
  assert.equal(verifyGuestSessionToken(parsed), guestId);

  const setCookie = formatGuestSetCookie(token, {secure: true});
  assert.ok(setCookie.includes('HttpOnly'));
  assert.ok(setCookie.includes('SameSite=Lax'));
  assert.ok(setCookie.includes('Secure'));

  //tampering with guest ID or signature must fail verification
  const [, sig] = token.split('.');
  assert.equal(verifyGuestSessionToken(`guest:00000000-0000-0000-0000-000000000000.${sig}`), null);
  assert.equal(verifyGuestSessionToken(`${guestId}.invalid-signature`), null);
  assert.equal(verifyGuestSessionToken('not-a-valid-token'), null);

  //rotating secret invalidates old tokens
  process.env.GUEST_SESSION_SECRET = 'different-secret';
  assert.equal(verifyGuestSessionToken(token), null);
});

test('guests are isolated from other guests and from legacy unowned logs', async () => {
  const guestA = createGuestSession().guestId;
  const guestB = createGuestSession().guestId;

  const savedA = await ingest_log_analysis({
    fileName: 'guest-a.json',
    payload: SAMPLE_LOG_PAYLOAD,
    userId: guestA
  });
  const savedB = await ingest_log_analysis({
    fileName: 'guest-b.json',
    payload: SAMPLE_LOG_PAYLOAD,
    userId: guestB
  });

  //insert a legacy unowned (userId: null) record directly in DB
  const logsCollection = await logs();
  const legacyId = new ObjectId();
  await logsCollection.insertOne({
    _id: legacyId,
    fileName: 'legacy-null.json',
    userId: null,
    assetsCount: 1,
    assetSummaries: [],
    findings: [],
    unmatched: [],
    severityCounts: {Critical: 0, High: 0, Medium: 0, Low: 0, Unknown: 0},
    riskScore: null,
    createdAt: new Date()
  });

  //Guest A only sees Guest A's logs; Guest B only sees Guest B's logs
  const listA = await get_log_analyses_with_source({userId: guestA});
  assert.equal(listA.analyses.length, 1);
  assert.equal(listA.analyses[0]._id, savedA._id);

  const listB = await get_log_analyses_with_source({userId: guestB});
  assert.equal(listB.analyses.length, 1);
  assert.equal(listB.analyses[0]._id, savedB._id);

  //null/empty userId returns nothing instead of leaking shared guest logs
  const listNull = await get_log_analyses_with_source({userId: null});
  assert.equal(listNull.analyses.length, 0);

  //Cross-guest read/delete and legacy null-owner access are blocked
  await assert.rejects(get_log_analysis_by_id(savedA._id, guestB), {status: 403});
  await assert.rejects(delete_log_analysis(savedA._id, guestB), {status: 403});
  await assert.rejects(get_log_analysis_by_id(legacyId.toString(), guestA), {status: 403});
  await assert.rejects(delete_log_analysis(legacyId.toString(), guestA), {status: 403});

  //Missing owner identity is rejected with 401
  await assert.rejects(
    ingest_log_analysis({fileName: 'anon.json', payload: SAMPLE_LOG_PAYLOAD, userId: null}),
    {status: 401}
  );
  await assert.rejects(get_log_analysis_by_id(savedA._id, null), {status: 401});
  await assert.rejects(delete_log_analysis(savedA._id, undefined), {status: 401});
  await assert.rejects(sync_logs_to_opensearch({userId: null}), {status: 401});
});

test('OpenSearch search never queries unowned logs when userId is missing', async () => {
  process.env.OPENSEARCH_URL = 'http://127.0.0.1:9999';
  const hits = await searchLogAnalyses({userId: null, search: 'OpenSSH'});
  assert.deepEqual(hits, []);
  delete process.env.OPENSEARCH_URL;
});

test('get_log_analytics isolates metrics per guest and never mixes reports across guests', async () => {
  const guestA = createGuestSession().guestId;
  const guestB = createGuestSession().guestId;

  await ingest_log_analysis({
    fileName: 'a-only.json',
    payload: SAMPLE_LOG_PAYLOAD,
    userId: guestA
  });

  const analyticsA = await get_log_analytics({userId: guestA});
  assert.equal(analyticsA.totalReports, 1);

  const analyticsB = await get_log_analytics({userId: guestB});
  assert.equal(analyticsB.totalReports, 0);
  assert.equal(analyticsB.totalFindings, 0);

  const analyticsNull = await get_log_analytics({userId: null});
  assert.equal(analyticsNull.totalReports, 0);
});

test('getOpenSearchStatus and deleteIndexedLogAnalysis scope counts and deletes by userId', async () => {
  process.env.OPENSEARCH_URL = 'http://127.0.0.1:9999';
  const calls = [];
  const mockFetch = async (url, options = {}) => {
    calls.push({url, method: options.method || 'GET', body: options.body || ''});
    if (url.endsWith('/_cluster/health')) {
      return {ok: true, status: 200, json: async () => ({cluster_name: 'test', status: 'green'})};
    }
    if (url.includes('/_count')) {
      return {ok: true, status: 200, json: async () => ({count: 2})};
    }
    if (url.includes('/_delete_by_query')) {
      return {ok: true, status: 200, json: async () => ({deleted: 1})};
    }
    return {ok: true, status: 200, json: async () => ({})};
  };

  //missing userId must not leak global count
  const anonStatus = await getOpenSearchStatus({userId: null, fetchFn: mockFetch});
  assert.equal(anonStatus.documentCount, 0);
  assert.ok(!calls.some((c) => c.url.includes('/_count')));

  //valid userId sends scoped POST _count query
  const scopedStatus = await getOpenSearchStatus({userId: 'guest:test-a', fetchFn: mockFetch});
  assert.equal(scopedStatus.documentCount, 2);
  const countCall = calls.find((c) => c.url.includes('/_count'));
  assert.equal(countCall.method, 'POST');
  assert.ok(countCall.body.includes('guest:test-a'));

  //scoped delete uses _delete_by_query filtered by userId + id
  await deleteIndexedLogAnalysis('doc-123', {userId: 'guest:test-a', fetchFn: mockFetch});
  const delCall = calls.find((c) => c.url.includes('/_delete_by_query'));
  assert.ok(delCall);
  assert.ok(delCall.body.includes('guest:test-a'));
  assert.ok(delCall.body.includes('doc-123'));

  delete process.env.OPENSEARCH_URL;
});

test('production requires a configured GUEST_SESSION_SECRET of at least 16 chars', () => {
  const prevNodeEnv = process.env.NODE_ENV;
  const savedSecret = process.env.GUEST_SESSION_SECRET;
  try {
    process.env.NODE_ENV = 'production';
    delete process.env.GUEST_SESSION_SECRET;
    assert.throws(() => createGuestSession(), /GUEST_SESSION_SECRET must be set/);

    process.env.GUEST_SESSION_SECRET = 'too-short';
    assert.throws(() => createGuestSession(), /at least 16 characters/);
  } finally {
    process.env.NODE_ENV = prevNodeEnv;
    process.env.GUEST_SESSION_SECRET = savedSecret;
  }
});
