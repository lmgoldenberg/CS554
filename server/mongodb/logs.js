import { ObjectId } from 'mongodb';
import { logs, posts } from './mongoCollections.js';
import {
  BUILTIN_CVE_CATALOG,
  VERSION_RULES,
  analyzeLogs,
  normalizeSeverity,
  validateLogPayload
} from '../logs/analyze.js';
import { lookupNvdForProduct } from '../nvd/cveLookup.js';
import {
  LOG_INDEX_MAPPING,
  deleteIndexedLogAnalysis,
  ensureLogIndex,
  getLogAnalytics,
  getOpenSearchStatus,
  indexLogAnalysis,
  pruneOrphanedLogAnalyses,
  reindexLogAnalyses,
  searchLogAnalysesWithMeta
} from '../opensearch/logIndex.js';
import { getOpenSearchConfig } from '../opensearch/client.js';
import {
  matchCvePostsForSoftware,
  reindexCvePosts
} from '../opensearch/cveIndex.js';

function escapeRegex(text) {
  return text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function serializeLogDoc(doc) {
  if (!doc) return null;
  return {
    ...doc,
    _id: doc._id.toString()
  };
}

function assertValidOwnerId(userId) {
  if (typeof userId !== 'string' || !userId.trim()) {
    throw { status: 401, error: 'Authentication or a valid guest session is required' };
  }
  return userId.trim();
}

function postToCatalogItem(post, base = {}) {
  const cve = post?.cve;
  if (!cve?.cve_id) return null;
  const dbSeverity = normalizeSeverity(cve.severity);
  const dbScore = Number(cve.cvss_score);
  const hasValidDbDesc =
    typeof cve.description === 'string' &&
    cve.description.trim() &&
    cve.description !== 'No English description available.';

  return {
    ...base,
    cveId: cve.cve_id,
    postId: post._id.toString(),
    title: base.title || post.title || cve.cve_id,
    product: base.product || '',
    vendor: base.vendor || '',
    score: Number.isFinite(dbScore) ? dbScore : base.score ?? 0,
    severity: dbSeverity !== 'Unknown' ? dbSeverity : base.severity ?? 'Unknown',
    publishedDate: cve.published_date || base.publishedDate || '',
    kev: Boolean(cve.known_exploited) || Boolean(base.kev),
    description: hasValidDbDesc ? cve.description : base.description || '',
    mitigation: cve.mitigation || base.mitigation || '',
    affectedProducts: Array.isArray(cve.affected_products) ? cve.affected_products : [],
    fromNvdOrPosts: true
  };
}

//pulls matching cves from our posts collection (both rule CVEs and any NVD/product matches in MongoDB) and merges them with the built-in catalog
export async function build_cve_catalog(softwareNames = []) {
  const builtinById = new Map(BUILTIN_CVE_CATALOG.map((item) => [item.cveId, item]));
  const ruleIds = [...new Set(VERSION_RULES.map((rule) => rule.cveId))];

  const cleanNames = [...new Set(softwareNames)]
    .filter((name) => typeof name === 'string' && name.trim().length >= 2)
    .slice(0, 40);

  let dbPosts = [];
  try {
    const osPosts = await matchCvePostsForSoftware(cleanNames, ruleIds);
    if (Array.isArray(osPosts) && osPosts.length > 0) {
      dbPosts = osPosts;
    } else {
      const postsCollection = await posts();
      const orClauses = [{ 'cve.cve_id': { $in: ruleIds } }];

      if (cleanNames.length) {
        const namePattern = cleanNames.map((n) => escapeRegex(n.trim())).join('|');
        const rx = new RegExp(namePattern, 'i');
        orClauses.push({ 'cve.description': rx });
        orClauses.push({ 'cve.affected_products.criteria': rx });
        orClauses.push({ 'cve.affected_products.product': rx });
        orClauses.push({ 'cve.affected_products.packageName': rx });
      }

      dbPosts = await postsCollection.find({ $or: orClauses }).limit(200).toArray();
    }
  } catch {
    //if posts isn't populated yet i still want log ingestion to work using the built-in catalog
    dbPosts = [];
  }

  const merged = new Map(builtinById);
  for (const post of dbPosts) {
    const cve = post?.cve;
    if (!cve?.cve_id) continue;
    //posts.js doesn't store mitigation steps or product/vendor names yet, so i pull those from the built-in catalog when we have them
    const base = builtinById.get(cve.cve_id) || {};
    const item = postToCatalogItem(post, base);
    if (item) {
      merged.set(cve.cve_id, item);
    }
  }

  return [...merged.values()];
}

//saves newly matched NVD CVEs into our posts collection 
let postsCveIdIndexReady = false;

async function cacheNvdMatchesInPosts(matches) {
  if (!matches.length) return [];
  const postsCollection = await posts();

  if (!postsCveIdIndexReady) {
    try {
      await postsCollection.createIndex({ 'cve.cve_id': 1 });
    } catch {
      //ignore index creation errors on restricted/mock collections
    }
    postsCveIdIndexReady = true;
  }

  const cveIds = [...new Set(matches.map((item) => item.cveId).filter(Boolean))];
  const existingDocs = cveIds.length
    ? await postsCollection.find({ 'cve.cve_id': { $in: cveIds } }).toArray()
    : [];
  const existingByCveId = new Map(
    existingDocs.map((doc) => [doc.cve?.cve_id, doc]).filter(([id]) => Boolean(id))
  );

  const enriched = [];
  const postsToIndex = [];
  const bulkOps = [];

  for (const item of matches) {
    const cveDoc = {
      cve_id: item.cveId,
      description: item.description,
      severity: String(item.severity || 'UNKNOWN').toUpperCase(),
      cvss_score: item.score,
      affected_products: item.affectedProducts || [],
      published_date: item.publishedDate || '',
      references: item.references || [],
      known_exploited: Boolean(item.kev),
      ...(item.mitigation ? { mitigation: item.mitigation } : {})
    };

    const existing = existingByCveId.get(item.cveId);
    let postId;
    if (existing) {
      postId = existing._id.toString();
      bulkOps.push({
        updateOne: {
          filter: { _id: existing._id },
          update: {
            $set: {
              'cve.affected_products': cveDoc.affected_products,
              ...(cveDoc.mitigation ? { 'cve.mitigation': cveDoc.mitigation } : {})
            }
          }
        }
      });
      const updatedPost = {
        ...existing,
        cve: {
          ...existing.cve,
          affected_products: cveDoc.affected_products,
          ...(cveDoc.mitigation ? { mitigation: cveDoc.mitigation } : {})
        }
      };
      existingByCveId.set(item.cveId, updatedPost);
      postsToIndex.push(updatedPost);
    } else {
      const newPost = {
        _id: new ObjectId(),
        title: item.cveId,
        cve: cveDoc,
        comments: [],
        upvotes: [],
        downvotes: [],
        watchlist: []
      };
      bulkOps.push({ insertOne: { document: newPost } });
      postId = newPost._id.toString();
      existingByCveId.set(item.cveId, newPost);
      postsToIndex.push(newPost);
    }

    enriched.push({
      ...item,
      postId,
      fromNvdOrPosts: true
    });
  }

  if (bulkOps.length) {
    await postsCollection.bulkWrite(bulkOps, { ordered: false });
  }

  if (postsToIndex.length) {
    await reindexCvePosts(postsToIndex);
  }

  return enriched;
}

//validates the json payload, runs local + MongoDB + optional live NIST NVD matching, saves the report in mongodb, and indexes in opensearch if configured
export async function ingest_log_analysis({
  fileName = 'inventory.json',
  payload,
  userId = null,
  fetchNvd = undefined
}) {
  console.log("CHECKPOINT 1")
  const ownerId = assertValidOwnerId(userId);
  const cleanName =
    typeof fileName === 'string' && fileName.trim()
      ? fileName.trim().slice(0, 255)
      : 'inventory.json';

  const validated = validateLogPayload(payload);
  const allSoftwareNames = validated.assets.flatMap((a) => a.software.map((s) => s.name));

  let catalog = await build_cve_catalog(allSoftwareNames);
  let analysis = analyzeLogs(validated, catalog);
  console.log("CHECKPOINT 2")

  //query live NIST NVD by unique product name (pulling newest CVEs + CPE ranges and caching them into posts)
  const nvdLookup = { queried: 0, matched: 0, rateLimited: false };
  const shouldQueryNvd =
    process.env.NVD_LOOKUP_ENABLED !== 'false' &&
    (process.env.NODE_ENV !== 'test' || typeof fetchNvd === 'function');

  if (shouldQueryNvd && analysis.unmatched.length) {
    const productNames = [];
    const seenProducts = new Set();
    for (const entry of analysis.unmatched) {
      if (entry.status === 'Patched / no match in supported rules') {
        continue;
      }
      const key = entry.software.toLowerCase().trim();
      if (!seenProducts.has(key)) {
        seenProducts.add(key);
        productNames.push(entry.software);
      }
    }
  console.log("CHECKPOINT 3")

    const maxProductQueries = process.env.NVD_API_KEY?.trim() ? 6 : 4;
    const discoveredById = new Map();

    for (const productName of productNames.slice(0, maxProductQueries)) {
      nvdLookup.queried++;
      const res = await lookupNvdForProduct(productName, {
        fetchFn: fetchNvd || fetch
      });
      for (const cveItem of res.cves) {
        discoveredById.set(cveItem.cveId, cveItem);
      }
      if (res.rateLimited) {
        nvdLookup.rateLimited = true;
        break;
      }
    }
  console.log("CHECKPOINT 4")

    if (discoveredById.size > 0) {
      const cached = await cacheNvdMatchesInPosts([...discoveredById.values()]);
      const byId = new Map(catalog.map((c) => [c.cveId, c]));
      for (const item of cached) {
        byId.set(item.cveId, item);
      }
      catalog = [...byId.values()];
      const beforeCount = analysis.findings.length;
      analysis = analyzeLogs(validated, catalog);
      nvdLookup.matched = Math.max(0, analysis.findings.length - beforeCount);
    }
  }
  console.log("CHECKPOINT 5")

  const logsCollection = await logs();
  const doc = {
    fileName: cleanName,
    userId: ownerId,
    assetsCount: analysis.assetsCount,
    assetSummaries: analysis.assetSummaries,
    findings: analysis.findings,
    unmatched: analysis.unmatched,
    severityCounts: analysis.severityCounts,
    riskScore: analysis.riskScore,
    nvdLookup,
    createdAt: new Date(),
    opensearch: { indexed: false, skipped: true }
  };

  const insertInfo = await logsCollection.insertOne(doc);
  if (!insertInfo.acknowledged || !insertInfo.insertedId) {
    throw { status: 500, error: 'Failed to store log analysis' };
  }
  console.log("CHECKPOINT 6")

  const saved = serializeLogDoc({ ...doc, _id: insertInfo.insertedId });
  const opensearchResult = await indexLogAnalysis(saved);
  saved.opensearch = opensearchResult;

  await logsCollection.updateOne(
    { _id: insertInfo.insertedId },
    { $set: { opensearch: opensearchResult } }
  );
  console.log("CHECKPOINT 7")

  return saved;
}

//grabs saved log analyses along with pagination metadata and which backend fulfilled the search
export async function get_log_analyses_with_source({
  userId = null,
  search = '',
  severity = '',
  kevOnly = false,
  sort = '',
  page = 1,
  limit = 50
} = {}) {
  const safePage = Math.max(1, Number.isFinite(Number(page)) ? Math.floor(Number(page)) : 1);
  const safeLimit = Math.min(100, Math.max(1, Number.isFinite(Number(limit)) ? Math.floor(Number(limit)) : 50));
  const from = (safePage - 1) * safeLimit;

  if (typeof userId !== 'string' || !userId.trim()) {
    return { analyses: [], total: 0, page: safePage, limit: safeLimit, searchBackend: 'mongodb' };
  }
  const ownerId = userId.trim();

  const osResult = await searchLogAnalysesWithMeta({
    userId: ownerId,
    search,
    severity,
    kevOnly: Boolean(kevOnly),
    sort,
    from,
    size: safeLimit
  });
  if (osResult) {
    return {
      analyses: osResult.analyses,
      total: osResult.total,
      page: safePage,
      limit: safeLimit,
      searchBackend: 'opensearch'
    };
  }

  const logsCollection = await logs();
  const query = { userId: ownerId };

  if (severity && severity !== 'All severities') {
    query['findings.severity'] = normalizeSeverity(severity);
  }
  if (kevOnly) {
    query['findings.kev'] = true;
  }

  if (typeof search === 'string' && search.trim()) {
    const rx = new RegExp(escapeRegex(search.trim()), 'i');
    query.$or = [
      { fileName: rx },
      { 'assetSummaries.hostname': rx },
      { 'assetSummaries.os': rx },
      { 'findings.cveId': rx },
      { 'findings.software': rx },
      { 'findings.os': rx },
      { 'findings.title': rx },
      { 'findings.description': rx },
      { 'findings.mitigation': rx },
      { 'unmatched.software': rx },
      { 'unmatched.os': rx }
    ];
  }

  const mongoSort = sort === 'risk' ? { riskScore: -1, createdAt: -1 } : { createdAt: -1 };

  const [total, docs] = await Promise.all([
    logsCollection.countDocuments(query),
    logsCollection.find(query).sort(mongoSort).skip(from).limit(safeLimit).toArray()
  ]);

  return {
    analyses: docs.map(serializeLogDoc),
    total,
    page: safePage,
    limit: safeLimit,
    searchBackend: 'mongodb'
  };
}

//grabs the 50 most recent log analyses 
export async function get_log_analyses({ userId = null, search = '', severity = '', kevOnly = false, sort = '' } = {}) {
  const { analyses } = await get_log_analyses_with_source({ userId, search, severity, kevOnly, sort });
  return analyses;
}

function topBucketsFromCounts(countsMap, limit = 5) {
  return [...countsMap.entries()]
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .slice(0, limit)
    .map(([key, count]) => ({ key, count }));
}

//computes cross-report SIEM analytics using OpenSearch aggregations with automatic MongoDB fallback
export async function get_log_analytics({ userId = null, fetchFn = fetch } = {}) {
  if (typeof userId !== 'string' || !userId.trim()) {
    return {
      totalReports: 0,
      avgRiskScore: 0,
      maxRiskScore: 0,
      totalAssets: 0,
      kevReports: 0,
      severityTotals: { Critical: 0, High: 0, Medium: 0, Low: 0 },
      totalFindings: 0,
      topCves: [],
      topSoftware: [],
      topHosts: [],
      source: 'mongodb'
    };
  }
  const ownerId = userId.trim();

  const osAnalytics = await getLogAnalytics({ userId: ownerId, fetchFn });
  if (osAnalytics) {
    return osAnalytics;
  }

  const logsCollection = await logs();
  const docs = await logsCollection.find({ userId: ownerId }).toArray();

  const severityTotals = { Critical: 0, High: 0, Medium: 0, Low: 0 };
  const cveCounts = new Map();
  const softwareCounts = new Map();
  const hostCounts = new Map();

  let riskSum = 0;
  let riskCount = 0;
  let maxRiskScore = 0;
  let totalAssets = 0;
  let kevReports = 0;

  for (const doc of docs) {
    if (Number.isFinite(doc.riskScore)) {
      riskSum += doc.riskScore;
      riskCount++;
      if (doc.riskScore > maxRiskScore) maxRiskScore = doc.riskScore;
    }
    totalAssets += doc.assetsCount || 0;

    for (const sev of ['Critical', 'High', 'Medium', 'Low']) {
      severityTotals[sev] += doc.severityCounts?.[sev] || 0;
    }

    const findings = Array.isArray(doc.findings) ? doc.findings : [];
    if (findings.some((f) => f.kev)) kevReports++;

    const seenCves = new Set();
    const seenSoftware = new Set();
    for (const f of findings) {
      if (f.cveId && !seenCves.has(f.cveId)) {
        seenCves.add(f.cveId);
        cveCounts.set(f.cveId, (cveCounts.get(f.cveId) || 0) + 1);
      }
      if (f.software && !seenSoftware.has(f.software)) {
        seenSoftware.add(f.software);
        softwareCounts.set(f.software, (softwareCounts.get(f.software) || 0) + 1);
      }
    }

    const seenHosts = new Set();
    for (const asset of doc.assetSummaries || []) {
      if (asset.hostname && !seenHosts.has(asset.hostname)) {
        seenHosts.add(asset.hostname);
        hostCounts.set(asset.hostname, (hostCounts.get(asset.hostname) || 0) + 1);
      }
    }
  }

  return {
    totalReports: docs.length,
    avgRiskScore: riskCount ? Math.round((riskSum / riskCount) * 10) / 10 : 0,
    maxRiskScore: Math.round(maxRiskScore * 10) / 10,
    totalAssets,
    kevReports,
    severityTotals,
    totalFindings:
      severityTotals.Critical +
      severityTotals.High +
      severityTotals.Medium +
      severityTotals.Low,
    topCves: topBucketsFromCounts(cveCounts),
    topSoftware: topBucketsFromCounts(softwareCounts),
    topHosts: topBucketsFromCounts(hostCounts),
    source: 'mongodb'
  };
}

async function indexCursorInBatches(cursor, { logsCollection, batchSize = 500, fetchFn = fetch } = {}) {
  let batch = [];
  let total = 0;
  let indexed = 0;
  let errors = 0;
  let index = 'siem-log-analyses';
  let configured = true;
  let reason;

  for await (const doc of cursor) {
    batch.push(doc);
    total++;
    if (batch.length >= batchSize) {
      const serialized = batch.map(serializeLogDoc);
      const res = await reindexLogAnalyses(serialized, { fetchFn });
      configured = res.configured;
      if (res.index) index = res.index;
      if (res.reason) reason = res.reason;
      indexed += res.indexed || 0;
      errors += res.errors || 0;
      if (res.configured && res.indexed > 0 && res.errors === 0) {
        await logsCollection.updateMany(
          { _id: { $in: batch.map((d) => d._id) } },
          { $set: { opensearch: { indexed: true, skipped: false, index: res.index } } }
        );
      }
      batch = [];
      if (!configured) break;
    }
  }

  if (batch.length > 0 && configured) {
    const serialized = batch.map(serializeLogDoc);
    const res = await reindexLogAnalyses(serialized, { fetchFn });
    configured = res.configured;
    if (res.index) index = res.index;
    if (res.reason) reason = res.reason;
    indexed += res.indexed || 0;
    errors += res.errors || 0;
    if (res.configured && res.indexed > 0 && res.errors === 0) {
      await logsCollection.updateMany(
        { _id: { $in: batch.map((d) => d._id) } },
        { $set: { opensearch: { indexed: true, skipped: false, index: res.index } } }
      );
    }
  } else if (total === 0) {
    const res = await reindexLogAnalyses([], { fetchFn });
    configured = res.configured;
    if (res.index) index = res.index;
    if (res.reason) reason = res.reason;
  }

  return { configured, total, indexed, errors, index, ...(reason ? { reason } : {}) };
}

//syncs existing MongoDB log analyses for the current user or guest session into OpenSearch via cursor batching
export async function sync_logs_to_opensearch({ userId = null, fetchFn = fetch, batchSize = 500 } = {}) {
  const ownerId = assertValidOwnerId(userId);
  const config = getOpenSearchConfig();
  const logsCollection = await logs();

  if (!config) {
    const total = await logsCollection.countDocuments({ userId: ownerId });
    return {
      configured: false,
      total,
      indexed: 0,
      errors: 0,
      reason: 'OPENSEARCH_URL is not configured'
    };
  }

  // Upgrade older v1 index schemas cleanly across all owners so no user's logs are lost on upgrade
  const indexRes = await ensureLogIndex({ recreateOnSchemaMismatch: true, fetchFn });
  if (indexRes.created) {
    const allCursor = logsCollection.find({ userId: { $ne: ownerId, $type: 'string' } });
    await indexCursorInBatches(allCursor, { logsCollection, batchSize, fetchFn });
  }

  const ownerCursor = logsCollection.find({ userId: ownerId }).sort({ createdAt: -1 });
  const syncRes = await indexCursorInBatches(ownerCursor, { logsCollection, batchSize, fetchFn });
  const validIds = await logsCollection
    .find({ userId: ownerId }, { projection: { _id: 1 } })
    .map((doc) => doc._id.toString())
    .toArray();
  await pruneOrphanedLogAnalyses(ownerId, validIds, { fetchFn });
  return syncRes;
}

export { getOpenSearchStatus };

//finds a single log analysis by its mongodb _id; returns null if not found 
export async function get_log_analysis_by_id(_id, userId) {
  const ownerId = assertValidOwnerId(userId);
  if (typeof _id !== 'string' || !ObjectId.isValid(_id)) {
    throw { status: 400, error: 'Invalid log analysis ID' };
  }

  const logsCollection = await logs();
  const doc = await logsCollection.findOne({ _id: new ObjectId(_id) });
  if (!doc) return null;

  if (typeof doc.userId !== 'string' || doc.userId !== ownerId) {
    throw { status: 403, error: 'You do not have access to this analysis' };
  }

  return serializeLogDoc(doc);
}

//deletes a log analysis 
export async function delete_log_analysis(_id, userId) {
  const ownerId = assertValidOwnerId(userId);
  if (typeof _id !== 'string' || !ObjectId.isValid(_id)) {
    throw { status: 400, error: 'Invalid log analysis ID' };
  }

  const logsCollection = await logs();
  const existing = await logsCollection.findOne({ _id: new ObjectId(_id) });
  if (!existing) {
    await deleteIndexedLogAnalysis(_id, { userId: ownerId });
    return null;
  }

  if (typeof existing.userId !== 'string' || existing.userId !== ownerId) {
    throw { status: 403, error: 'You do not have access to this analysis' };
  }

  await logsCollection.deleteOne({ _id: new ObjectId(_id) });
  await deleteIndexedLogAnalysis(_id, { userId: ownerId });

  return { deleted: true, _id };
}
