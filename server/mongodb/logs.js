import {ObjectId} from 'mongodb';
import {logs, posts} from './mongoCollections.js';
import {
  BUILTIN_CVE_CATALOG,
  VERSION_RULES,
  analyzeLogs,
  normalizeSeverity,
  validateLogPayload
} from '../logs/analyze.js';
import {lookupNvdForProduct} from '../nvd/cveLookup.js';
import {
  deleteIndexedLogAnalysis,
  indexLogAnalysis,
  searchLogAnalyses
} from '../opensearch/logIndex.js';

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
    const postsCollection = await posts();
    const orClauses = [{'cve.cve_id': {$in: ruleIds}}];

    if (cleanNames.length) {
      const namePattern = cleanNames.map((n) => escapeRegex(n.trim())).join('|');
      const rx = new RegExp(namePattern, 'i');
      orClauses.push({'cve.description': rx});
      orClauses.push({'cve.affected_products.criteria': rx});
    }

    dbPosts = await postsCollection.find({$or: orClauses}).limit(200).toArray();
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

//saves newly matched NVD CVEs into our posts collection so future scans find them in MongoDB and teammates can link/comment on them
async function cacheNvdMatchesInPosts(matches) {
  if (!matches.length) return [];
  const postsCollection = await posts();
  const enriched = [];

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
      ...(item.mitigation ? {mitigation: item.mitigation} : {})
    };

    const existing = await postsCollection.findOne({'cve.cve_id': item.cveId});
    let postId;
    if (existing) {
      postId = existing._id.toString();
      await postsCollection.updateOne(
        {_id: existing._id},
        {
          $set: {
            'cve.affected_products': cveDoc.affected_products,
            ...(cveDoc.mitigation ? {'cve.mitigation': cveDoc.mitigation} : {})
          }
        }
      );
    } else {
      const insertInfo = await postsCollection.insertOne({
        _id: new ObjectId(),
        title: item.cveId,
        cve: cveDoc,
        comments: [],
        upvotes: [],
        downvotes: [],
        watchlist: []
      });
      postId = insertInfo.insertedId.toString();
    }

    enriched.push({
      ...item,
      postId,
      fromNvdOrPosts: true
    });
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
  const cleanName =
    typeof fileName === 'string' && fileName.trim()
      ? fileName.trim().slice(0, 255)
      : 'inventory.json';

  const validated = validateLogPayload(payload);
  const allSoftwareNames = validated.assets.flatMap((a) => a.software.map((s) => s.name));

  let catalog = await build_cve_catalog(allSoftwareNames);
  let analysis = analyzeLogs(validated, catalog);

  //query live NIST NVD by unique product name (pulling newest CVEs + CPE ranges and caching them into posts)
  const nvdLookup = {queried: 0, matched: 0, rateLimited: false};
  const shouldQueryNvd =
    process.env.NVD_LOOKUP_ENABLED !== 'false' &&
    (process.env.NODE_ENV !== 'test' || typeof fetchNvd === 'function');

  if (shouldQueryNvd && analysis.unmatched.length) {
    const productNames = [];
    const seenProducts = new Set();
    for (const entry of analysis.unmatched) {
      if (entry.status === 'Patched / no match in supported rules' && !process.env.NVD_API_KEY?.trim()) {
        continue;
      }
      const key = entry.software.toLowerCase().trim();
      if (!seenProducts.has(key)) {
        seenProducts.add(key);
        productNames.push(entry.software);
      }
    }

    //with NVD_API_KEY we get 50 reqs/30s so we can scan full inventories cleanly; without a key keep it small (4)
    const maxProductQueries = process.env.NVD_API_KEY?.trim() ? 25 : 4;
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

  const logsCollection = await logs();
  const doc = {
    fileName: cleanName,
    userId: userId ?? null,
    assetsCount: analysis.assetsCount,
    assetSummaries: analysis.assetSummaries,
    findings: analysis.findings,
    unmatched: analysis.unmatched,
    severityCounts: analysis.severityCounts,
    riskScore: analysis.riskScore,
    nvdLookup,
    createdAt: new Date(),
    opensearch: {indexed: false, skipped: true}
  };

  const insertInfo = await logsCollection.insertOne(doc);
  if (!insertInfo.acknowledged || !insertInfo.insertedId) {
    throw {status: 500, error: 'Failed to store log analysis'};
  }

  const saved = serializeLogDoc({...doc, _id: insertInfo.insertedId});
  const opensearchResult = await indexLogAnalysis(saved);
  saved.opensearch = opensearchResult;

  await logsCollection.updateOne(
    {_id: insertInfo.insertedId},
    {$set: {opensearch: opensearchResult}}
  );

  return saved;
}

//grabs the 50 most recent log analyses (can filter by user, search text, or severity). tries opensearch first if set up, otherwise falls back to mongodb
export async function get_log_analyses({userId = null, search = '', severity = ''} = {}) {
  const osHits = await searchLogAnalyses({userId, search, severity});
  if (Array.isArray(osHits)) {
    return osHits;
  }

  const logsCollection = await logs();
  const query = {userId: userId ?? null};

  if (severity && severity !== 'All severities') {
    query['findings.severity'] = normalizeSeverity(severity);
  }

  if (typeof search === 'string' && search.trim()) {
    const rx = new RegExp(escapeRegex(search.trim()), 'i');
    query.$or = [
      {fileName: rx},
      {'assetSummaries.hostname': rx},
      {'assetSummaries.os': rx},
      {'findings.cveId': rx},
      {'findings.software': rx},
      {'findings.title': rx}
    ];
  }

  const docs = await logsCollection.find(query).sort({createdAt: -1}).limit(50).toArray();
  return docs.map(serializeLogDoc);
}

//finds a single log analysis by its mongodb _id; returns null if not found (i can change this to throw if we prefer, just lmk)
export async function get_log_analysis_by_id(_id, userId = undefined) {
  if (typeof _id !== 'string' || !ObjectId.isValid(_id)) {
    throw {status: 400, error: 'Invalid log analysis ID'};
  }

  const logsCollection = await logs();
  const doc = await logsCollection.findOne({_id: new ObjectId(_id)});
  if (!doc) return null;

  if (userId !== undefined && doc.userId !== userId) {
    throw {status: 403, error: 'You do not have access to this analysis'};
  }

  return serializeLogDoc(doc);
}

//deletes a log analysis from mongodb (and opensearch if enabled), returns null if it wasn't there
export async function delete_log_analysis(_id, userId = undefined) {
  if (typeof _id !== 'string' || !ObjectId.isValid(_id)) {
    throw {status: 400, error: 'Invalid log analysis ID'};
  }

  const logsCollection = await logs();
  const existing = await logsCollection.findOne({_id: new ObjectId(_id)});
  if (!existing) return null;

  if (userId !== undefined && existing.userId !== userId) {
    throw {status: 403, error: 'You do not have access to this analysis'};
  }

  await logsCollection.deleteOne({_id: new ObjectId(_id)});
  await deleteIndexedLogAnalysis(_id);

  return {deleted: true, _id};
}
