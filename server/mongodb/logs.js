import { ObjectId } from 'mongodb';
import { logs, posts } from './mongoCollections.js';
import {
  BUILTIN_CVE_CATALOG,
  VERSION_RULES,
  analyzeLogs,
  normalizeSeverity
} from '../logs/analyze.js';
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

//pulls matching cves from our posts collection and merges them with the built-in catalog so log matching still works even if build_posts hasn't been run yet
export async function build_cve_catalog() {
  const builtinById = new Map(BUILTIN_CVE_CATALOG.map((item) => [item.cveId, item]));
  const ruleIds = [...new Set(VERSION_RULES.map((rule) => rule.cveId))];

  let dbPosts = [];
  try {
    const postsCollection = await posts();
    dbPosts = await postsCollection.find({ 'cve.cve_id': { $in: ruleIds } }).toArray();
  } catch {
    //if posts isn't populated yet I still want log ingestion to work using the built-in catalog
    dbPosts = [];
  }

  const merged = new Map(builtinById);
  for (const post of dbPosts) {
    const cve = post?.cve;
    if (!cve?.cve_id) continue;
    //posts.js doesn't store mitigation steps or product/vendor names yet, so I pull those from the built-in catalog when we have them
    const base = builtinById.get(cve.cve_id) || {};
    const dbSeverity = normalizeSeverity(cve.severity);
    const dbScore = Number(cve.cvss_score);
    const hasValidDbDesc =
      typeof cve.description === 'string' &&
      cve.description.trim() &&
      cve.description !== 'No English description available.';

    merged.set(cve.cve_id, {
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
      mitigation: base.mitigation || ''
    });
  }

  return [...merged.values()];
}

//validates the json payload, runs the cve analysis, saves the report in mongodb, and indexes it in opensearch if we have OPENSEARCH_URL configured
export async function ingest_log_analysis({ fileName = 'inventory.json', payload, userId = null }) {
  const cleanName =
    typeof fileName === 'string' && fileName.trim()
      ? fileName.trim().slice(0, 255)
      : 'inventory.json';

  const catalog = await build_cve_catalog();
  const analysis = analyzeLogs(payload, catalog);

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
    createdAt: new Date(),
    opensearch: { indexed: false, skipped: true }
  };

  const insertInfo = await logsCollection.insertOne(doc);
  if (!insertInfo.acknowledged || !insertInfo.insertedId) {
    throw { status: 500, error: 'Failed to store log analysis' };
  }

  const saved = serializeLogDoc({ ...doc, _id: insertInfo.insertedId });
  const opensearchResult = await indexLogAnalysis(saved);
  saved.opensearch = opensearchResult;

  await logsCollection.updateOne(
    { _id: insertInfo.insertedId },
    { $set: { opensearch: opensearchResult } }
  );

  return saved;
}

//grabs the 50 most recent log analyses (can filter by user, search text, or severity). tries opensearch first if set up, otherwise falls back to mongodb
export async function get_log_analyses({ userId = null, search = '', severity = '' } = {}) {
  const osHits = await searchLogAnalyses({ userId, search, severity });
  if (Array.isArray(osHits)) {
    return osHits;
  }

  const logsCollection = await logs();
  const query = { userId: userId ?? null };

  if (severity && severity !== 'All severities') {
    query['findings.severity'] = normalizeSeverity(severity);
  }

  if (typeof search === 'string' && search.trim()) {
    const rx = new RegExp(escapeRegex(search.trim()), 'i');
    query.$or = [
      { fileName: rx },
      { 'assetSummaries.hostname': rx },
      { 'assetSummaries.os': rx },
      { 'findings.cveId': rx },
      { 'findings.software': rx },
      { 'findings.title': rx }
    ];
  }

  const docs = await logsCollection.find(query).sort({ createdAt: -1 }).limit(50).toArray();
  return docs.map(serializeLogDoc);
}

//finds a single log analysis by its mongodb _id; returns null if not found (i can change this to throw if we prefer, just lmk)
export async function get_log_analysis_by_id(_id, userId = undefined) {
  if (typeof _id !== 'string' || !ObjectId.isValid(_id)) {
    throw { status: 400, error: 'Invalid log analysis ID' };
  }

  const logsCollection = await logs();
  const doc = await logsCollection.findOne({ _id: new ObjectId(_id) });
  if (!doc) return null;

  if (userId !== undefined && doc.userId !== userId) {
    throw { status: 403, error: 'You do not have access to this analysis' };
  }

  return serializeLogDoc(doc);
}

//deletes a log analysis from mongodb (and opensearch if enabled), returns null if it wasn't there
export async function delete_log_analysis(_id, userId = undefined) {
  if (typeof _id !== 'string' || !ObjectId.isValid(_id)) {
    throw { status: 400, error: 'Invalid log analysis ID' };
  }

  const logsCollection = await logs();
  const existing = await logsCollection.findOne({ _id: new ObjectId(_id) });
  if (!existing) return null;

  if (userId !== undefined && existing.userId !== userId) {
    throw { status: 403, error: 'You do not have access to this analysis' };
  }

  await logsCollection.deleteOne({ _id: new ObjectId(_id) });
  await deleteIndexedLogAnalysis(_id);

  return { deleted: true, _id };
}
