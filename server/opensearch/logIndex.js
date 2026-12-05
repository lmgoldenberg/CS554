const DEFAULT_INDEX = 'siem-log-analyses';
const REQUEST_TIMEOUT_MS = 3000;

function getOpenSearchConfig() {
  const url = process.env.OPENSEARCH_URL?.trim().replace(/\/+$/, '');
  if (!url) return null;

  const index = process.env.OPENSEARCH_LOG_INDEX?.trim() || DEFAULT_INDEX;
  const headers = {'Content-Type': 'application/json'};

  if (process.env.OPENSEARCH_API_KEY) {
    headers.Authorization = `ApiKey ${process.env.OPENSEARCH_API_KEY}`;
  } else if (process.env.OPENSEARCH_USERNAME && process.env.OPENSEARCH_PASSWORD) {
    const encoded = Buffer.from(
      `${process.env.OPENSEARCH_USERNAME}:${process.env.OPENSEARCH_PASSWORD}`
    ).toString('base64');
    headers.Authorization = `Basic ${encoded}`;
  }

  return {url, index, headers};
}

//indexes a finished log analysis into opensearch if OPENSEARCH_URL is set, otherwise just skips it so local testing with only mongodb doesn't break
export async function indexLogAnalysis(analysis) {
  const config = getOpenSearchConfig();
  if (!config) {
    return {indexed: false, skipped: true, reason: 'OPENSEARCH_URL is not configured'};
  }

  const docId = encodeURIComponent(String(analysis._id));
  try {
    const response = await fetch(
      `${config.url}/${encodeURIComponent(config.index)}/_doc/${docId}?refresh=wait_for`,
      {
        method: 'PUT',
        headers: config.headers,
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
        body: JSON.stringify({
          id: String(analysis._id),
          fileName: analysis.fileName,
          userId: analysis.userId ?? null,
          assetsCount: analysis.assetsCount,
          assetSummaries: analysis.assetSummaries,
          findings: analysis.findings,
          unmatched: analysis.unmatched,
          severityCounts: analysis.severityCounts,
          riskScore: analysis.riskScore,
          createdAt: analysis.createdAt
        })
      }
    );

    if (!response.ok) {
      const body = await response.text();
      return {indexed: false, skipped: false, reason: `HTTP ${response.status}: ${body.slice(0, 200)}`};
    }

    return {indexed: true, skipped: false, index: config.index};
  } catch (error) {
    return {indexed: false, skipped: false, reason: error.message || 'OpenSearch request failed'};
  }
}

//queries opensearch for matching log analyses if configured; returns null if opensearch isn't set up or is offline so we fall back to mongodb
export async function searchLogAnalyses({userId = null, search = '', severity = ''} = {}) {
  const config = getOpenSearchConfig();
  if (!config) return null;

  const must = [];
  const filter = [];

  if (userId === null) {
    filter.push({bool: {must_not: [{exists: {field: 'userId'}}]}});
  } else if (userId) {
    filter.push({term: {'userId.keyword': userId}});
  }

  if (severity && severity !== 'All severities') {
    filter.push({term: {'findings.severity.keyword': severity}});
  }

  if (search && search.trim()) {
    must.push({
      multi_match: {
        query: search.trim(),
        fields: [
          'fileName',
          'assetSummaries.hostname',
          'assetSummaries.os',
          'findings.cveId',
          'findings.software',
          'findings.title'
        ]
      }
    });
  }

  try {
    const response = await fetch(
      `${config.url}/${encodeURIComponent(config.index)}/_search`,
      {
        method: 'POST',
        headers: config.headers,
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
        body: JSON.stringify({
          size: 50,
          sort: [{createdAt: {order: 'desc'}}],
          query: {
            bool: {
              must: must.length ? must : [{match_all: {}}],
              filter
            }
          }
        })
      }
    );

    if (!response.ok) return null;
    const data = await response.json();
    const hits = data?.hits?.hits;
    if (!Array.isArray(hits)) return null;

    return hits.map((hit) => ({
      ...hit._source,
      _id: hit._source?.id || hit._id
    }));
  } catch {
    return null;
  }
}

//removes a deleted analysis from opensearch if configured (if opensearch fails here it's fine since mongodb already deleted it)
export async function deleteIndexedLogAnalysis(id) {
  const config = getOpenSearchConfig();
  if (!config) return;

  try {
    await fetch(
      `${config.url}/${encodeURIComponent(config.index)}/_doc/${encodeURIComponent(String(id))}`,
      {
        method: 'DELETE',
        headers: config.headers,
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS)
      }
    );
  } catch {
    //not a big deal if opensearch is offline since mongodb is our source of truth anyway
  }
}
