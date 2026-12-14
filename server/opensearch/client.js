export const DEFAULT_LOG_INDEX = 'siem-log-analyses';
export const DEFAULT_CVE_INDEX = 'cve-posts';
export const REQUEST_TIMEOUT_MS = 3000;
const CIRCUIT_BREAKER_THRESHOLD = 2;
const CIRCUIT_BREAKER_COOLDOWN_MS = 30000;

const ensuredIndexes = new Set();
const circuitState = new Map();

/**
 * Shared OpenSearch index analysis settings for security identifiers (CVE IDs, CPEs, hostnames, versions).
 */
export const SECURITY_ANALYSIS_SETTINGS = {
  analysis: {
    filter: {
      security_delimiter: {
        type: 'word_delimiter_graph',
        preserve_original: true,
        catenate_words: true,
        catenate_numbers: true,
        split_on_numerics: false
      },
      edge_ngram_filter: {
        type: 'edge_ngram',
        min_gram: 2,
        max_gram: 20
      }
    },
    analyzer: {
      security_text: {
        type: 'custom',
        tokenizer: 'standard',
        filter: ['lowercase', 'security_delimiter']
      },
      security_autocomplete: {
        type: 'custom',
        tokenizer: 'standard',
        filter: ['lowercase', 'edge_ngram_filter']
      },
      security_search: {
        type: 'custom',
        tokenizer: 'standard',
        filter: ['lowercase']
      }
    },
    normalizer: {
      lowercase_normalizer: {
        type: 'custom',
        filter: ['lowercase']
      }
    }
  }
};

/**
 * Builds normalized OpenSearch connection config from environment variables.
 * Returns null if OPENSEARCH_URL is unset or invalid.
 */
export function getOpenSearchConfig({ indexEnvVar = 'OPENSEARCH_LOG_INDEX', defaultIndex = DEFAULT_LOG_INDEX } = {}) {
  const rawUrl = process.env.OPENSEARCH_URL?.trim().replace(/\/+$/, '');
  if (!rawUrl) return null;
  if (!/^https?:\/\//i.test(rawUrl)) return null;

  const index = process.env[indexEnvVar]?.trim() || defaultIndex;
  const headers = { 'Content-Type': 'application/json' };

  if (process.env.OPENSEARCH_API_KEY) {
    headers.Authorization = `ApiKey ${process.env.OPENSEARCH_API_KEY.trim()}`;
  } else if (process.env.OPENSEARCH_USERNAME && process.env.OPENSEARCH_PASSWORD) {
    const encoded = Buffer.from(
      `${process.env.OPENSEARCH_USERNAME}:${process.env.OPENSEARCH_PASSWORD}`
    ).toString('base64');
    headers.Authorization = `Basic ${encoded}`;
  }

  return { url: rawUrl, index, headers };
}

/** Clears in-memory index and circuit-breaker caches (primarily for tests). */
export function resetEnsuredIndexesCache() {
  ensuredIndexes.clear();
  circuitState.clear();
}

export function isOpenSearchCircuitOpen(url) {
  const state = circuitState.get(url);
  if (!state || !state.openUntil) return false;
  if (Date.now() < state.openUntil) return true;
  circuitState.delete(url);
  return false;
}

export function recordOpenSearchSuccess(url) {
  circuitState.delete(url);
}

export function recordOpenSearchFailure(url) {
  const prev = circuitState.get(url) || { failures: 0, openUntil: 0 };
  const failures = prev.failures + 1;
  const openUntil = failures >= CIRCUIT_BREAKER_THRESHOLD ? Date.now() + CIRCUIT_BREAKER_COOLDOWN_MS : 0;
  circuitState.set(url, { failures, openUntil });
}

/**
 * Ensures an OpenSearch index exists with the given mapping, creating or upgrading schema if requested.
 */
export async function ensureOpenSearchIndex({
  mapping,
  indexEnvVar = 'OPENSEARCH_LOG_INDEX',
  defaultIndex = DEFAULT_LOG_INDEX,
  recreateOnSchemaMismatch = false,
  fetchFn = fetch
} = {}) {
  const config = getOpenSearchConfig({ indexEnvVar, defaultIndex });
  if (!config) {
    return { ok: false, skipped: true, reason: 'OPENSEARCH_URL is not configured' };
  }

  const cacheKey = `${config.url}::${config.index}`;
  if (!recreateOnSchemaMismatch && ensuredIndexes.has(cacheKey)) {
    return { ok: true, created: false, index: config.index, config };
  }

  const indexPath = `${config.url}/${encodeURIComponent(config.index)}`;
  try {
    const headRes = await fetchFn(indexPath, {
      method: 'HEAD',
      headers: config.headers,
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS)
    });

    if (headRes.ok) {
      if (recreateOnSchemaMismatch && mapping?.mappings?._meta?.schemaVersion !== undefined) {
        const expectedVersion = mapping.mappings._meta.schemaVersion;
        const mapRes = await fetchFn(`${indexPath}/_mapping`, {
          method: 'GET',
          headers: config.headers,
          signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS)
        });
        if (mapRes.ok) {
          const mapJson = await mapRes.json();
          const currentVersion = mapJson?.[config.index]?.mappings?._meta?.schemaVersion;
          if (currentVersion !== expectedVersion) {
            await fetchFn(indexPath, {
              method: 'DELETE',
              headers: config.headers,
              signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS)
            });
            ensuredIndexes.delete(cacheKey);
          } else {
            recordOpenSearchSuccess(config.url);
            ensuredIndexes.add(cacheKey);
            return { ok: true, created: false, index: config.index, config };
          }
        }
      } else {
        recordOpenSearchSuccess(config.url);
        ensuredIndexes.add(cacheKey);
        return { ok: true, created: false, index: config.index, config };
      }
    } else if (headRes.status !== 404) {
      return {
        ok: false,
        skipped: false,
        reason: `HTTP ${headRes.status} checking OpenSearch index`
      };
    }

    const createRes = await fetchFn(indexPath, {
      method: 'PUT',
      headers: config.headers,
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
      body: JSON.stringify(mapping)
    });

    if (!createRes.ok) {
      const body = await createRes.text();
      if (!body.includes('resource_already_exists_exception')) {
        return {
          ok: false,
          skipped: false,
          reason: `HTTP ${createRes.status}: ${body.slice(0, 200)}`
        };
      }
    }

    recordOpenSearchSuccess(config.url);
    ensuredIndexes.add(cacheKey);
    return { ok: true, created: true, index: config.index, config };
  } catch (error) {
    recordOpenSearchFailure(config.url);
    return { ok: false, skipped: false, reason: error.message || 'OpenSearch connection failed' };
  }
}

/**
 * Bulk-indexes `{ id, doc }` items into an OpenSearch index using NDJSON `_bulk`.
 */
export async function bulkIndexDocs({
  entries,
  mapping,
  indexEnvVar = 'OPENSEARCH_LOG_INDEX',
  defaultIndex = DEFAULT_LOG_INDEX,
  recreateOnSchemaMismatch = false,
  fetchFn = fetch
} = {}) {
  const config = getOpenSearchConfig({ indexEnvVar, defaultIndex });
  if (!config) {
    return {
      configured: false,
      total: entries.length,
      indexed: 0,
      errors: 0,
      reason: 'OPENSEARCH_URL is not configured'
    };
  }

  const ensured = await ensureOpenSearchIndex({
    mapping,
    indexEnvVar,
    defaultIndex,
    recreateOnSchemaMismatch,
    fetchFn
  });
  if (!ensured.ok) {
    return {
      configured: true,
      total: entries.length,
      indexed: 0,
      errors: entries.length,
      index: config.index,
      reason: ensured.reason
    };
  }

  if (!entries.length) {
    return { configured: true, total: 0, indexed: 0, errors: 0, index: config.index };
  }

  const lines = [];
  for (const entry of entries) {
    lines.push(JSON.stringify({ index: { _index: config.index, _id: String(entry.id) } }));
    lines.push(JSON.stringify(entry.doc(config.index)));
  }
  const ndjsonBody = `${lines.join('\n')}\n`;

  try {
    const response = await fetchFn(`${config.url}/_bulk?refresh=wait_for`, {
      method: 'POST',
      headers: { ...config.headers, 'Content-Type': 'application/x-ndjson' },
      signal: AbortSignal.timeout(10000),
      body: ndjsonBody
    });

    if (!response.ok) {
      const body = await response.text();
      return {
        configured: true,
        total: entries.length,
        indexed: 0,
        errors: entries.length,
        index: config.index,
        reason: `HTTP ${response.status}: ${body.slice(0, 200)}`
      };
    }

    const result = await response.json();
    const items = Array.isArray(result?.items) ? result.items : [];
    let errors = 0;
    let indexed = 0;

    for (const item of items) {
      const action = item.index || item.create || item.update;
      if (action?.error) {
        errors++;
      } else {
        indexed++;
      }
    }

    if (!items.length && !result?.errors) {
      indexed = entries.length;
    }

    recordOpenSearchSuccess(config.url);
    return { configured: true, total: entries.length, indexed, errors, index: config.index };
  } catch (error) {
    recordOpenSearchFailure(config.url);
    return {
      configured: true,
      total: entries.length,
      indexed: 0,
      errors: entries.length,
      index: config.index,
      reason: error.message || 'OpenSearch bulk request failed'
    };
  }
}

/**
 * Checks OpenSearch cluster health and document count for the configured index.
 */
export async function getIndexClusterStatus({
  indexEnvVar = 'OPENSEARCH_LOG_INDEX',
  defaultIndex = DEFAULT_LOG_INDEX,
  countQuery = null,
  skipCount = false,
  fetchFn = fetch
} = {}) {
  const config = getOpenSearchConfig({ indexEnvVar, defaultIndex });
  if (!config) {
    return {
      configured: false,
      connected: false,
      status: 'not_configured',
      index: defaultIndex,
      indexExists: false,
      documentCount: 0,
      mode: 'mongodb-fallback'
    };
  }

  try {
    const healthRes = await fetchFn(`${config.url}/_cluster/health`, {
      method: 'GET',
      headers: config.headers,
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS)
    });

    if (!healthRes.ok) {
      return {
        configured: true,
        connected: false,
        status: 'error',
        index: config.index,
        indexExists: false,
        documentCount: 0,
        mode: 'mongodb-fallback',
        error: `HTTP ${healthRes.status} from OpenSearch`
      };
    }

    const health = await healthRes.json();
    let indexExists = false;
    let documentCount = 0;

    if (!skipCount) {
      const countRes = countQuery
        ? await fetchFn(
            `${config.url}/${encodeURIComponent(config.index)}/_count`,
            {
              method: 'POST',
              headers: config.headers,
              signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
              body: JSON.stringify(countQuery)
            }
          )
        : await fetchFn(
            `${config.url}/${encodeURIComponent(config.index)}/_count`,
            {
              method: 'GET',
              headers: config.headers,
              signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS)
            }
          );

      if (countRes.ok) {
        indexExists = true;
        const countData = await countRes.json();
        documentCount = Number.isFinite(countData?.count) ? countData.count : 0;
      }
    } else {
      const headRes = await fetchFn(
        `${config.url}/${encodeURIComponent(config.index)}`,
        {
          method: 'HEAD',
          headers: config.headers,
          signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS)
        }
      );
      indexExists = headRes.ok;
    }

    recordOpenSearchSuccess(config.url);
    return {
      configured: true,
      connected: true,
      status: health?.status || 'green',
      clusterName: health?.cluster_name || '',
      index: config.index,
      indexExists,
      documentCount,
      mode: 'opensearch'
    };
  } catch (error) {
    recordOpenSearchFailure(config.url);
    return {
      configured: true,
      connected: false,
      status: 'unreachable',
      index: config.index,
      indexExists: false,
      documentCount: 0,
      mode: 'mongodb-fallback',
      error: error.message || 'OpenSearch connection failed'
    };
  }
}
