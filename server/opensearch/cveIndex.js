import {
  DEFAULT_CVE_INDEX,
  REQUEST_TIMEOUT_MS,
  SECURITY_ANALYSIS_SETTINGS,
  bulkIndexDocs,
  ensureOpenSearchIndex,
  getIndexClusterStatus,
  getOpenSearchConfig as getBaseOpenSearchConfig,
  isOpenSearchCircuitOpen,
  recordOpenSearchFailure,
  recordOpenSearchSuccess
} from './client.js';

function securityTextField(extraFields = {}) {
  return {
    type: 'text',
    analyzer: 'security_text',
    fields: {
      autocomplete: {
        type: 'text',
        analyzer: 'security_autocomplete',
        search_analyzer: 'security_search'
      },
      ...extraFields
    }
  };
}

export const CVE_INDEX_MAPPING = {
  settings: {
    number_of_shards: 1,
    number_of_replicas: 0,
    ...SECURITY_ANALYSIS_SETTINGS
  },
  mappings: {
    _meta: {
      schemaVersion: 2
    },
    properties: {
      id: {type: 'keyword'},
      title: securityTextField({keyword: {type: 'keyword', ignore_above: 256}}),
      cve_id: {
        type: 'keyword',
        fields: {
          text: {type: 'text', analyzer: 'security_text'},
          autocomplete: {
            type: 'text',
            analyzer: 'security_autocomplete',
            search_analyzer: 'security_search'
          }
        }
      },
      description: {type: 'text', analyzer: 'security_text'},
      mitigation: {type: 'text', analyzer: 'security_text'},
      severity: {type: 'keyword'},
      cvss_score: {type: 'float'},
      known_exploited: {type: 'boolean'},
      published_date: {type: 'date', ignore_malformed: true},
      affected_products: {
        type: 'object',
        properties: {
          criteria: securityTextField({keyword: {type: 'keyword', ignore_above: 512}}),
          product: securityTextField({keyword: {type: 'keyword', ignore_above: 256}}),
          packageName: securityTextField({keyword: {type: 'keyword', ignore_above: 256}}),
          vendor: securityTextField({keyword: {type: 'keyword', ignore_above: 256}}),
          cpes: securityTextField({keyword: {type: 'keyword', ignore_above: 512}})
        }
      },
      referencesCount: {type: 'integer'},
      commentsCount: {type: 'integer'},
      upvotesCount: {type: 'integer'},
      downvotesCount: {type: 'integer'}
    }
  }
};

export function getCveOpenSearchConfig() {
  return getBaseOpenSearchConfig({
    indexEnvVar: 'OPENSEARCH_CVE_INDEX',
    defaultIndex: DEFAULT_CVE_INDEX
  });
}

export function buildCveIndexDoc(post) {
  const cve = post?.cve || {};
  const rawScore = Number(cve.cvss_score);
  const severity = typeof cve.severity === 'string' && cve.severity.trim()
    ? cve.severity.trim().toUpperCase()
    : 'UNKNOWN';

  return {
    id: String(post._id),
    title: post.title || cve.cve_id || '',
    cve_id: cve.cve_id || '',
    description: cve.description || '',
    severity,
    cvss_score: Number.isFinite(rawScore) ? rawScore : null,
    known_exploited: Boolean(cve.known_exploited),
    published_date: cve.published_date || null,
    mitigation: cve.mitigation || '',
    affected_products: Array.isArray(cve.affected_products) ? cve.affected_products : [],
    references: Array.isArray(cve.references) ? cve.references.slice(0, 10) : [],
    referencesCount: Array.isArray(cve.references) ? cve.references.length : 0,
    commentsCount: Array.isArray(post.comments) ? post.comments.length : 0,
    upvotesCount: Array.isArray(post.upvotes) ? post.upvotes.length : 0,
    downvotesCount: Array.isArray(post.downvotes) ? post.downvotes.length : 0
  };
}

function formatCveHighlights(highlightObj) {
  if (!highlightObj || typeof highlightObj !== 'object') return [];
  const labels = {
    cve_id: 'CVE ID',
    'cve_id.text': 'CVE ID',
    'cve_id.autocomplete': 'CVE ID',
    title: 'Title',
    description: 'Description',
    mitigation: 'Mitigation',
    'affected_products.criteria': 'Affected Product'
  };
  const out = [];
  const seen = new Set();
  for (const [field, snippets] of Object.entries(highlightObj)) {
    if (!Array.isArray(snippets) || !snippets.length) continue;
    const label = labels[field] || field;
    const snippet = String(snippets[0]);
    const key = `${label}::${snippet}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({field, label, snippet});
  }
  return out.slice(0, 2);
}

function sourceToPostShape(hit) {
  const src = hit?._source || {};
  return {
    _id: src.id || hit._id,
    title: src.title || src.cve_id,
    cve: {
      cve_id: src.cve_id,
      description: src.description,
      severity: src.severity,
      cvss_score: src.cvss_score,
      known_exploited: Boolean(src.known_exploited),
      published_date: src.published_date,
      mitigation: src.mitigation || '',
      affected_products: Array.isArray(src.affected_products) ? src.affected_products : [],
      references: Array.isArray(src.references) ? src.references : []
    },
    commentsCount: src.commentsCount || 0,
    upvotesCount: src.upvotesCount || 0,
    downvotesCount: src.downvotesCount || 0,
    matchedHighlights: formatCveHighlights(hit.highlight)
  };
}

export async function ensureCveIndex({recreateOnSchemaMismatch = false, fetchFn = fetch} = {}) {
  const res = await ensureOpenSearchIndex({
    mapping: CVE_INDEX_MAPPING,
    indexEnvVar: 'OPENSEARCH_CVE_INDEX',
    defaultIndex: DEFAULT_CVE_INDEX,
    recreateOnSchemaMismatch,
    fetchFn
  });
  return {
    ok: res.ok,
    created: Boolean(res.created),
    skipped: Boolean(res.skipped),
    index: res.index,
    reason: res.reason
  };
}

export async function indexCvePost(post, {fetchFn = fetch} = {}) {
  const config = getCveOpenSearchConfig();
  if (!config) {
    return {indexed: false, skipped: true, reason: 'OPENSEARCH_URL is not configured'};
  }

  const ensured = await ensureCveIndex({fetchFn});
  if (!ensured.ok) {
    return {indexed: false, skipped: false, reason: ensured.reason};
  }

  const docId = encodeURIComponent(String(post._id));
  try {
    const response = await fetchFn(
      `${config.url}/${encodeURIComponent(config.index)}/_doc/${docId}?refresh=wait_for`,
      {
        method: 'PUT',
        headers: config.headers,
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
        body: JSON.stringify(buildCveIndexDoc(post))
      }
    );

    if (!response.ok) {
      const body = await response.text();
      return {indexed: false, skipped: false, reason: `HTTP ${response.status}: ${body.slice(0, 200)}`};
    }

    recordOpenSearchSuccess(config.url);
    return {indexed: true, skipped: false, index: config.index};
  } catch (error) {
    recordOpenSearchFailure(config.url);
    return {indexed: false, skipped: false, reason: error.message || 'OpenSearch request failed'};
  }
}

export async function reindexCvePosts(
  postsList,
  {recreateOnSchemaMismatch = false, fetchFn = fetch} = {}
) {
  return bulkIndexDocs({
    entries: postsList.map((post) => ({
      id: post._id,
      doc: () => buildCveIndexDoc(post)
    })),
    mapping: CVE_INDEX_MAPPING,
    indexEnvVar: 'OPENSEARCH_CVE_INDEX',
    defaultIndex: DEFAULT_CVE_INDEX,
    recreateOnSchemaMismatch,
    fetchFn
  });
}

//replaces MongoDB regex scan in build_cve_catalog when OpenSearch cve-posts index is populated
export async function matchCvePostsForSoftware(softwareNames = [], ruleIds = [], {fetchFn = fetch} = {}) {
  const config = getCveOpenSearchConfig();
  if (!config) return null;
  if (isOpenSearchCircuitOpen(config.url)) return null;

  const should = [];
  if (Array.isArray(ruleIds) && ruleIds.length) {
    should.push({terms: {cve_id: ruleIds}});
  }
  const cleanNames = [...new Set(softwareNames)]
    .filter((n) => typeof n === 'string' && n.trim().length >= 2)
    .slice(0, 40);

  for (const name of cleanNames) {
    should.push({
      multi_match: {
        query: name.trim(),
        fields: [
          'affected_products.product^3',
          'affected_products.packageName^3',
          'affected_products.criteria^2',
          'affected_products.cpes',
          'description'
        ]
      }
    });
  }

  if (!should.length) return [];

  try {
    const response = await fetchFn(
      `${config.url}/${encodeURIComponent(config.index)}/_search`,
      {
        method: 'POST',
        headers: config.headers,
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
        body: JSON.stringify({
          size: 400,
          query: {
            bool: {
              should,
              minimum_should_match: 1
            }
          }
        })
      }
    );

    if (!response.ok) return null;
    recordOpenSearchSuccess(config.url);
    const data = await response.json();
    const hits = data?.hits?.hits;
    if (!Array.isArray(hits)) return null;
    return hits.map(sourceToPostShape);
  } catch {
    recordOpenSearchFailure(config.url);
    return null;
  }
}

//full-text + faceted search across indexed CVE posts (post_filter keeps facet counts accurate)
export async function searchCvePosts({
  search = '',
  severity = '',
  kevOnly = false,
  minScore = null,
  sort = '',
  from = 0,
  size = 24,
  fetchFn = fetch
} = {}) {
  const config = getCveOpenSearchConfig();
  if (!config) return null;
  if (isOpenSearchCircuitOpen(config.url)) return null;

  const must = [];
  const postFilterClauses = [];

  if (severity && severity !== 'ALL') {
    postFilterClauses.push({term: {severity: String(severity).trim().toUpperCase()}});
  }

  if (kevOnly) {
    postFilterClauses.push({term: {known_exploited: true}});
  }

  const parsedMin = Number(minScore);
  if (minScore !== null && minScore !== '' && Number.isFinite(parsedMin) && parsedMin > 0) {
    postFilterClauses.push({range: {cvss_score: {gte: parsedMin}}});
  }

  const trimmed = typeof search === 'string' ? search.trim() : '';
  if (trimmed) {
    must.push({
      bool: {
        should: [
          {term: {cve_id: {value: trimmed.toUpperCase(), boost: 6}}},
          {match: {'cve_id.text': {query: trimmed, boost: 4}}},
          {match: {'cve_id.autocomplete': {query: trimmed, boost: 3}}},
          {
            multi_match: {
              query: trimmed,
              fields: [
                'affected_products.product^3',
                'affected_products.packageName^3',
                'affected_products.vendor',
                'affected_products.criteria^2',
                'affected_products.criteria.autocomplete',
                'affected_products.cpes'
              ]
            }
          },
          {
            multi_match: {
              query: trimmed,
              fuzziness: 'AUTO',
              prefix_length: 2,
              fields: ['title^2', 'description^2', 'mitigation']
            }
          }
        ],
        minimum_should_match: 1
      }
    });
  }

  const safeFrom = Math.max(0, Number.isFinite(Number(from)) ? Math.floor(Number(from)) : 0);
  const safeSize = Math.min(100, Math.max(1, Number.isFinite(Number(size)) ? Math.floor(Number(size)) : 24));

  const resolvedSort = sort || (trimmed ? 'relevance' : 'score');
  let sortClause = [
    {known_exploited: {order: 'desc'}},
    {cvss_score: {order: 'desc', missing: '_last'}},
    {published_date: {order: 'desc', missing: '_last'}}
  ];
  if (resolvedSort === 'relevance' && trimmed) {
    sortClause = ['_score', {cvss_score: {order: 'desc', missing: '_last'}}];
  } else if (resolvedSort === 'newest') {
    sortClause = [
      {published_date: {order: 'desc', missing: '_last'}},
      {cvss_score: {order: 'desc', missing: '_last'}}
    ];
  }

  const body = {
    from: safeFrom,
    size: safeSize,
    track_total_hits: true,
    sort: sortClause,
    query: must.length ? {bool: {must}} : {match_all: {}},
    ...(postFilterClauses.length ? {post_filter: {bool: {filter: postFilterClauses}}} : {}),
    aggs: {
      bySeverity: {terms: {field: 'severity', size: 10}},
      kevCount: {filter: {term: {known_exploited: true}}}
    }
  };

  if (trimmed) {
    body.highlight = {
      pre_tags: ['[[MATCH]]'],
      post_tags: ['[[/MATCH]]'],
      fields: {
        cve_id: {},
        'cve_id.text': {},
        title: {},
        description: {fragment_size: 160, number_of_fragments: 1},
        mitigation: {fragment_size: 140, number_of_fragments: 1},
        'affected_products.criteria': {fragment_size: 120, number_of_fragments: 1}
      }
    };
  }

  try {
    const response = await fetchFn(
      `${config.url}/${encodeURIComponent(config.index)}/_search`,
      {
        method: 'POST',
        headers: config.headers,
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
        body: JSON.stringify(body)
      }
    );

    if (!response.ok) return null;
    recordOpenSearchSuccess(config.url);
    const data = await response.json();
    const hits = data?.hits?.hits;
    if (!Array.isArray(hits)) return null;

    const totalRaw = data?.hits?.total;
    const total =
      typeof totalRaw === 'number'
        ? totalRaw
        : typeof totalRaw?.value === 'number'
        ? totalRaw.value
        : hits.length;

    const severityBuckets = {};
    for (const bucket of data?.aggregations?.bySeverity?.buckets || []) {
      severityBuckets[String(bucket.key)] = bucket.doc_count || 0;
    }

    return {
      posts: hits.map(sourceToPostShape),
      total,
      facets: {
        severity: severityBuckets,
        kevCount: data?.aggregations?.kevCount?.doc_count || 0
      },
      backend: 'opensearch'
    };
  } catch {
    recordOpenSearchFailure(config.url);
    return null;
  }
}

export async function getCveOpenSearchStatus({fetchFn = fetch} = {}) {
  return getIndexClusterStatus({
    indexEnvVar: 'OPENSEARCH_CVE_INDEX',
    defaultIndex: DEFAULT_CVE_INDEX,
    fetchFn
  });
}
