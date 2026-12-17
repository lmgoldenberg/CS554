import {
  DEFAULT_LOG_INDEX,
  REQUEST_TIMEOUT_MS,
  SECURITY_ANALYSIS_SETTINGS,
  bulkIndexDocs,
  ensureOpenSearchIndex,
  getIndexClusterStatus,
  getOpenSearchConfig as getBaseOpenSearchConfig,
  isOpenSearchCircuitOpen,
  recordOpenSearchFailure,
  recordOpenSearchSuccess,
  resetEnsuredIndexesCache
} from './client.js';

const SEVERITY_NORMALIZATION = {
  critical: 'Critical',
  high: 'High',
  medium: 'Medium',
  low: 'Low',
  unknown: 'Unknown'
};

const HIGHLIGHT_LABELS = {
  fileName: 'File',
  'assetSummaries.hostname': 'Device',
  'assetSummaries.os': 'OS',
  'findings.cveId': 'CVE',
  'findings.cveId.text': 'CVE',
  'findings.cveId.autocomplete': 'CVE',
  'findings.software': 'Software',
  'findings.software.autocomplete': 'Software',
  'findings.os': 'Finding OS',
  'findings.os.autocomplete': 'Finding OS',
  'findings.title': 'Title',
  'findings.description': 'Description',
  'findings.mitigation': 'Mitigation',
  'unmatched.software': 'Unmatched Software',
  'unmatched.software.autocomplete': 'Unmatched Software',
  'unmatched.os': 'Unmatched OS',
  'unmatched.os.autocomplete': 'Unmatched OS'
};

function textWithAutocompleteMapping(extraFields = {}) {
  return {
    type: 'text',
    analyzer: 'security_text',
    fields: {
      keyword: {type: 'keyword', ignore_above: 256},
      autocomplete: {
        type: 'text',
        analyzer: 'security_autocomplete',
        search_analyzer: 'security_search'
      },
      ...extraFields
    }
  };
}

export const LOG_INDEX_MAPPING = {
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
      fileName: textWithAutocompleteMapping(),
      userId: {type: 'keyword'},
      assetsCount: {type: 'integer'},
      riskScore: {type: 'float'},
      createdAt: {type: 'date'},
      severityCounts: {type: 'object', enabled: true},
      assetSummaries: {
        type: 'nested',
        properties: {
          hostname: textWithAutocompleteMapping(),
          os: textWithAutocompleteMapping(),
          softwareCount: {type: 'integer'},
          findingCount: {type: 'integer'},
          findingsCount: {type: 'integer'},
          maxScore: {type: 'float'},
          riskScore: {type: 'float'}
        }
      },
      findings: {
        type: 'nested',
        properties: {
          cveId: {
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
          postId: {type: 'keyword'},
          title: {type: 'text', analyzer: 'security_text'},
          product: {type: 'keyword'},
          vendor: {type: 'keyword'},
          software: textWithAutocompleteMapping(),
          version: {
            type: 'keyword',
            fields: {
              text: {type: 'text', analyzer: 'security_text'}
            }
          },
          hostname: textWithAutocompleteMapping(),
          os: textWithAutocompleteMapping(),
          severity: {type: 'keyword'},
          score: {type: 'float'},
          kev: {type: 'boolean'},
          publishedDate: {type: 'keyword'},
          description: {type: 'text', analyzer: 'security_text'},
          mitigation: {type: 'text', analyzer: 'security_text'}
        }
      },
      unmatched: {
        type: 'nested',
        properties: {
          hostname: textWithAutocompleteMapping(),
          os: textWithAutocompleteMapping(),
          software: textWithAutocompleteMapping(),
          version: {type: 'keyword'},
          status: {type: 'keyword'}
        }
      }
    }
  }
};

export function getOpenSearchConfig() {
  return getBaseOpenSearchConfig({
    indexEnvVar: 'OPENSEARCH_LOG_INDEX',
    defaultIndex: DEFAULT_LOG_INDEX
  });
}

export {resetEnsuredIndexesCache};

export function buildIndexDoc(analysis, indexName = DEFAULT_LOG_INDEX) {
  return {
    id: String(analysis._id),
    fileName: analysis.fileName,
    userId: analysis.userId ?? null,
    assetsCount: analysis.assetsCount,
    assetSummaries: analysis.assetSummaries,
    findings: analysis.findings,
    unmatched: analysis.unmatched,
    severityCounts: analysis.severityCounts,
    riskScore: analysis.riskScore,
    createdAt: analysis.createdAt,
    opensearch: {indexed: true, skipped: false, index: indexName}
  };
}

//creates the OpenSearch index with explicit mappings on first write if it doesn't exist yet
export async function ensureLogIndex({recreateOnSchemaMismatch = false, fetchFn = fetch} = {}) {
  const res = await ensureOpenSearchIndex({
    mapping: LOG_INDEX_MAPPING,
    indexEnvVar: 'OPENSEARCH_LOG_INDEX',
    defaultIndex: DEFAULT_LOG_INDEX,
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

//indexes a finished log analysis into opensearch if OPENSEARCH_URL is set, otherwise skips cleanly
export async function indexLogAnalysis(analysis, {fetchFn = fetch} = {}) {
  const config = getOpenSearchConfig();
  if (!config) {
    return {indexed: false, skipped: true, reason: 'OPENSEARCH_URL is not configured'};
  }

  const ensured = await ensureLogIndex({fetchFn});
  if (!ensured.ok) {
    return {indexed: false, skipped: false, reason: ensured.reason};
  }

  const docId = encodeURIComponent(String(analysis._id));
  try {
    const response = await fetchFn(
      `${config.url}/${encodeURIComponent(config.index)}/_doc/${docId}?refresh=wait_for`,
      {
        method: 'PUT',
        headers: config.headers,
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
        body: JSON.stringify(buildIndexDoc(analysis, config.index))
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

//bulk indexes existing MongoDB log analyses into OpenSearch (auto-upgrading index schema if needed)
export async function reindexLogAnalyses(
  analyses,
  {recreateOnSchemaMismatch = false, fetchFn = fetch} = {}
) {
  return bulkIndexDocs({
    entries: analyses.map((doc) => ({
      id: doc._id,
      doc: (indexName) => buildIndexDoc(doc, indexName)
    })),
    mapping: LOG_INDEX_MAPPING,
    indexEnvVar: 'OPENSEARCH_LOG_INDEX',
    defaultIndex: DEFAULT_LOG_INDEX,
    recreateOnSchemaMismatch,
    fetchFn
  });
}

function buildUserScopeFilter(userId) {
  return {
    bool: {
      should: [{term: {userId: userId.trim()}}, {term: {'userId.keyword': userId.trim()}}],
      minimum_should_match: 1
    }
  };
}

function collectHighlightEntries(highlightObj, out, seen) {
  if (!highlightObj || typeof highlightObj !== 'object') return;
  for (const [field, snippets] of Object.entries(highlightObj)) {
    if (!Array.isArray(snippets) || !snippets.length) continue;
    const label = HIGHLIGHT_LABELS[field] || field;
    const snippet = String(snippets[0]);
    const key = `${label}::${snippet}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({field, label, snippet});
  }
}

function extractHitHighlightsAndOffsets(hit) {
  const highlights = [];
  const seen = new Set();
  collectHighlightEntries(hit.highlight, highlights, seen);

  const offsets = {
    findings: [],
    unmatched: [],
    assets: []
  };

  const innerHits = hit.inner_hits || {};
  const collectInnerOffsets = (name, targetArr) => {
    const innerList = innerHits?.[name]?.hits?.hits;
    if (!Array.isArray(innerList)) return;
    for (const inner of innerList) {
      if (Number.isInteger(inner?._nested?.offset) && !targetArr.includes(inner._nested.offset)) {
        targetArr.push(inner._nested.offset);
      }
      collectHighlightEntries(inner.highlight, highlights, seen);
    }
  };

  collectInnerOffsets('matched_findings', offsets.findings);
  collectInnerOffsets('matched_findings_filter', offsets.findings);
  collectInnerOffsets('matched_unmatched', offsets.unmatched);
  collectInnerOffsets('matched_assets', offsets.assets);

  const hasMatchedOffsets =
    offsets.findings.length > 0 || offsets.unmatched.length > 0 || offsets.assets.length > 0;

  return {
    matchedHighlights: highlights.slice(0, 5),
    matchedOffsets: hasMatchedOffsets ? offsets : null
  };
}

function buildFindingFilterClauses({severity, kevOnly}) {
  const clauses = [];
  if (severity && severity !== 'All severities') {
    const normalizedSeverity =
      SEVERITY_NORMALIZATION[String(severity).trim().toLowerCase()] || severity;
    clauses.push({
      bool: {
        should: [
          {term: {'findings.severity': normalizedSeverity}},
          {term: {'findings.severity.keyword': normalizedSeverity}}
        ],
        minimum_should_match: 1
      }
    });
  }
  if (kevOnly) {
    clauses.push({term: {'findings.kev': true}});
  }
  return clauses;
}

//queries opensearch for matching log analyses with nested inner_hits, highlights, and relevance sorting; returns null if offline
export async function searchLogAnalysesWithMeta({
  userId = null,
  search = '',
  severity = '',
  kevOnly = false,
  sort = '',
  from = 0,
  size = 50,
  fetchFn = fetch
} = {}) {
  const config = getOpenSearchConfig();
  if (!config) return null;
  if (typeof userId !== 'string' || !userId.trim()) return {analyses: [], total: 0};
  if (isOpenSearchCircuitOpen(config.url)) return null;

  const trimmedSearch = typeof search === 'string' ? search.trim() : '';
  const findingFilterClauses = buildFindingFilterClauses({severity, kevOnly});

  const filter = [buildUserScopeFilter(userId)];
  if (findingFilterClauses.length) {
    filter.push({
      nested: {
        path: 'findings',
        inner_hits: {
          name: 'matched_findings_filter',
          size: 100,
          _source: false
        },
        query: {
          bool: {
            filter: findingFilterClauses
          }
        }
      }
    });
  }

  const must = [];
  if (trimmedSearch) {
    const highlightConfig = {
      pre_tags: ['[[MATCH]]'],
      post_tags: ['[[/MATCH]]']
    };

    must.push({
      bool: {
        should: [
          {
            multi_match: {
              query: trimmedSearch,
              fuzziness: 'AUTO',
              prefix_length: 2,
              fields: ['fileName^2']
            }
          },
          {
            match: {
              'fileName.autocomplete': {
                query: trimmedSearch,
                boost: 1.5
              }
            }
          },
          {
            nested: {
              path: 'assetSummaries',
              inner_hits: {
                name: 'matched_assets',
                size: 50,
                _source: false,
                highlight: {
                  ...highlightConfig,
                  fields: {
                    'assetSummaries.hostname': {},
                    'assetSummaries.os': {}
                  }
                }
              },
              query: {
                bool: {
                  should: [
                    {
                      multi_match: {
                        query: trimmedSearch,
                        fuzziness: 'AUTO',
                        prefix_length: 2,
                        fields: ['assetSummaries.hostname^2', 'assetSummaries.os^2']
                      }
                    },
                    {
                      multi_match: {
                        query: trimmedSearch,
                        fields: ['assetSummaries.hostname.autocomplete', 'assetSummaries.os.autocomplete']
                      }
                    }
                  ],
                  minimum_should_match: 1
                }
              }
            }
          },
          {
            nested: {
              path: 'findings',
              inner_hits: {
                name: 'matched_findings',
                size: 100,
                _source: false,
                highlight: {
                  ...highlightConfig,
                  fields: {
                    'findings.cveId': {},
                    'findings.cveId.text': {},
                    'findings.software': {},
                    'findings.os': {},
                    'findings.hostname': {},
                    'findings.title': {},
                    'findings.description': {fragment_size: 140, number_of_fragments: 1},
                    'findings.mitigation': {fragment_size: 140, number_of_fragments: 1}
                  }
                }
              },
              query: {
                bool: {
                  must: [
                    {
                      bool: {
                        should: [
                          {match: {'findings.cveId.text': {query: trimmedSearch, boost: 4}}},
                          {
                            match: {
                              'findings.cveId.autocomplete': {query: trimmedSearch, boost: 3}
                            }
                          },
                          {
                            multi_match: {
                              query: trimmedSearch,
                              fuzziness: 'AUTO',
                              prefix_length: 2,
                              fields: [
                                'findings.software^2',
                                'findings.os^2',
                                'findings.hostname^2',
                                'findings.title^2',
                                'findings.description',
                                'findings.mitigation'
                              ]
                            }
                          },
                          {
                            multi_match: {
                              query: trimmedSearch,
                              fields: [
                                'findings.software.autocomplete',
                                'findings.os.autocomplete',
                                'findings.hostname.autocomplete'
                              ]
                            }
                          }
                        ],
                        minimum_should_match: 1
                      }
                    }
                  ],
                  ...(findingFilterClauses.length ? {filter: findingFilterClauses} : {})
                }
              }
            }
          },
          {
            nested: {
              path: 'unmatched',
              inner_hits: {
                name: 'matched_unmatched',
                size: 100,
                _source: false,
                highlight: {
                  ...highlightConfig,
                  fields: {
                    'unmatched.software': {},
                    'unmatched.os': {},
                    'unmatched.hostname': {}
                  }
                }
              },
              query: {
                bool: {
                  should: [
                    {
                      multi_match: {
                        query: trimmedSearch,
                        fuzziness: 'AUTO',
                        prefix_length: 2,
                        fields: ['unmatched.software^2', 'unmatched.os^2', 'unmatched.hostname']
                      }
                    },
                    {
                      multi_match: {
                        query: trimmedSearch,
                        fields: ['unmatched.software.autocomplete', 'unmatched.os.autocomplete']
                      }
                    }
                  ],
                  minimum_should_match: 1
                }
              }
            }
          }
        ],
        minimum_should_match: 1
      }
    });
  }

  const safeFrom = Math.max(0, Number.isFinite(Number(from)) ? Math.floor(Number(from)) : 0);
  const safeSize = Math.min(100, Math.max(1, Number.isFinite(Number(size)) ? Math.floor(Number(size)) : 50));

  const resolvedSort = sort || (trimmedSearch ? 'relevance' : 'newest');
  let sortClause = [{createdAt: {order: 'desc'}}];
  if (resolvedSort === 'relevance' && trimmedSearch) {
    sortClause = ['_score', {createdAt: {order: 'desc'}}];
  } else if (resolvedSort === 'risk') {
    sortClause = [{riskScore: {order: 'desc', missing: '_last'}}, {createdAt: {order: 'desc'}}];
  }

  const body = {
    from: safeFrom,
    size: safeSize,
    track_total_hits: true,
    sort: sortClause,
    query: {
      bool: {
        must: must.length ? must : [{match_all: {}}],
        filter
      }
    }
  };

  if (trimmedSearch) {
    body.highlight = {
      pre_tags: ['[[MATCH]]'],
      post_tags: ['[[/MATCH]]'],
      fields: {
        fileName: {}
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

    return {
      total,
      analyses: hits.map((hit) => {
        const {matchedHighlights, matchedOffsets} = extractHitHighlightsAndOffsets(hit);
        return {
          ...hit._source,
          _id: hit._source?.id || hit._id,
          ...(matchedHighlights.length ? {matchedHighlights} : {}),
          ...(matchedOffsets ? {matchedOffsets} : {}),
          opensearch: hit._source?.opensearch || {
            indexed: true,
            skipped: false,
            index: config.index
          }
        };
      })
    };
  } catch {
    recordOpenSearchFailure(config.url);
    return null;
  }
}

//queries opensearch for matching log analyses if configured; returns null if offline/unconfigured so mongodb fallback runs
export async function searchLogAnalyses(options = {}) {
  const result = await searchLogAnalysesWithMeta(options);
  return result ? result.analyses : null;
}

//computes cross-report SIEM aggregations in OpenSearch for the current user/guest session; returns null if offline
export async function getLogAnalytics({userId = null, fetchFn = fetch} = {}) {
  const config = getOpenSearchConfig();
  if (!config) return null;
  if (typeof userId !== 'string' || !userId.trim()) return null;
  if (isOpenSearchCircuitOpen(config.url)) return null;

  const queryBody = {
    size: 0,
    track_total_hits: true,
    query: {
      bool: {
        filter: [buildUserScopeFilter(userId)]
      }
    },
    aggs: {
      avgRiskScore: {avg: {field: 'riskScore'}},
      maxRiskScore: {max: {field: 'riskScore'}},
      totalAssets: {sum: {field: 'assetsCount'}},
      criticalFindings: {sum: {field: 'severityCounts.Critical'}},
      highFindings: {sum: {field: 'severityCounts.High'}},
      mediumFindings: {sum: {field: 'severityCounts.Medium'}},
      lowFindings: {sum: {field: 'severityCounts.Low'}},
      kevNested: {
        nested: {path: 'findings'},
        aggs: {
          kevOnly: {
            filter: {term: {'findings.kev': true}},
            aggs: {reports: {reverse_nested: {}}}
          }
        }
      },
      findingsAgg: {
        nested: {path: 'findings'},
        aggs: {
          topCves: {
            terms: {field: 'findings.cveId', size: 5},
            aggs: {reportCount: {reverse_nested: {}}}
          },
          topSoftware: {
            terms: {field: 'findings.software.keyword', size: 5},
            aggs: {reportCount: {reverse_nested: {}}}
          }
        }
      },
      assetsAgg: {
        nested: {path: 'assetSummaries'},
        aggs: {
          topHosts: {
            terms: {field: 'assetSummaries.hostname.keyword', size: 5},
            aggs: {reportCount: {reverse_nested: {}}}
          }
        }
      }
    }
  };

  try {
    const response = await fetchFn(
      `${config.url}/${encodeURIComponent(config.index)}/_search`,
      {
        method: 'POST',
        headers: config.headers,
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
        body: JSON.stringify(queryBody)
      }
    );

    if (!response.ok) return null;
    recordOpenSearchSuccess(config.url);

    const data = await response.json();
    const totalRaw = data?.hits?.total;
    const totalReports =
      typeof totalRaw === 'number'
        ? totalRaw
        : typeof totalRaw?.value === 'number'
        ? totalRaw.value
        : 0;

    const aggs = data?.aggregations || {};
    const mapBuckets = (agg) =>
      Array.isArray(agg?.buckets)
        ? agg.buckets.map((b) => ({
            key: String(b.key),
            count: b.reportCount?.doc_count ?? b.doc_count ?? 0
          }))
        : [];

    const severityTotals = {
      Critical: Math.round(aggs.criticalFindings?.value || 0),
      High: Math.round(aggs.highFindings?.value || 0),
      Medium: Math.round(aggs.mediumFindings?.value || 0),
      Low: Math.round(aggs.lowFindings?.value || 0)
    };

    const kevReports =
      aggs.kevNested?.kevOnly?.reports?.doc_count ??
      aggs.kevReports?.doc_count ??
      0;

    return {
      totalReports,
      avgRiskScore: Number.isFinite(aggs.avgRiskScore?.value)
        ? Math.round(aggs.avgRiskScore.value * 10) / 10
        : 0,
      maxRiskScore: Number.isFinite(aggs.maxRiskScore?.value)
        ? Math.round(aggs.maxRiskScore.value * 10) / 10
        : 0,
      totalAssets: Math.round(aggs.totalAssets?.value || 0),
      kevReports,
      severityTotals,
      totalFindings:
        severityTotals.Critical +
        severityTotals.High +
        severityTotals.Medium +
        severityTotals.Low,
      topCves: mapBuckets(aggs.findingsAgg?.topCves || aggs.topCves),
      topSoftware: mapBuckets(aggs.findingsAgg?.topSoftware || aggs.topSoftware),
      topHosts: mapBuckets(aggs.assetsAgg?.topHosts || aggs.topHosts),
      source: 'opensearch'
    };
  } catch {
    recordOpenSearchFailure(config.url);
    return null;
  }
}

//checks cluster health and indexed document count (scoped to userId when provided) for the UI status indicator
export async function getOpenSearchStatus({userId = undefined, fetchFn = fetch} = {}) {
  let countQuery = null;
  let skipCount = false;

  if (userId !== undefined) {
    if (typeof userId === 'string' && userId.trim()) {
      countQuery = {
        query: {
          bool: {
            filter: [buildUserScopeFilter(userId)]
          }
        }
      };
    } else {
      skipCount = true;
    }
  }

  return getIndexClusterStatus({
    indexEnvVar: 'OPENSEARCH_LOG_INDEX',
    defaultIndex: DEFAULT_LOG_INDEX,
    countQuery,
    skipCount,
    fetchFn
  });
}

//removes a deleted analysis from opensearch if configured (if opensearch fails here it's fine since mongodb already deleted it)
export async function deleteIndexedLogAnalysis(id, {userId = null, fetchFn = fetch} = {}) {
  const config = getOpenSearchConfig();
  if (!config) return;

  try {
    if (typeof userId === 'string' && userId.trim()) {
      await fetchFn(
        `${config.url}/${encodeURIComponent(config.index)}/_delete_by_query?refresh=true`,
        {
          method: 'POST',
          headers: config.headers,
          signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
          body: JSON.stringify({
            query: {
              bool: {
                filter: [
                  buildUserScopeFilter(userId),
                  {
                    bool: {
                      should: [{term: {_id: String(id)}}, {term: {id: String(id)}}],
                      minimum_should_match: 1
                    }
                  }
                ]
              }
            }
          })
        }
      );
      return;
    }

    await fetchFn(
      `${config.url}/${encodeURIComponent(config.index)}/_doc/${encodeURIComponent(String(id))}?refresh=wait_for`,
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

export async function pruneOrphanedLogAnalyses(userId, validIds = [], {fetchFn = fetch} = {}) {
  const config = getOpenSearchConfig();
  if (!config || typeof userId !== 'string' || !userId.trim()) return;

  try {
    const validSet = new Set(Array.isArray(validIds) ? validIds.map(String).filter(Boolean) : []);
    const searchRes = await fetchFn(
      `${config.url}/${encodeURIComponent(config.index)}/_search`,
      {
        method: 'POST',
        headers: config.headers,
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
        body: JSON.stringify({
          size: 1000,
          _source: ['id'],
          query: {
            bool: {
              filter: [buildUserScopeFilter(userId)]
            }
          }
        })
      }
    );
    if (!searchRes.ok) return;

    const searchData = await searchRes.json();
    const orphanIds = (searchData?.hits?.hits || [])
      .map((hit) => String(hit?._source?.id || hit?._id || ''))
      .filter((id) => id && !validSet.has(id));

    if (!orphanIds.length) return;

    await fetchFn(
      `${config.url}/${encodeURIComponent(config.index)}/_delete_by_query?refresh=true`,
      {
        method: 'POST',
        headers: config.headers,
        signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
        body: JSON.stringify({
          query: {
            bool: {
              filter: [buildUserScopeFilter(userId), {ids: {values: orphanIds}}]
            }
          }
        })
      }
    );
  } catch {
    //best-effort cleanup
  }
}
