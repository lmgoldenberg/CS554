import {getAuthHeaders} from './logsApi';

export async function searchCves({
  search = '',
  severity = 'ALL',
  kevOnly = false,
  minScore = '',
  sort = '',
  page = 1,
  limit = 18,
  signal
} = {}) {
  const params = new URLSearchParams();
  if (search.trim()) params.set('search', search.trim());
  if (severity && severity !== 'ALL') params.set('severity', severity);
  if (kevOnly) params.set('kevOnly', 'true');
  if (minScore !== '' && Number(minScore) > 0) params.set('minScore', String(minScore));
  if (sort) params.set('sort', sort);
  if (page > 1) params.set('page', String(page));
  if (limit !== 18) params.set('limit', String(limit));

  const query = params.toString() ? `?${params.toString()}` : '';
  const res = await fetch(`/api/cves${query}`, { signal });
  const data = await res.json();
  if (!res.ok) {
    throw new Error(data.error || 'Failed to search CVEs.');
  }
  return data;
}

export async function syncCvesToOpenSearch() {
  const res = await fetch('/api/cves', { method: 'POST', headers: await getAuthHeaders() });
  const data = await res.json();
  if (!res.ok) {
    throw new Error(data.error || 'Failed to sync CVEs to OpenSearch.');
  }
  return data;
}
