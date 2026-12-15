import { auth } from '@/firebase/FirebaseConfig';

//central spot for log ingestion fetch calls 
export async function getAuthHeaders(extraHeaders = {}) {
  const headers = { ...extraHeaders };
  if (auth?.currentUser) {
    const token = await auth.currentUser.getIdToken();
    headers.Authorization = `Bearer ${token}`;
  }
  return headers;
}

export async function listLogAnalysesWithMeta({
  search = '',
  severity = '',
  kevOnly = false,
  sort = '',
  page = 1,
  limit = 20,
  signal
} = {}) {
  const params = new URLSearchParams();
  if (search.trim()) params.set('search', search.trim());
  if (severity && severity !== 'All severities') params.set('severity', severity);
  if (kevOnly) params.set('kevOnly', 'true');
  if (sort) params.set('sort', sort);
  if (page > 1) params.set('page', String(page));
  if (limit !== 20) params.set('limit', String(limit));
  const query = params.toString() ? `?${params.toString()}` : '';

  const res = await fetch(`/api/logs${query}`, {
    headers: await getAuthHeaders(),
    signal
  });
  const data = await res.json();
  if (!res.ok) {
    throw new Error(data.error || 'Failed to load analyses.');
  }
  return {
    analyses: data.analyses || [],
    total: typeof data.total === 'number' ? data.total : (data.analyses || []).length,
    page: data.page || 1,
    limit: data.limit || limit,
    searchBackend: data.searchBackend || 'mongodb'
  };
}

export async function getLogAnalytics() {
  const res = await fetch('/api/logs/analytics', {
    headers: await getAuthHeaders()
  });
  const data = await res.json();
  if (!res.ok) {
    throw new Error(data.error || 'Failed to load log analytics.');
  }
  return data;
}

export async function listLogAnalyses({ search = '', severity = '' } = {}) {
  const { analyses } = await listLogAnalysesWithMeta({ search, severity });
  return analyses;
}

export async function getOpenSearchStatus() {
  const res = await fetch('/api/logs/opensearch', {
    headers: await getAuthHeaders()
  });
  const data = await res.json();
  if (!res.ok) {
    throw new Error(data.error || 'Failed to check OpenSearch status.');
  }
  return data;
}

export async function syncLogsToOpenSearch() {
  const res = await fetch('/api/logs/opensearch', {
    method: 'POST',
    headers: await getAuthHeaders()
  });
  const data = await res.json();
  if (!res.ok) {
    throw new Error(data.error || 'Failed to sync logs to OpenSearch.');
  }
  return data;
}

export async function ingestLogJson(fileName, payload) {
  const res = await fetch('/api/logs', {
    method: 'POST',
    headers: await getAuthHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify({ fileName, payload })
  });
  const data = await res.json();
  if (!res.ok) {
    throw new Error(data.error || 'Unable to ingest log file.');
  }
  return data.analysis;
}

export async function ingestLogFile(file) {
  const formData = new FormData();
  formData.append('file', file);

  const res = await fetch('/api/logs', {
    method: 'POST',
    headers: await getAuthHeaders(),
    body: formData
  });
  const data = await res.json();
  if (!res.ok) {
    throw new Error(data.error || 'Unable to analyze this JSON file.');
  }
  return data.analysis;
}

export async function deleteLogAnalysis(id) {
  const res = await fetch(`/api/logs/${encodeURIComponent(id)}`, {
    method: 'DELETE',
    headers: await getAuthHeaders()
  });
  const data = await res.json();
  if (!res.ok) {
    throw new Error(data.error || 'Could not delete analysis.');
  }
  return data;
}
