//put all the log ingestion fetch calls in one place so its easy to wire up firebase auth tokens later
export async function getAuthHeaders(extraHeaders = {}) {
  //once login is working on the frontend, grab the firebase idToken and add `Authorization: Bearer ${token}` here
  return {...extraHeaders};
}

export async function listLogAnalyses({search = '', severity = ''} = {}) {
  const params = new URLSearchParams();
  if (search.trim()) params.set('search', search.trim());
  if (severity && severity !== 'All severities') params.set('severity', severity);
  const query = params.toString() ? `?${params.toString()}` : '';

  const res = await fetch(`/api/logs${query}`, {
    headers: await getAuthHeaders()
  });
  const data = await res.json();
  if (!res.ok) {
    throw new Error(data.error || 'Failed to load analyses.');
  }
  return data.analyses || [];
}

export async function ingestLogJson(fileName, payload) {
  const res = await fetch('/api/logs', {
    method: 'POST',
    headers: await getAuthHeaders({'Content-Type': 'application/json'}),
    body: JSON.stringify({fileName, payload})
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
