import {getAuthHeaders} from '@/lib/logsApi';

export async function getUsers(){
  const response = await fetch('/api/admin/users', {headers: await getAuthHeaders()})
  const data = await response.json()
  if(!response.ok) throw new Error(data.error ?? 'Could not load users')
  return data
}

export async function setUserRole(id, role){
  const response = await fetch(`/api/admin/users/${encodeURIComponent(id)}`, {
    method: 'PATCH',
    headers: await getAuthHeaders({'Content-Type': 'application/json'}),
    body: JSON.stringify({role})
  })
  const data = await response.json()
  if(!response.ok) throw new Error(data.error ?? 'Could not change this role')
  return data
}