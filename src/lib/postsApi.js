import {getAuthHeaders} from '@/lib/logsApi';

//anyone can view a post, so this one does not need a login token
export async function getPost(id){
  const response = await fetch(`/api/posts/${encodeURIComponent(id)}`)
  const data = await response.json()
  if(!response.ok){
    const error = new Error(data.error ?? 'Could not load this CVE')
    error.status = response.status
    throw error
  }
  return data
}

//adds the signed in user to the post's watchlist, or removes them if they are already on it
export async function toggleWatchlist(id){
  const response = await fetch(`/api/posts/${encodeURIComponent(id)}`, {
    method: 'POST',
    headers: await getAuthHeaders()
  })
  const data = await response.json()
  if(!response.ok) throw new Error(data.error ?? 'Could not update your watchlist')
  return data
}

//the server reads the user from the login token, so there is no id to send
export async function getWatchlist(){
  const response = await fetch('/api/users/watchlist', {headers: await getAuthHeaders()})
  const data = await response.json()
  if(!response.ok) throw new Error(data.error ?? 'Could not load your watchlist')
  return data
}