import {getAuthHeaders} from '@/lib/logsApi';

async function send(path, method, body){
  const response = await fetch(`/api/comments${path}`, {
    method,
    headers: await getAuthHeaders({'Content-Type': 'application/json'}),
    body: JSON.stringify(body)
  })
  const data = await response.json()
  if(!response.ok) throw new Error(data.error ?? 'Could not save your change')
  return data
}

export function createComment(postId, body){
  return send('', 'POST', {postId, body})
}

//1 is an upvote, -1 is a downvote and 0 takes the vote back
export function voteComment(id, vote){
  return send(`/${encodeURIComponent(id)}`, 'POST', {vote})
}

export function editComment(id, body){
  return send(`/${encodeURIComponent(id)}`, 'PATCH', {body})
}

export function deleteComment(id){
  return send(`/${encodeURIComponent(id)}`, 'DELETE')
}