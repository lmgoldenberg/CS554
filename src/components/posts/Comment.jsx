'use client';

import {useContext, useState} from 'react';
import {AuthContext} from '@/context/AuthContext';
import {deleteComment, editComment, voteComment} from '@/lib/commentsApi';
import styles from '@/components/logs/LogIngestion.module.css';
import postStyles from './posts.module.css';

//onSave runs a change and reloads the comments, it returns false if the change failed
export default function Comment({comment, userId, saving, onSave}){
  const {isAdmin} = useContext(AuthContext)
  const [editing, setEditing] = useState(false)
  const [draft, setDraft] = useState('')

  const mine = comment.authorId === userId
  const upvoted = comment.upvotes.includes(userId)
  const downvoted = comment.downvotes.includes(userId)
  const cannotVote = saving || userId === null

  function startEditing(){
    setDraft(comment.body)
    setEditing(true)
  }

  async function handleEdit(e){
    e.preventDefault()
    if(await onSave(() => editComment(comment._id, draft))) setEditing(false)
  }

  function handleDelete(){
    if(window.confirm('Delete this comment?')) onSave(() => deleteComment(comment._id))
  }

  return (
    <li>
      <p className={postStyles.commentAuthor}>
        <strong>{comment.authorName}</strong>
        <span className={styles.muted}>
          {new Date(comment.createdAt).toLocaleString([], {dateStyle: 'medium', timeStyle: 'short'})}
        </span>
      </p>

      {editing ? (
        <form className={postStyles.commentForm} onSubmit={handleEdit}>
          <label>
            Edit your comment
            <textarea value={draft} onChange={(e) => setDraft(e.target.value)} rows={3} maxLength={2000} required />
          </label>
          <div className={styles.actionGroup}>
            <button type='submit' className='button primary' disabled={saving || !draft.trim()}>Save</button>
            <button type='button' className='button' onClick={() => setEditing(false)}>Cancel</button>
          </div>
        </form>
      ) : (
        <p className={postStyles.commentBody}>{comment.body}</p>
      )}

      <div className={postStyles.commentActions}>
        <button
          type='button'
          aria-label={`Upvote, ${comment.upvotes.length} so far`}
          aria-pressed={upvoted}
          disabled={cannotVote}
          onClick={() => onSave(() => voteComment(comment._id, upvoted ? 0 : 1))}
        >
          ▲ {comment.upvotes.length}
        </button>
        <button
          type='button'
          aria-label={`Downvote, ${comment.downvotes.length} so far`}
          aria-pressed={downvoted}
          disabled={cannotVote}
          onClick={() => onSave(() => voteComment(comment._id, downvoted ? 0 : -1))}
        >
          ▼ {comment.downvotes.length}
        </button>
        {mine && !editing && <button type='button' disabled={saving} onClick={startEditing}>Edit</button>}
        {(mine || isAdmin) && <button type='button' disabled={saving} onClick={handleDelete}>Delete</button>}
      </div>
    </li>
  )
}