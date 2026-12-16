'use client';

import {useContext, useState} from 'react';
import Link from 'next/link';
import {AuthContext} from '@/context/AuthContext';
import {createComment} from '@/lib/commentsApi';
import Comment from './Comment';
import styles from '@/components/logs/LogIngestion.module.css';
import postStyles from './posts.module.css';

//onChange reloads the post
export default function CommentSection({post, userId, onChange}){
  const {currentUser} = useContext(AuthContext)
  const [draft, setDraft] = useState('')
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')

  async function save(change){
    let saved = false
    setError('')
    setSaving(true)
    try{
      await change()
      saved = true
      await onChange()
    }catch(e){
      setError(e.message)
    }
    setSaving(false)
    return saved
  }

  async function handleSubmit(e){
    e.preventDefault()
    if(await save(() => createComment(post._id, draft))) setDraft('')
  }

  //the server sends null when it could not load the comments
  if(!post.comments){
    return (
      <section className={`${styles.card} ${postStyles.commentSection}`}>
        <h2 id='comments'>Comments</h2>
        <p className={styles.muted}>Comments could not be loaded. Try refreshing the page.</p>
      </section>
    )
  }

  return (
    <section className={`${styles.card} ${postStyles.commentSection}`}>
      <h2 id='comments'>Comments ({post.comments.length})</h2>

      {currentUser ? (
        <form className={postStyles.commentForm} onSubmit={handleSubmit}>
          <label>
            Add a comment
            <textarea
              value={draft}
              onChange={(e) => setDraft(e.target.value)}
              placeholder='Share a fix or what worked for you'
              rows={3}
              maxLength={2000}
              required
            />
          </label>
          <button type='submit' className='button primary' disabled={saving || !draft.trim()}>Post comment</button>
        </form>
      ) : (
        <Link className='button primary' href={`/signin?next=/posts/${post._id}`}>Sign in to comment</Link>
      )}

      {error && <p className='error' role='alert'>{error}</p>}

      {post.comments.length === 0 ? (
        <p className={styles.muted}>No comments yet.</p>
      ) : (
        <ul className={postStyles.plainList}>
          {post.comments.map((comment) => (
            <Comment key={comment._id} comment={comment} userId={userId} saving={saving} onSave={save} />
          ))}
        </ul>
      )}
    </section>
  )
}
