'use client';

import {useContext, useState} from 'react';
import Link from 'next/link';
import {AuthContext} from '@/context/AuthContext';
import {toggleWatchlist} from '@/lib/postsApi';
import styles from '@/components/logs/LogIngestion.module.css';
import postStyles from './posts.module.css';

//userId is the signed in user's database id, it is null until their account has loaded
export default function WatchlistButton({post, userId, onUpdate}){
  const {currentUser} = useContext(AuthContext)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')

  const watchers = post.watchlist.length
  const watching = userId !== null && post.watchlist.includes(userId)

  async function handleClick(){
    setError('')
    setSaving(true)
    try{
      onUpdate(await toggleWatchlist(post._id))
    }catch(e){
      setError(e.message)
    }
    setSaving(false)
  }

  return (
    <div className={postStyles.watchBox}>
      {currentUser ? (
        <button
          type='button'
          className={watching ? 'button' : 'button primary'}
          onClick={handleClick}
          disabled={saving || userId === null}
        >
          {watching ? 'Remove from watchlist' : 'Add to watchlist'}
        </button>
      ) : (
        <Link className='button primary' href={`/signin?next=/posts/${post._id}`}>Sign in to watch</Link>
      )}
      <span className={styles.muted}>{watchers === 1 ? '1 person watching' : `${watchers} people watching`}</span>
      {error && <p className='error' role='alert'>{error}</p>}
    </div>
  )
}