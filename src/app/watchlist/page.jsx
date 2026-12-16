'use client';

import {useContext, useEffect, useState} from 'react';
import Link from 'next/link';
import {useRouter} from 'next/navigation';
import {AuthContext} from '@/context/AuthContext';
import {getWatchlist, toggleWatchlist} from '@/lib/postsApi';
import WatchlistCard from '@/components/posts/WatchlistCard';
import styles from '@/components/logs/LogIngestion.module.css';
import postStyles from '@/components/posts/posts.module.css';

export default function WatchlistPage(){
  const {currentUser, loadingUser} = useContext(AuthContext)
  const [posts, setPosts] = useState(null)
  const [removing, setRemoving] = useState(false)
  const [error, setError] = useState('')
  const router = useRouter()

  useEffect(() => {
    //wait until firebase knows if someone is signed in
    if(loadingUser) return
    if(!currentUser){
      router.replace('/signin?next=/watchlist')
      return
    }
    getWatchlist().then(setPosts).catch((e) => setError(e.message))
  }, [currentUser, loadingUser, router])

  async function handleRemove(id){
    setError('')
    setRemoving(true)
    try{
      await toggleWatchlist(id)
      //load the saved list again, it may have changed in another tab
      setPosts(await getWatchlist())
    }catch(e){
      setError(e.message)
    }
    setRemoving(false)
  }

  return (
    <main>
      <div className={styles.wrapper}>
        <div className={styles.pageHeader}>
          <div>
            <h1>My Watchlist</h1>
            <p className={styles.subtitle}>
              CVEs you are watching. Turn email updates on or off in <Link className={postStyles.link} href='/account'>My Account</Link>.
            </p>
          </div>
        </div>

        {error && <p className='error' role='alert'>{error}</p>}
        {!posts && !error && <p className={styles.muted}>Loading your watchlist...</p>}

        {currentUser && posts && (
          <section className={styles.card}>
            <div className={styles.cardHeader}>
              <h2>Watching ({posts.length})</h2>
            </div>
            {posts.length === 0 ? (
              <p className={styles.muted}>
                Your watchlist is empty. <Link className={postStyles.link} href='/'>Find a CVE to watch</Link>
              </p>
            ) : (
              <div className={styles.cveGrid}>
                {posts.map((post) => (
                  <WatchlistCard key={post._id} post={post} onRemove={handleRemove} disabled={removing} />
                ))}
              </div>
            )}
          </section>
        )}
      </div>
    </main>
  )
}