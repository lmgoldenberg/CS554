'use client';

import {useContext, useEffect, useState} from 'react';
import Link from 'next/link';
import {useParams} from 'next/navigation';
import {AuthContext} from '@/context/AuthContext';
import {getAccount} from '@/firebase/FirebaseFunctions';
import {getPost} from '@/lib/postsApi';
import CveDetails from '@/components/posts/CveDetails';
import CommentSection from '@/components/posts/CommentSection';
import WatchlistButton from '@/components/posts/WatchlistButton';
import styles from '@/components/logs/LogIngestion.module.css';
import postStyles from '@/components/posts/posts.module.css';

export default function PostPage(){
  const {id} = useParams()
  const {currentUser, loadingUser} = useContext(AuthContext)
  const [post, setPost] = useState(null)
  const [userId, setUserId] = useState(null)
  const [error, setError] = useState('')

  useEffect(() => {
    getPost(id)
      .then(setPost)
      .catch((e) => setError(e.status === 400 || e.status === 404 ? 'We could not find that CVE.' : e.message))
  }, [id])

  //watchlists store our database user ids, so look up the signed in user's id
  useEffect(() => {
    if(loadingUser) return
    if(!currentUser){
      setUserId(null)
      return
    }
    getAccount().then((account) => setUserId(account._id)).catch(() => setUserId(null))
  }, [currentUser, loadingUser])

  return (
    <main>
      <div className={styles.wrapper}>
        <p className={postStyles.topLinks}>
          <Link className={postStyles.link} href='/'>Back to CVE search</Link>
          {post?.comments && <a className={postStyles.link} href='#comments'>Comments ({post.comments.length})</a>}
        </p>

        {error && (
          <section className={styles.card}>
            <h2>CVE not available</h2>
            <p className={styles.muted}>{error}</p>
          </section>
        )}

        {!post && !error && <p className={styles.muted}>Loading CVE...</p>}

        {post && (
          <>
            <CveDetails
              cve={post.cve}
              action={<WatchlistButton post={post} userId={userId} onUpdate={setPost} />}
            />
            <CommentSection post={post} userId={userId} onChange={async () => setPost(await getPost(id))} />
          </>
        )}

      </div>
    </main>
  )
}