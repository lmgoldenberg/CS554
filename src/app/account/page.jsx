'use client';

import {useContext, useEffect, useState} from 'react';
import {useRouter} from 'next/navigation';
import {AuthContext} from '@/context/AuthContext';
import styles from '@/components/logs/LogIngestion.module.css';
import authStyles from '@/components/auth/auth.module.css';
import {getAccount, updateNotifications, refreshEmailVerified} from '@/firebase/FirebaseFunctions';
import VerifyEmail from '@/components/VerifyEmail';
import ChangePassword from '@/components/ChangePassword';

async function loadAccount(){
  // check firebase again if email is not verified yet
  const account = await getAccount()
  if (account.emailVerified) return account
  await refreshEmailVerified()
  return getAccount()
}

export default function Account(){
  const {currentUser, loadingUser} = useContext(AuthContext)
  const [account, setAccount] = useState(null)
  const [error, setError] = useState('')
  const router = useRouter()

  useEffect(() => {
    //wait until firebase knows if someone is signed in
    if(loadingUser) return
    if(!currentUser){
      router.replace('/signin?next=/account')
      return
    }
    loadAccount().then(setAccount).catch((e) => setError(e.message))
  }, [currentUser, loadingUser, router])

  async function handleNotifications(e){
    setError('')
    try{
      setAccount(await updateNotifications(e.target.checked))
    }catch(e){
      setError(e.message)
    }
  }

  return (
    <main>
      <div className={styles.wrapper}>
        <div className={styles.pageHeader}>
          <div>
            <h1>My Account</h1>
            <p className={styles.subtitle}>Your profile, notifications and password.</p>
          </div>
        </div>

        {error && <p className='error' role='alert'>{error}</p>}
        {!account && !error && <p className={styles.muted}>Loading your account...</p>}

        {currentUser && account && (
          <div className={authStyles.accountColumns}>
            <div>
              <section className={styles.card}>
                <div className={styles.cardHeader}>
                  <h2>Profile</h2>
                </div>
                <dl className={authStyles.details}>
                  <div>
                    <dt>Name</dt>
                    <dd>{account.username}</dd>
                  </div>
                  <div>
                    <dt>Email</dt>
                    <dd>{account.email}</dd>
                  </div>
                  <div>
                    <dt>Member since</dt>
                    <dd>{new Date(account.createdAt).toLocaleDateString()}</dd>
                  </div>
                </dl>
                <VerifyEmail verified={account.emailVerified}/>
              </section>

              <section className={styles.card}>
                <div className={styles.cardHeader}>
                  <h2>Notifications</h2>
                </div>
                <label className='checkbox'>
                  <input type='checkbox' checked={account.notificationEnabled} onChange={handleNotifications} />
                  Email me when there is new activity on CVEs in my watchlist
                </label>
              </section>
            </div>
            <ChangePassword />
          </div>
        )}
      </div>
    </main>
  )
}