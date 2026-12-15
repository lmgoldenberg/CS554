'use client';

import {useState} from 'react';
import styles from '@/components/logs/LogIngestion.module.css';
import authStyles from '@/components/auth/auth.module.css';
import {doSendEmailVerification, getErrorMessage} from '@/firebase/FirebaseFunctions';

export default function VerifyEmail({verified}){
  const [message, setMessage] = useState('')
  const [error, setError] = useState('')
  const [sending, setSending] = useState(false)

  if(verified) return <p className={authStyles.verified}>Email verified</p>

  async function handleResend(){
    setError('')
    setMessage('')
    setSending(true)
    try{
      await doSendEmailVerification()
      setMessage('Verification email sent, check your inbox')
    }catch(e){
      setError(getErrorMessage(e))
    }
    setSending(false)
  }

  return (
    <>
      <p className={styles.muted}>Your email is not verified yet. Verify it to get watchlist emails.</p>
      {error && <p className='error' role='alert'>{error}</p>}
      {message && <p className={styles.muted} role='status'>{message}</p>}
      <button type='button' className={`${styles.smallBtn} ${authStyles.resend}`} onClick={handleResend} disabled={sending}>Resend verification email</button>
    </>
  )
}