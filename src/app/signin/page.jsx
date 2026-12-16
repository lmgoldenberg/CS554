'use client';

import {useState} from 'react';
import Link from 'next/link';
import styles from '@/components/logs/LogIngestion.module.css';
import authStyles from '@/components/auth/auth.module.css';
import {useRouter} from 'next/navigation';
import {doSignInWithEmailAndPassword, getErrorMessage, doPasswordReset} from '@/firebase/FirebaseFunctions';
import SocialSignIn from '@/components/SocialSignIn';
import {getNextPage} from '@/lib/nextPage';

export default function SignIn(){
  const [error, setError] = useState('')
  const [message, setMessage] = useState('')
  const router = useRouter()

  async function handleSignIn(e){
    e.preventDefault()
    setMessage('')
    setError('')
    const {email, password} = e.target.elements
    try{
      await doSignInWithEmailAndPassword(email.value, password.value)
      router.push(getNextPage())
    }catch(e){
      setError(getErrorMessage(e))
    }
  }

  async function handlePasswordReset(e) {
    setError('')
    setMessage('')
    const email = e.target.form.elements.email
    //this button does not submit the form, so check the email the way the form would
    if (!email.checkValidity()) {
      setError('Enter a valid email above, then click Forgot password')
      return
    
    }
    try {
      
      await doPasswordReset(email.value)
      setMessage('If an account exists for that email, we sent a link to reset your password')

    } catch (e) {
      setError(getErrorMessage(e))
    }
  }

  return (
    <main>
      <div className={authStyles.authCard}>
        <h1>Sign in</h1>
        <p className={styles.subtitle}>Welcome back.</p>
        {error && <p className='error' role='alert'>{error}</p>}
        {message && <p className={styles.muted} role='status'>{message}</p>}
        <form onSubmit={handleSignIn}>
          <label>Email <input name='email' type='email' autoComplete='email' required /></label>
          <label>Password <input name='password' type='password' autoComplete='current-password' required /></label>
          <button type='submit' className='button primary'>Sign in</button>
          <button type='button' className={styles.linkBtn} onClick={handlePasswordReset}>Forgot password?</button>
        </form>
        <SocialSignIn setError={setError} />
        <p className={authStyles.switchPage}>New here? <Link href='/signup'>Sign up</Link></p>
      </div>
    </main>
  )
}