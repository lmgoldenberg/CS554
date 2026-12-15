'use client';

import {useState} from 'react';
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
      <h1>Sign in</h1>
      {error && <p className='error' role='alert'>{error}</p>}
      {message && <p role='status'>{message}</p>}
      <form onSubmit={handleSignIn}>
        <label>Email <input name='email' type='email' required /></label>
        <label>Password <input name='password' type='password' autoComplete='current-password' required /></label>
        <button type='submit' className='button primary'>Sign in</button>
        <button type='button' className='button' onClick={handlePasswordReset}>Forogt password?</button>
      </form>
      <SocialSignIn setError={setError} />
    </main>
  )
}