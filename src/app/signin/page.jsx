'use client';

import {useState} from 'react';
import {useRouter} from 'next/navigation';
import {doSignInWithEmailAndPassword, getErrorMessage} from '@/firebase/FirebaseFunctions';
import SocialSignIn from '@/components/SocialSignIn';

export default function SignIn(){
  const [error, setError] = useState('')
  const router = useRouter()

  async function handleSignIn(e){
    e.preventDefault()
    setError('')
    const {email, password} = e.target.elements
    try{
      await doSignInWithEmailAndPassword(email.value, password.value)
      router.push('/')
    }catch(e){
      setError(getErrorMessage(e))
    }
  }

  return (
    <main>
      <h1>Sign in</h1>
      {error && <p className='error' role='alert'>{error}</p>}
      <form onSubmit={handleSignIn}>
        <label>Email <input name='email' type='email' required /></label>
        <label>Password <input name='password' type='password' autoComplete='current-password' required /></label>
        <button type='submit' className='button primary'>Sign in</button>
      </form>
      <SocialSignIn setError={setError} />
    </main>
  )
}