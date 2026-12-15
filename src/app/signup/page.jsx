'use client';

import {useState} from 'react';
import {useRouter} from 'next/navigation';
import {doCreateUserWithEmailAndPassword, getErrorMessage} from '@/firebase/FirebaseFunctions.js';
import SocialSignIn from '@/components/SocialSignIn';

export default function SignUp(){
  const [error, setError] = useState('')
  const router = useRouter()

  async function handleSignUp(e){
    e.preventDefault()
    setError('')
    const {displayName, email, passwordOne, passwordTwo} = e.target.elements
    //required still accepts a name made only of spaces
    const name = displayName.value.trim()
    if(!name){
      setError('Please enter your name')
      return
    }
    if(passwordOne.value !== passwordTwo.value){
      setError('Passwords do not match')
      return
    }
    try{
      await doCreateUserWithEmailAndPassword(email.value, passwordOne.value, name)
      // redirect to sign in page
      alert('Account created, check your email for a link to verify')
      router.push('/signin')
    }catch(e){
      setError(getErrorMessage(e))
    }
  }

  return (
    <main>
      <h1>Sign up</h1>
      {error && <p className='error' role='alert'>{error}</p>}
      <form onSubmit={handleSignUp}>
        <label>Name <input name='displayName' required /></label>
        <label>Email <input name='email' type='email' required /></label>
        <label>Password <input name='passwordOne' type='password' autoComplete='new-password' required /></label>
        <label>Confirm password <input name='passwordTwo' type='password' autoComplete='new-password' required /></label>
        <button type='submit' className='button primary'>Sign up</button>
      </form>
      <SocialSignIn setError={setError} />
    </main>
  )
}