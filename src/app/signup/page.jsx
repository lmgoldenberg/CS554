'use client';

import {useState} from 'react';
import {doCreateUserWithEmailAndPassword} from '@/firebase/FirebaseFunctions.js';

export default function SignUp(){
  const [error, setError] = useState('')
  const [message, setMessage] = useState('')

  async function handleSignUp(e){
    e.preventDefault()
    setError('')
    setMessage('')
    const {displayName, email, passwordOne, passwordTwo} = e.target.elements
    if(passwordOne.value !== passwordTwo.value){
      setError('Passwords do not match')
      return
    }
    try{
      await doCreateUserWithEmailAndPassword(email.value, passwordOne.value, displayName.value)
      setMessage(`Account created for ${email.value}`)
    }catch(e){
      setError(e.message)
    }
  }

  return (
    <main>
      <h1>Sign up</h1>
      {error && <p role='alert'>{error}</p>}
      {message && <p>{message}</p>}
      <form onSubmit={handleSignUp}>
        <label>Name <input name='displayName' required /></label>
        <label>Email <input name='email' type='email' required /></label>
        <label>Password <input name='passwordOne' type='password' autoComplete='new-password' required /></label>
        <label>Confirm password <input name='passwordTwo' type='password' autoComplete='new-password' required /></label>
        <button type='submit'>Sign up</button>
      </form>
    </main>
  )
}