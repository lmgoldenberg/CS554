'use client';

import {useState} from 'react';
import {doSendEmailVerification, getErrorMessage} from '@/firebase/FirebaseFunctions';

export default function VerifyEmail({verified}){
  const [message, setMessage] = useState('')
  const [error, setError] = useState('')
  const [sending, setSending] = useState(false)

  if(verified) return <p>Email verified</p>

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
      <p>Your email is not verified yet. Verify it to get watchlist emails.</p>
      {error && <p className='error' role='alert'>{error}</p>}
      {message && <p role='status'>{message}</p>}
      <button type='button' className='button' onClick={handleResend} disabled={sending}>Resend verification email</button>
    </>
  )
}