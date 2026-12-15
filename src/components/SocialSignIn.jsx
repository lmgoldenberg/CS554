'use client';

import {useRouter} from 'next/navigation';
import {doSocialSignIn, getErrorMessage} from '@/firebase/FirebaseFunctions';
import {getNextPage} from '@/lib/nextPage';
import authStyles from '@/components/auth/auth.module.css';

export default function SocialSignIn({setError}){
  const router = useRouter()

  async function handleClick(){
    setError('')
    try{
      await doSocialSignIn()
      router.push(getNextPage())
    }catch(e){
      //closing the Google window is not an error
      if(e.code === 'auth/popup-closed-by-user' || e.code === 'auth/cancelled-popup-request') return
      setError(getErrorMessage(e))
    }
  }

  return (
    <>
      <p className={authStyles.divider}>or</p>
      <button type='button' className='button google' onClick={handleClick}>
        <img src='/images/google-logo.svg' alt='' width={18} height={18} />
        Continue with Google
      </button>
    </>
  )
}