'use client';

import {useRouter} from 'next/navigation';
import {doSocialSignIn, getErrorMessage} from '@/firebase/FirebaseFunctions';

export default function SocialSignIn({setError}){
  const router = useRouter()

  async function handleClick(){
    setError('')
    try{
      await doSocialSignIn()
      router.push('/')
    }catch(e){
      //closing the Google window is not an error
      if(e.code === 'auth/popup-closed-by-user' || e.code === 'auth/cancelled-popup-request') return
      setError(getErrorMessage(e))
    }
  }

  return <button type='button' className='button' onClick={handleClick}>Continue with Google</button>
}