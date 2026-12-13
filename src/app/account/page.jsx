'use client';

import {useContext, useEffect, useState} from 'react';
import {useRouter} from 'next/navigation';
import {AuthContext} from '@/context/AuthContext';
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
      router.replace('/signin')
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
      <h1>Account</h1>
      {error && <p className='error' role='alert'>{error}</p>}
      {currentUser && account && (
        <>
          <p>Name: {account.username}</p>
          <p>Email: {account.email}</p>
          <VerifyEmail verified={account.emailVerified}/>
          <p>Member since {new Date(account.createdAt).toLocaleDateString()}</p>
          <h2>Notifications</h2>
          <label className='checkbox'>
            <input type='checkbox' checked={account.notificationEnabled} onChange={handleNotifications} />
            Email me when there is new activity on CVEs in my watchlist
          </label>
          <ChangePassword />
        </>
      )}
    </main>
  )
}