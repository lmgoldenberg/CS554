'use client';

import {createContext, useEffect, useState} from 'react';
import {onAuthStateChanged} from 'firebase/auth';
import {auth} from '@/firebase/FirebaseConfig';
import {getAccount} from '@/firebase/FirebaseFunctions';

export const AuthContext = createContext();

export function AuthProvider({children}){
  const [currentUser, setCurrentUser] = useState(null)
  const [loadingUser, setLoadingUser] = useState(true)
  const [isAdmin, setIsAdmin] = useState(false)

  useEffect(() => {
    return onAuthStateChanged(auth, (user) => {
      setCurrentUser(user)
      setLoadingUser(false)
    })
  }, [])

  //only decides what to show, the server checks the role again on every admin request
  useEffect(() => {
    setIsAdmin(false)
    if(!currentUser) return
    let ignore = false
    getAccount()
      .then((account) => {
        //skip a late answer if someone else has signed in since
        if(!ignore) setIsAdmin(account.role === 0)
      })
      .catch(() => {})
    return () => {ignore = true}
  }, [currentUser])

  return (
    <AuthContext.Provider value={{currentUser, loadingUser, isAdmin}}>
      {children}
    </AuthContext.Provider>
  )
}