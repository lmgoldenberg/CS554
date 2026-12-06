'use client';

import {createContext, useEffect, useState} from 'react';
import {onAuthStateChanged} from 'firebase/auth';
import {auth} from '@/firebase/FirebaseConfig';

export const AuthContext = createContext();

export function AuthProvider({children}){
  const [currentUser, setCurrentUser] = useState(null)
  const [loadingUser, setLoadingUser] = useState(true)

  useEffect(() => {
    return onAuthStateChanged(auth, (user) => {
      setCurrentUser(user)
      setLoadingUser(false)
    })
  }, [])

  return (
    <AuthContext.Provider value={{currentUser, loadingUser}}>
      {children}
    </AuthContext.Provider>
  )
}