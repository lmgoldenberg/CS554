'use client';

import {useContext} from 'react';
import Link from 'next/link';
import {usePathname, useRouter} from 'next/navigation';
import {AuthContext} from '@/context/AuthContext';
import {doSignOut} from '@/firebase/FirebaseFunctions';

export default function Navigation(){
  const {currentUser, isAdmin, loadingUser} = useContext(AuthContext)
  const pathname = usePathname()
  const router = useRouter()

  async function handleSignOut(){
    await doSignOut()
    //the other account pages already send signed out users to the sign in page
    if(pathname === '/logs') router.push('/')
  }

  return (
    <nav className='navbar'>
      <Link href='/'>CVE Tracker</Link>
      {!loadingUser && (
        <div className='nav-links'>
          <Link className='button' href='/logs'>Log Ingestion</Link>
          {currentUser ? (
            <>
              {isAdmin && <Link className='button' href='/admin'>Admin</Link>}
              <Link className='button' href='/watchlist'>My Watchlist</Link>
              <Link className='button' href='/account'>My Account</Link>
              <button className='button' onClick={handleSignOut}>Sign out</button>
            </>
          ) : (
            <>
              <Link className='button' href='/signin'>Sign in</Link>
              <Link className='button primary' href='/signup'>Sign up</Link>
            </>
          )}
        </div>
      )}
    </nav>
  )
}