'use client';

import {useContext} from 'react';
import Link from 'next/link';
import {AuthContext} from '@/context/AuthContext';
import {doSignOut} from '@/firebase/FirebaseFunctions';

export default function Navigation(){
  const {currentUser, isAdmin, loadingUser} = useContext(AuthContext)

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
              <button className='button' onClick={doSignOut}>Sign out</button>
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