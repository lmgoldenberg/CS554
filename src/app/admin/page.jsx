'use client';

import {useContext, useEffect, useState} from 'react';
import {useRouter} from 'next/navigation';
import {AuthContext} from '@/context/AuthContext';
import {getUsers, setUserRole} from '@/lib/adminApi';
import styles from '@/components/logs/LogIngestion.module.css';

export default function AdminPage(){
  const {currentUser, loadingUser} = useContext(AuthContext)
  const [users, setUsers] = useState(null)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')
  const router = useRouter()

  useEffect(() => {
    //wait until firebase knows if someone is signed in
    if(loadingUser) return
    if(!currentUser){
      router.replace('/signin?next=/admin')
      return
    }
    getUsers().then(setUsers).catch((e) => setError(e.message))
  }, [currentUser, loadingUser, router])

  async function handleRoleChange(user){
    const makeAdmin = user.role !== 0
    const question = makeAdmin ? `Make ${user.email} an admin?` : `Remove admin access from ${user.email}?`
    if(!window.confirm(question)) return
    setError('')
    setSaving(true)
    try{
      const updated = await setUserRole(user._id, makeAdmin ? 0 : 1)
      setUsers(users.map((u) => u._id === updated._id ? updated : u))
    }catch(e){
      setError(e.message)
    }
    setSaving(false)
  }

  return (
    <main>
      <div className={styles.wrapper}>
        <div className={styles.pageHeader}>
          <div>
            <h1>Admin</h1>
            <p className={styles.subtitle}>See who has an account and choose who is an admin.</p>
          </div>
        </div>

        {error && <p className='error' role='alert'>{error}</p>}
        {!users && !error && <p className={styles.muted}>Loading users...</p>}

        {currentUser && users && (
          <section className={styles.card}>
            <div className={styles.cardHeader}>
              <h2>Users ({users.length})</h2>
            </div>
            <div className={styles.tableWrap}>
              <table className={styles.table}>
                <thead>
                  <tr>
                    <th>Name</th>
                    <th>Email</th>
                    <th>Email verified</th>
                    <th>Joined</th>
                    <th>Role</th>
                    <th>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {users.map((user) => (
                    <tr key={user._id}>
                      <td>{user.username}</td>
                      <td>{user.email}</td>
                      <td>{user.emailVerified ? 'Yes' : 'No'}</td>
                      <td>{new Date(user.createdAt).toLocaleDateString()}</td>
                      <td><span className={styles.badge}>{user.role === 0 ? 'Admin' : 'User'}</span></td>
                      <td>
                        {user.firebaseUid === currentUser.uid ? (
                          <span className={styles.muted}>This is you</span>
                        ) : (
                          <button
                            type='button'
                            className={user.role === 0 ? `${styles.smallBtn} ${styles.dangerBtn}` : styles.smallBtn}
                            onClick={() => handleRoleChange(user)}
                            disabled={saving}
                          >
                            {user.role === 0 ? 'Remove admin' : 'Make admin'}
                          </button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        )}
      </div>
    </main>
  )
}