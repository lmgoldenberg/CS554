'use client'

import { useContext, useState} from "react";
import styles from "@/components/logs/LogIngestion.module.css";
import { AuthContext } from "@/context/AuthContext";
import { doChangePassword, getErrorMessage, passwordHint } from "@/firebase/FirebaseFunctions";

export default function ChangePassword() {
    const {currentUser} = useContext(AuthContext)
    const [error, setError] = useState('')

    // google accounts have no password here, google manages it
    const hasPassword = currentUser.providerData.some((provider) => provider.providerId === 'password')
    if (!hasPassword) return null

    async function handleChangePassword(e) {
        e.preventDefault()
        setError('')
        const {currentPassword, newPasswordOne, newPasswordTwo} = e.target.elements
        if (newPasswordOne.value !== newPasswordTwo.value) {
            setError('New passwords do not match')
            return
        }
        try {
            await doChangePassword(currentUser.email, currentPassword.value, newPasswordOne.value)
            alert('Your password was changed, please sign in again')
        }
        catch (e) {
            if (e.code==='auth/invalid-credential' || e.code === 'auth/wrong-password') setError('Current password is incorrect')
                else setError(getErrorMessage(e))
        }
    }

    return (
        <section className={styles.card}>
        <div className={styles.cardHeader}>
            <h2>Change password</h2>
        </div>
        {error && <p className='error' role='alert'>{error}</p>}
        <form onSubmit={handleChangePassword}>
            <label>Current password <input name='currentPassword' type='password' autoComplete='current-password' required /></label>
            <label>New password <input name='newPasswordOne' type='password' autoComplete='new-password' aria-describedby='passwordHint' required /></label>
            <p id='passwordHint' className={styles.muted}>{passwordHint}</p>
            <label>Confirm new password <input name='newPasswordTwo' type='password' autoComplete='new-password' required /></label>
            <button type='submit' className='button primary'>Change password</button>
        </form>
        </section>
    )


}