import {
  createUserWithEmailAndPassword,
  GoogleAuthProvider,
  signInWithEmailAndPassword,
  signInWithPopup,
  signOut,
  updateProfile,
  EmailAuthProvider,
  reauthenticateWithCredential,
  updatePassword,
  sendEmailVerification,
  sendPasswordResetEmail
} from 'firebase/auth';
import {auth} from './FirebaseConfig';

//creates or updates the signed in user in our database
async function syncUser(){
  //true gets a new token, so it includes a display name that was just added
  const idToken = await auth.currentUser.getIdToken(true)
  const response = await fetch('/api/users/sync', {
    method: 'POST',
    headers: {Authorization: `Bearer ${idToken}`}
  })
  if(!response.ok) throw new Error('Could not load your account, please sign in again')
}

// the link in the email should send the user back to our page
function returnTo(path){
  return {url: window.location.origin +path}
}

//firebase signs new users in right away, so sign them out to send them to the sign in page
export async function doCreateUserWithEmailAndPassword(email, password, displayName){
  await createUserWithEmailAndPassword(auth, email, password)
  await updateProfile(auth.currentUser, {displayName})
  await syncUser()
  // account already exissts so a failed email should not stop signup
  try {
    await sendEmailVerification(auth.currentUser, returnTo('/signin'))
  }
  catch (e) {
    console.error(e)
  }
  await signOut(auth)
}

export async function doSignInWithEmailAndPassword(email, password){
  await signInWithEmailAndPassword(auth, email, password)
  await syncUser()
}

export async function doSocialSignIn(){
  await signInWithPopup(auth, new GoogleAuthProvider())
  await syncUser()
}

export async function doSignOut(){
  await signOut(auth)
}

export async function doChangePassword(email, oldPassword, newPassword) {
  const credential = EmailAuthProvider.credential(email, oldPassword)
  await reauthenticateWithCredential(auth.currentUser, credential)
  await updatePassword(auth.currentUser, newPassword)
  await signOut(auth)
}

export async function doSendEmailVerification() {
  await sendEmailVerification(auth.currentUser, returnTo('/account'))
}

// refresh the account information after email verified
export async function refreshEmailVerified() {
  await auth.currentUser.reload()
  if (auth.currentUser.emailVerified) await syncUser()
}

export async function getAccount() {
  const idToken = await auth.currentUser.getIdToken()
  const response = await fetch('/api/users/account', {
    headers: {Authorization: `Bearer ${idToken}`}
  })
  if (!response.ok) throw new Error('Could not load account')
  return response.json()
}

export async function updateNotifications(notificationEnabled) {
  const idToken = await auth.currentUser.getIdToken()
  const response = await fetch('/api/users/account', {
    method: 'PATCH',
    headers: {Authorization: `Bearer ${idToken}`, 'Content-Type': 'application/json'},
    body: JSON.stringify({notificationEnabled})
  })
  if (!response.ok) throw new Error('Could not save your notification setting')
  return response.json()
}

//same message whether or not the account exists, so this can't be used to check which emails have accounts
export async function doPasswordReset(email) {
  try {
    await sendPasswordResetEmail(auth, email, returnTo('/siginin'))
  } catch(e) {
    if (e.code !== 'auth/user-not-found') throw e
  }
}


// error mappings

const errorMessages = {
  'auth/invalid-credential': 'Incorrect email or password',
  'auth/wrong-password': 'Incorrect email or password',
  'auth/user-not-found': 'Incorrect email or password',
  'auth/email-already-in-use': 'An account with this email already exists',
  'auth/weak-password': 'Password must be at least 6 characters',
  'auth/invalid-email': 'Please enter a valid email address',
  'auth/too-many-requests': 'Too many attempts, please try again later',
  'auth/network-request-failed': 'Could not reach the server, check your connection',
  'auth/popup-blocked': 'Allow pop-ups for this site to sign in with Google',
  'auth/account-exists-with-different-credential': 'An account with this email already exists, sign in with your password',
  'auth/missing-email': 'Please enter your email address'
}

//turns a firebase error code into a message users can read
export function getErrorMessage(error){
  return errorMessages[error.code] ?? error.message
}