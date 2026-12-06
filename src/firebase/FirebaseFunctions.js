import {
  createUserWithEmailAndPassword,
  GoogleAuthProvider,
  signInWithEmailAndPassword,
  signInWithPopup,
  signOut,
  updateProfile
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

//firebase signs new users in right away, so sign them out to send them to the sign in page
export async function doCreateUserWithEmailAndPassword(email, password, displayName){
  await createUserWithEmailAndPassword(auth, email, password)
  await updateProfile(auth.currentUser, {displayName})
  await syncUser()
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
  'auth/account-exists-with-different-credential': 'An account with this email already exists, sign in with your password'
}

//turns a firebase error code into a message users can read
export function getErrorMessage(error){
  return errorMessages[error.code] ?? error.message
}