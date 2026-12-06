import {
  createUserWithEmailAndPassword,
  signInWithEmailAndPassword,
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

export async function doSignOut(){
  await signOut(auth)
}