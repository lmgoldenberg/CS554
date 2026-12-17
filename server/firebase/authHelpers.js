import {adminAuth} from './firebaseAdmin.js';
import {get_user_by_firebase_uid, sync_user} from '../mongodb/users.js';

//takes the Authorization header ("Bearer <idToken>") and returns the verified Firebase token
export async function requireAuth(authorizationHeader){
  const [scheme, idToken] = authorizationHeader?.split(' ') ?? []
  if(scheme?.toLowerCase() !== 'bearer' || !idToken){
    throw {status: 401, error: 'Missing or malformed Authorization header'}
  }
  try{
    return await adminAuth.verifyIdToken(idToken)
  }catch(e){
    throw {status: 401, error: 'Invalid or expired token'}
  }
}

//returns the signed in user from our users collection
export async function requireUser(authorizationHeader){
  const token = await requireAuth(authorizationHeader)
  //someone signing in for the first time is not in our database yet, so add them
  return await get_user_by_firebase_uid(token.uid) ?? await sync_user(token)
}

//same as requireUser, but only lets admins (role 0) through
export async function requireAdmin(authorizationHeader){
  const user = await requireUser(authorizationHeader)
  if(user.role !== 0){
    throw {status: 403, error: 'Admin access required'}
  }
  return user
}