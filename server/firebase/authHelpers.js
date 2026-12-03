import {adminAuth} from './firebaseAdmin.js';
import {get_user_by_id} from '../mongodb/users.js';

//takes the Authorization header ("Bearer <idToken>") and returns the verified user, including their uid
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

//same as requireAuth, but only lets admins (role 0) through
export async function requireAdmin(authorizationHeader){
  const decodedToken = await requireAuth(authorizationHeader)
  const user = await get_user_by_id(decodedToken.uid)
  if(user?.role !== 0){
    throw {status: 403, error: 'Admin access required'}
  }
  return decodedToken
}