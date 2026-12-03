import {adminAuth} from './firebaseAdmin.js';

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