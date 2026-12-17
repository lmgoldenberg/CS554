import {requireAuth} from '@server/firebase/authHelpers.js';
import {sync_user} from '@server/mongodb/users.js';
//import { users_cache } from '@server/redis/redis';
//all redis related lines are commented out as per justins request
export async function POST(request){
  try{
    const decodedToken = await requireAuth(request.headers.get('authorization'))
    const retval = await sync_user(decodedToken)
    //await users_cache.flushDb()
    return Response.json(retval)
  }catch(e){
    return Response.json({error: e.error ?? 'Something went wrong'}, {status: e.status ?? 500})
  }
}