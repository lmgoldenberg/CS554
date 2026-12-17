import {requireAuth} from '@server/firebase/authHelpers.js';
import {sync_user} from '@server/mongodb/users.js';
//import { users_cache } from '@server/redis/redis';
import xss from "xss"
//all redis related lines are commented out as per justins request
export async function POST(request){
  try{
    const decodedToken = await requireAuth(request.headers.get('authorization'))
    let retval = await sync_user(JSON.parse(xss(JSON.stringify(decodedToken)))) //convert to string, xss the entire thing, then convert it back to an object thing (i should honestly drop out and become a poet)
    //await users_cache.flushDb()
    return Response.json(retval)
  }catch(e){
    return Response.json({error: e.error ?? 'Something went wrong'}, {status: e.status ?? 500})
  }
}