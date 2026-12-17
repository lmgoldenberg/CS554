import {requireUser} from '@server/firebase/authHelpers.js';
import {update_user_notifications} from '@server/mongodb/users.js';
//import { users_cache } from "@server/redis/redis" 
import xss from "xss"
//all redis related lines are commented out as per justins request
export async function GET(request){
  try{
    // let redisKey = "users:"+request.headers.get('authorization')
    // let redisItem;
    // try{
    //   let x = await users_cache.get(redisKey)
    //   redisItem = JSON.parse(x)
    // }catch{
    //   redisItem = null
    // }
    // if(redisItem){
    //   console.log("users_cache hit " + "redacted") //not printing key in console.log for users since it contains auth token 
    //   return Response.json(redisItem)
    // }else{
    //   console.log("users_cache miss " + "redacted")
    // }
    const user = await requireUser(request.headers.get('authorization'))
    //await users_cache.set(redisKey,JSON.stringify(user))
    return Response.json(JSON.parse(xss(JSON.stringify(user))))////WARNING: THIS CONVERTS DATES STORED FROM ISO DATE TYPE TO STRING, HOWEVER WE SHOULD PROTECT AGAINST XSS HERE
  }catch(e){
    return Response.json({error: e.error ?? 'Error fetching user account'}, {status: e.status ?? 500})
  }
}

export async function PATCH(request){//body notification needs xss maybe, should be fine since its a bool, but also better safe than sorry is the approach for xss
  try{
    const user = await requireUser(request.headers.get('authorization'))
    //a missing or invalid JSON body becomes null, so the check below returns a 400
    const body = await request.json().catch(() => null)
    let retval = await update_user_notifications(xss(user._id), body?.notificationEnabled) //not xssing this for now since it is a bool, so it cannot be a string
    //await users_cache.flushDb() commented out as per justins request
    return Response.json(retval)
  }catch(e){
    return Response.json({error: e.error ?? 'Error patching user account'}, {status: e.status ?? 500})
  }
}