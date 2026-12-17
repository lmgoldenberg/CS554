import {get_log_analytics} from '@server/mongodb/logs.js';
import {applyActorCookie, resolveLogActor} from '../_auth.js';
import xss from 'xss'
import { logs_cache } from '@server/redis/redis.js';
export async function GET(request) {
  try {
    const actor = await resolveLogActor(request, {createGuestIfMissing: false});
    let redisKey = "analytics:"+xss(actor.ownerId)
    let redisItem;
    try{
      let x = await logs_cache.get(redisKey)
      if(x !== "null"){
        redisItem = JSON.parse(x)
      }else{
        redisItem = x
      }
    }catch{
      redisItem = null
    }
    if(redisItem){
      console.log("logs_cache hit " + redisKey)
      return applyActorCookie(Response.json(redisItem), actor)
    }else{
      console.log("logs_cache miss " + redisKey)
    }
    const analytics = await get_log_analytics({userId: xss(actor.ownerId)});
    await logs_cache.set(redisKey, JSON.stringify(analytics))
    return applyActorCookie(Response.json(analytics), actor);
  } catch (e) {
    return applyActorCookie(
      Response.json(
        {error: e.error ?? e.message ?? 'Failed to load log analytics'},
        {status: e.status ?? 500}
      )
    );
  }
}
