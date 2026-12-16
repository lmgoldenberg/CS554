import {delete_log_analysis, get_log_analysis_by_id} from '@server/mongodb/logs.js';
import {resolveOptionalUser} from '../_auth.js';
import { logs_cache } from '@server/redis/redis.js';
import xss from "xss"
import {applyActorCookie, assertSameOriginRequest, resolveLogActor} from '../_auth.js';

export async function GET(request, context) {
  try {
    const actor = await resolveLogActor(request, {createGuestIfMissing: false});
    if (!actor.ownerId) {
      return applyActorCookie(
        Response.json(
          {error: 'Authentication or a valid guest session is required'},
          {status: 401}
        ),
        actor
      );
    }
    const {id} = await context.params;

    let redisKey = "logsid:"+xss(id)
    let redisItem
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
      if(!analysis) return applyActorCookie(Response.json({ error: "Log analysis not found" }, {status: 404}), actor);
      if(analysis = "null") return applyActorCookie(Response.json({ error: "Log analysis not found" }, {status: 404}), actor);
      return applyActorCookie(Response.json({analysis: redisItem}), actor)
    }else{
      console.log("logs_cache miss " + redisKey)
    }

    const analysis = await get_log_analysis_by_id(id, actor.ownerId);
    await logs_cache.set(redisKey, JSON.stringify(analysis))
    if (!analysis) {
      return applyActorCookie(
        Response.json({error: 'Log analysis not found'}, {status: 404}),
        actor
      );
    }
    return applyActorCookie(Response.json({analysis}), actor);
  } catch (e) {
    return applyActorCookie(
      Response.json(
        {error: e.error ?? e.message ?? 'Something went wrong'},
        {status: e.status ?? 500}
      )
    );
  }
}

export async function DELETE(request, context) {
  try {
    assertSameOriginRequest(request);
    const actor = await resolveLogActor(request, {createGuestIfMissing: false});
    if (!actor.ownerId) {
      return applyActorCookie(
        Response.json(
          {error: 'Authentication or a valid guest session is required'},
          {status: 401}
        ),
        actor
      );
    }
    const {id} = await context.params;
    const result = await delete_log_analysis(id, actor.ownerId);//rexss me! - lewis
    await logs_cache.flushDb() //choosing to flush even if nothing was deleted just as a safety precaution
    if (!result) {
      return applyActorCookie(
        Response.json({error: 'Log analysis not found'}, {status: 404}),
        actor
      );
    }
    return applyActorCookie(Response.json(result), actor);
  } catch (e) {
    return applyActorCookie(
      Response.json(
        {error: e.error ?? e.message ?? 'Something went wrong'},
        {status: e.status ?? 500}
      )
    );
  }
}
