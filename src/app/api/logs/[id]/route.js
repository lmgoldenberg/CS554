import {delete_log_analysis, get_log_analysis_by_id} from '@server/mongodb/logs.js';
import {resolveOptionalUser} from '../_auth.js';
import { logs_cache } from '@server/redis/redis.js';
import xss from "xss"
export async function GET(request, context) {
  try {
    const user = await resolveOptionalUser(request);
    const {id} = await context.params;
    let redisKey = "logsid:"+xss(id)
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
      if(redisItem === "null") return Response.json({ error: "Log analysis not found" }, {status: 404})
      return Response.json({redisItem})
    }else{
      console.log("logs_cache miss " + redisKey)
    }
    let userid_input = null
    if(user){
      userid_input = xss(user._id)
    }
    const analysis = await get_log_analysis_by_id(xss(id), userid_input);//moved the null check to be out of the function call so i can xss the userid input if there is one
    await logs_cache.set(redisKey, JSON.stringify(analysis))
    if (!analysis) {
      return Response.json({error: 'Log analysis not found'}, {status: 404});
    }
    return Response.json({analysis});
  } catch (e) {
    return Response.json(
      {error: e.error ?? e.message ?? 'Something went wrong'},
      {status: e.status ?? 500}
    );
  }
}

export async function DELETE(request, context) {
  try {
    const user = await resolveOptionalUser(request);
    const {id} = await context.params;
    let userid_input = null
    if(user){
      userid_input = xss(user._id)
    }
    const result = await delete_log_analysis(xss(id), userid_input);//moved the null check to be out of the function call so i can xss the userid input if there is one
    await logs_cache.flushDb() //choosing to flush even if nothing was deleted just as a safety precaution
    if (!result) {
      return Response.json({error: 'Log analysis not found'}, {status: 404});
    }
    return Response.json(result);
  } catch (e) {
    return Response.json(
      {error: e.error ?? e.message ?? 'Something went wrong'},
      {status: e.status ?? 500}
    );
  }
}
