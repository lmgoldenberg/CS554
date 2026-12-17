import {requireUser} from '@server/firebase/authHelpers.js';
import {get_watchlist_by_user} from '@server/mongodb/watchlist.js';
import xss from 'xss'
import { posts_comments_cache } from '@server/redis/redis';
// works like account route

//i know said i wouldnt redis anything users, but i think this deserves an exception since its both a posts and users feature
export async function GET(request){
  try{
    const user = await requireUser(request.headers.get('authorization'))
    let redisKey = "watchlists:"+xss(user._id)
    let redisItem;
    try{
      let x = await posts_comments_cache.get(redisKey)
      if(x !== "null"){
        redisItem = JSON.parse(x)
      }else{
        redisItem = x
      }
    }catch{
      redisItem = null
    }
    if(redisItem){
      console.log("posts_comments_cache hit " + redisKey)
      return Response.json(redisItem)
    }else{
      console.log("posts_comments_cache miss " + redisKey)
    }
    const retval = await get_watchlist_by_user(xss(user._id)) //moved from being a one liner for caching
    await posts_comments_cache.set(redisKey, JSON.stringify(retval))
    return Response.json(retval)
  }catch(e){
    return Response.json({error: e.error ?? 'Error fetching watchlist'}, {status: e.status ?? 500})
  }
}