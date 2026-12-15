import { get_post_page } from "@server/mongodb/posts";
import { posts_comments_cache } from "@server/redis/redis"
import xss from "xss"

export async function GET(request, { params }){
  try{
    let { pagenum } = await params;
    let redisKey =  "postspage:"+xss(pagenum)
    let redisItem;
    pagenum = Number(xss(pagenum)) 
    if(typeof pagenum !== 'number') return Response.json({ error: "pagenum not a number" }, {status: 400})
    if(!Number.isSafeInteger(pagenum)) return Response.json({ error: "pagenum not a safe int" }, {status: 400})
    if(pagenum < 1) return Response.json({ error: "pagenum less than 1" }, {status: 400})
    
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
      if(redisItem === "null") return Response.json({ error: "Page of posts not found" }, {status: 404})
      if(typeof redisItem === 'object'){
        if(redisItem.data.length < 1) return Response.json({ error: "Page of posts not found" }, {status: 404})
        return Response.json(redisItem, {status: 200})
      }
      return Response.json(redisItem, {status: 200})
    }else{
      console.log("posts_comments_cache miss " + redisKey)
    }
    
    const page = await get_post_page(pagenum)
    await posts_comments_cache.set(redisKey, JSON.stringify(page))
    if(page.data.length < 1){
      return Response.json({ error: "Page of posts not found" }, {status: 404})
    }
    return Response.json(page, {status: 200})
  }catch(e){
    console.log(e)
    return Response.json(
      { error: e?.error ?? "Could not get page of posts" },
      { status: e?.status ?? 500 },
    );
  }
}