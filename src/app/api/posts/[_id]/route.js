import { requireUser } from "@server/firebase/authHelpers.js";
import { get_post_by_id, watchlist_post } from "@server/mongodb/posts";
import { ObjectId } from "mongodb";
import { posts_comments_cache } from "@server/redis/redis"
import xss from "xss"

export async function GET(request, { params }){
  try{
    const { _id } = await params;
    let redisKey =  "posts:"+xss(_id)
    let redisItem;
    /*
     * gonna just put the comment here and let it explain what this block does bc its confusing
     * So cache.get will either return null, 
     * or "null", the former being on a miss, 
     * the second being a result stored as not found,
     *  they both have different expected behaviors,
     *  so thats why i check for "null" and don't json.parse if it is "null",
     *  since it would turn it to null, causing both to have the same behavior.
     */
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
      if(redisItem === "null") return Response.json({ error: "Post not found" }, {status: 404})
      return Response.json(redisItem, {status: 200})
    }else{
      console.log("posts_comments_cache miss " + redisKey)
    }

    if (
      !_id ||
      typeof _id !== "string" ||
      !ObjectId.isValid(_id)
    ) {
      return Response.json({ error: "Invalid _id" }, { status: 400 });
    }

    const post = await get_post_by_id(xss(_id))
    if(post && post.comments !== null) await posts_comments_cache.set(redisKey, JSON.stringify(post), {EX: 3600})
    if(!post){
      return Response.json({ error: "Post not found" }, {status: 404})
    }
    return Response.json(post, {status: 200})
  }catch(e){
    return Response.json(
      { error: e?.error ?? "Could not get individual post" },
      { status: e?.status ?? 500 },
    );
  }
}

export async function POST(request, { params }){
  try{
    const user = await requireUser(request.headers.get("authorization"));
    const { _id } = await params;

    if (
      !_id ||
      typeof _id !== "string" ||
      !ObjectId.isValid(_id)
    ) {
      return Response.json({ error: "Invalid _id" }, { status: 400 });
    }

    const post = await get_post_by_id(xss(_id))
    if(!post){
      return Response.json({ error: "Post not found" }, {status: 404})
    }
    const updated_post = await watchlist_post(xss(_id), xss(user._id.toString()))
    await posts_comments_cache.flushDb();
    return Response.json(updated_post, {status: 200})
  }catch(e){
    console.log(e)
    return Response.json(
      { error: e?.error ?? "Could not update post" },
      { status: e?.status ?? 500 },
    );
  }  
}
