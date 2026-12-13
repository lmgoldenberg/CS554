import { posts } from "@server/mongodb/mongoCollections";
import { get_all_posts } from "@server/mongodb/posts";

/**
 * 
 * WARNING, THIS ROUTE DOES NOT WORK RIGHT NOW! It gets the data, but it's too large to stringify, looking into alternatives ASAP.
 * Good news, it technically isn't required for the project!
 */
export async function GET(request){
  try{
    const posts_arr = await get_all_posts()
    console.log(posts_arr)
    return Response.json(out, {status: 200})
  }catch(e){
    console.log(e)
    return Response.json(
      { error: e?.error ?? "Could not get all posts" },
      { status: e?.status ?? 500 },
    );
  }
}