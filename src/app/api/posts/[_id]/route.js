import { requireUser } from "@server/firebase/authHelpers.js";
import { get_post_by_id, watchlist_post } from "@server/mongodb/posts";

// export async function GET(request){

// }
export async function POST(request, { params }){
  /*
  TODO: Validation, error handling
  */
  const user = await requireUser(request.headers.get("authorization"));
  const { _id } = await params;
  
  const post = get_post_by_id(_id)
  if(!post){
    return Response.json({ error: "Post not found" }, {status: 404})
  }
  const updated_post = await watchlist_post(_id, user._id.toString())
  return Response.json(updated_post, {status: 200}) //may adjust specific code later
}
