import { requireUser } from "@server/firebase/authHelpers.js";
import { get_post_by_id, watchlist_post } from "@server/mongodb/posts";
import { ObjectId } from "mongodb";

export async function GET(request, { params }){
  try{
    const { _id } = await params;

    if (
      !_id ||
      typeof _id !== "string" ||
      !ObjectId.isValid(_id)
    ) {
      return Response.json({ error: "Invalid _id" }, { status: 400 });
    }

    const post = await get_post_by_id(_id)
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

    const post = await get_post_by_id(_id)
    if(!post){
      return Response.json({ error: "Post not found" }, {status: 404})
    }
    const updated_post = await watchlist_post(_id, user._id.toString())
    return Response.json(updated_post, {status: 200})
  }catch(e){
    console.log(e)
    return Response.json(
      { error: e?.error ?? "Could not update post" },
      { status: e?.status ?? 500 },
    );
  }  
}
