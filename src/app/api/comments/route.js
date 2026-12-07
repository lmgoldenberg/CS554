import { requireUser } from "@server/firebase/authHelpers.js";
import { createComment } from "@server/mongodb/comments.js";
import { ObjectId } from "mongodb";
import { get_post_by_id } from "@server/mongodb/posts.js";

export async function POST(request) {
  try {
    const user = await requireUser(request.headers.get("authorization"));

    let data;
    try {
      data = await request.json();
    } catch (error) {
      return Response.json({ error: "Invalid JSON body" }, { status: 400 });
    }

    if (!data || typeof data !== "object" || Array.isArray(data)) {
      return Response.json({ error: "Invalid request body" }, { status: 400 });
    }
    const { postId, body } = data;

    if (!body || typeof body !== "string" || body.trim().length === 0) {
      return Response.json(
        { error: "Comment body must be a non-empty string" },
        { status: 400 },
      );
    }

    if (!postId || typeof postId !== "string" || !ObjectId.isValid(postId)) {
      return Response.json({ error: "Invalid post ID" }, { status: 400 });
    }

    const post = await get_post_by_id(postId);
    if (!post) {
      return Response.json(
        { error: "Cannot create comment for given postId" },
        { status: 404 },
      );
    }

    const comment = await createComment(body, user._id.toString(), postId);

    return Response.json(comment, { status: 201 });
  } catch (error) {
    return Response.json(
      { error: error?.error ?? "Could not create comment" },
      { status: error?.status ?? 500 },
    );
  }
}
