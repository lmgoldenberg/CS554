import { requireUser } from "@server/firebase/authHelpers.js";
import {
  getCommentById,
  deleteComment,
  patchComment,
  voteComment,
} from "@server/mongodb/comments.js";
import { ObjectId } from "mongodb";

export async function POST(request, { params }) {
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

    const { commentId } = await params;
    const { vote } = data;

    if (
      !commentId ||
      typeof commentId !== "string" ||
      !ObjectId.isValid(commentId)
    ) {
      return Response.json({ error: "Invalid comment ID" }, { status: 400 });
    }
    const comment = await getCommentById(commentId);

    if (!comment) {
      return Response.json({ error: "Comment not found" }, { status: 404 });
    }

    if (![1, -1, 0].includes(vote)) {
      return Response.json(
        { error: "Vote must be 1, -1, or 0" },
        { status: 400 },
      );
    }

    const updatedComment = await voteComment(
      commentId,
      user._id.toString(),
      vote,
    );

    return Response.json(updatedComment, { status: 200 });
  } catch (error) {
    return Response.json(
      { error: error?.error ?? "Could not change upvote/downvote status" },
      { status: error?.status ?? 500 },
    );
  }
}

export async function DELETE(request, { params }) {
  try {
    const user = await requireUser(request.headers.get("authorization"));
    const { commentId } = await params;

    if (
      !commentId ||
      typeof commentId !== "string" ||
      !ObjectId.isValid(commentId)
    ) {
      return Response.json({ error: "Invalid comment ID" }, { status: 400 });
    }
    const comment = await getCommentById(commentId);

    if (!comment) {
      return Response.json({ error: "Comment not found" }, { status: 404 });
    }

    if (
      comment.authorId.toString() !== user._id.toString() &&
      user.role !== 0
    ) {
      return Response.json(
        { error: "You are not authorized to delete this comment" },
        { status: 403 },
      );
    }

    const deletedInfo = await deleteComment(commentId);
    return Response.json(deletedInfo, { status: 200 });
  } catch (error) {
    return Response.json(
      { error: error?.error ?? "Could not delete comment" },
      { status: error?.status ?? 500 },
    );
  }
}

export async function PATCH(request, { params }) {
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

    const { commentId } = await params;
    const { body } = data;

    if (
      !commentId ||
      typeof commentId !== "string" ||
      !ObjectId.isValid(commentId)
    ) {
      return Response.json({ error: "Invalid comment ID" }, { status: 400 });
    }

    if (!body || typeof body !== "string" || body.trim().length === 0) {
      return Response.json(
        { error: "Comment body must be a non-empty string" },
        { status: 400 },
      );
    }

    const comment = await getCommentById(commentId);

    if (!comment) {
      return Response.json({ error: "Comment not found" }, { status: 404 });
    }

    if (comment.authorId.toString() !== user._id.toString()) {
      return Response.json(
        { error: "You are not authorized to edit this comment" },
        { status: 403 },
      );
    }

    const updatedComment = await patchComment(commentId, body);
    return Response.json(updatedComment, { status: 200 });
  } catch (error) {
    return Response.json(
      { error: error?.error ?? "Could not update comment" },
      { status: error?.status ?? 500 },
    );
  }
}
