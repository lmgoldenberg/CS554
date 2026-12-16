/*
 * TODO
 * Create Comment
 * Vote comment (0 = Clear votes, 1 = upvote, -1 = downvote)
 * Get comments for post
 * Get comments by commentId
 */

import { ObjectId } from "mongodb";
import { get_post_by_id } from "./posts.js";
import { get_user_by_id } from "./users.js";
import { comments, users } from "./mongoCollections.js";

// creates a comment for a post
export async function createComment(body, authorId, postId) {
  for (const [name, value] of Object.entries({ body, authorId, postId })) {
    if (typeof value !== "string") throw new Error(`${name} must be a string`);
    if (value.trim().length === 0)
      throw new Error(`${name} cannot be an empty string`);
  }

  body = body.trim();
  authorId = authorId.trim();
  postId = postId.trim();

  if (!ObjectId.isValid(authorId))
    throw new Error("authorId is not a valid ObjectId");
  if (!ObjectId.isValid(postId))
    throw new Error("postId is not a valid ObjectId");

  //verify author exists
  const author = await get_user_by_id(authorId);
  if (!author) {
    throw new Error("no user was found for the given authorId");
  }

  // verify post exists
  const post = await get_post_by_id(postId);
  if (!post) {
    throw new Error("no post was found for the given postId");
  }

  const comment = {
    _id: new ObjectId(),
    body,
    authorId: new ObjectId(authorId),
    postId: new ObjectId(postId),
    upvotes: [],
    downvotes: [],
  };

  const commentsCollection = await comments();
  const insertInfo = await commentsCollection.insertOne(comment);

  if (!insertInfo.acknowledged || !insertInfo.insertedId) {
    throw new Error("could not create comment");
  }

  comment._id = comment._id.toString();
  return comment;
}

// deletes a comment
export async function deleteComment(commentId) {
  if (typeof commentId !== "string")
    throw new Error("commentId must be a string");
  if (commentId.trim().length === 0)
    throw new Error("commentId cannot be an empty string");

  commentId = commentId.trim();

  if (!ObjectId.isValid(commentId))
    throw new Error("commentId is not a valid ObjectId");

  const commentsCollection = await comments();
  const deleteInfo = await commentsCollection.findOneAndDelete({
    _id: new ObjectId(commentId),
  });

  if (!deleteInfo) {
    throw new Error(`could not delete comment with id ${commentId}`);
  }

  deleteInfo._id = deleteInfo._id.toString();
  return deleteInfo;
}

// updates the body of a comment
export async function patchComment(commentId, body) {
  for (const [name, value] of Object.entries({ commentId, body })) {
    if (typeof value !== "string") throw new Error(`${name} must be a string`);
    if (value.trim().length === 0)
      throw new Error(`${name} cannot be an empty string`);
  }

  commentId = commentId.trim();
  if (!ObjectId.isValid(commentId))
    throw new Error("commentId is not a valid ObjectId");

  body = body.trim();

  const commentsCollection = await comments();
  const updateInfo = await commentsCollection.findOneAndUpdate(
    { _id: new ObjectId(commentId) },
    { $set: { body } },
    { returnDocument: "after" },
  );

  if (!updateInfo) {
    throw new Error(`could not update comment with id ${commentId}`);
  }

  updateInfo._id = updateInfo._id.toString();
  return updateInfo;
}

// allows user to upvote, downvote, or remove vote from comment
// 0 = clear vote, 1 = upvote, -1 = downvote, can only vote once, can change vote
export async function voteComment(commentId, userId, vote) {
  for (const [name, value] of Object.entries({ commentId, userId })) {
    if (typeof value !== "string") throw new Error(`${name} must be a string`);
    if (value.trim().length === 0)
      throw new Error(`${name} cannot be an empty string`);
  }

  commentId = commentId.trim();
  userId = userId.trim();

  if (!ObjectId.isValid(commentId))
    throw new Error("commentId is not a valid ObjectId");
  if (!ObjectId.isValid(userId))
    throw new Error("userId is not a valid ObjectId");

  if (![0, 1, -1].includes(vote)) throw new Error("vote must be 0, 1, or -1");

  // verify user exists
  const user = await get_user_by_id(userId);
  if (!user) {
    throw new Error("no user was found for the given userId");
  }

  userId = new ObjectId(userId);

  let update;

  if (vote === 0) {
    update = {
      $pull: { upvotes: userId, downvotes: userId },
    };
  } else if (vote === 1) {
    update = {
      $addToSet: { upvotes: userId },
      $pull: { downvotes: userId },
    };
  } else if (vote === -1) {
    update = {
      $addToSet: { downvotes: userId },
      $pull: { upvotes: userId },
    };
  }

  const commentsCollection = await comments();
  const updateInfo = await commentsCollection.findOneAndUpdate(
    { _id: new ObjectId(commentId) },
    update,
    { returnDocument: "after" },
  );

  if (!updateInfo) {
    throw new Error(`could not vote on comment with id ${commentId}`);
  }

  updateInfo._id = updateInfo._id.toString();
  return updateInfo;
}

// gets all comments by post id, newest first, with the author's name and the date
// returns an empty arr if no comments found
export async function getCommentsByPostId(postId) {
  if (typeof postId !== "string") throw new Error("postId must be a string");
  if (postId.trim().length === 0)
    throw new Error("postId cannot be an empty string");

  postId = postId.trim();

  if (!ObjectId.isValid(postId))
    throw new Error("postId is not a valid ObjectId");

  const commentsCollection = await comments();
  const allComments = await commentsCollection
    .find({ postId: new ObjectId(postId) })
    .sort({ _id: -1 })
    .toArray();

  // anyone can read comments, so only the username is loaded
  const usersCollection = await users();
  const authors = await usersCollection
    .find({ _id: { $in: allComments.map((comment) => comment.authorId) } })
    .project({ username: 1 })
    .toArray();

  return allComments.map((comment) => {
    const author = authors.find((user) => user._id.equals(comment.authorId));
    return {
      ...comment,
      _id: comment._id.toString(),
      authorName: author?.username ?? "Unknown user",
      createdAt: comment._id.getTimestamp(),
    };
  });
}

// gets a comment by id, returns null if no comment found
export async function getCommentById(commentId) {
  if (typeof commentId !== "string")
    throw new Error("commentId must be a string");
  if (commentId.trim().length === 0)
    throw new Error("commentId cannot be an empty string");

  commentId = commentId.trim();

  if (!ObjectId.isValid(commentId))
    throw new Error("commentId is not a valid ObjectId");

  const commentsCollection = await comments();
  const comment = await commentsCollection.findOne({
    _id: new ObjectId(commentId),
  });

  if (!comment) {
    return null;
  }

  comment._id = comment._id.toString();
  return comment;
}
