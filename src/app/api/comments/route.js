import { requireUser } from "@server/firebase/authHelpers.js";
import { createComment } from "@server/mongodb/comments.js";
import { ObjectId } from "mongodb";
import { get_post_by_id } from "@server/mongodb/posts.js";
import { sendEmail } from "@server/nodemailer/sendEmail.js";
import { get_user_by_id } from "@server/mongodb/users.js";
import { posts_comments_cache } from "@server/redis/redis"
import xss from "xss"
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

    const post = await get_post_by_id(xss(postId));
    if (!post) {
      return Response.json(
        { error: "Cannot create comment for given postId" },
        { status: 404 },
      );
    }

    const comment = await createComment(xss(body), xss(user._id.toString()), xss(postId));
    await posts_comments_cache.flushDb();
    try {
      // after comment is created, send email notif to users in watchlist
      // builds an arr of email addresses, the user that created the comment will be skipped
      let watchlist = post.watchlist || [];
      if (watchlist.length > 0) {
        const title = post.title.trim() || "Untitled Post";
        const subject = `New Activity on Post: ${xss(title)}`;
        const text = `A new comment has been added to the post "${xss(title)}".\n\nComment: ${xss(body)}`;
        const recipients = [];

        for (let i = 0; i < watchlist.length; i++) {
          if (ObjectId.isValid(watchlist[i])) {
            if (watchlist[i].toString() === user._id.toString()) {
              continue;
            }
            const watchlistUser = await get_user_by_id(xss(watchlist[i]));
            if (
              watchlistUser &&
              watchlistUser.notificationEnabled &&
              watchlistUser.emailVerified
            ) {
              if (
                typeof watchlistUser.email !== "string" ||
                !watchlistUser.email.trim()
              ) {
                continue;
              }
              recipients.push(watchlistUser.email);
            }
          } else {
            throw new Error(
              `Invalid user ID in post watchlist: ${xss(watchlist[i])}`,
            );
          }
        }

        if (recipients.length > 0) {
          await sendEmail(recipients, subject, text);
        }
      }
    } catch (error) {
      console.error(
        "Error sending email notifications after comment creation:",
        error,
      );
    }

    return Response.json(comment, { status: 201 });
  } catch (error) {
    return Response.json(
      { error: error?.error ?? "Could not create comment" },
      { status: error?.status ?? 500 },
    );
  }
}
