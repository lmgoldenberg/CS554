//THIS FILE IS FOR TESTING PURPOSES TO ENSURE DB WORKS
import * as postFunctions from "./mongodb/posts.js";
import { closeConnection } from "./mongodb/mongoConnections.js";
import { loadEnvFile } from "node:process"; // https://nodejs.org/learn/command-line/how-to-read-environment-variables-from-nodejs (and then vscode highlight info)
loadEnvFile(".env");
import { sync_user, update_user_notifications } from "./mongodb/users.js";
import { createComment } from "./mongodb/comments.js";
import { posts } from "./mongodb/mongoCollections.js";
import { ingest_log_analysis } from "./mongodb/logs.js";
import { SAMPLE_LOG_PAYLOAD } from "./logs/analyze.js";
import { createTestUser } from "./tests/helpers/emulator.js";
const EMULATOR_HOST = process.env.FIREBASE_AUTH_EMULATOR_HOST;

//pass a number to the function to get approximately that many CVEs ex: build_posts(10000) will get approximately 10000 cves. Pass 0 or leave blank to get all.
console.log(await postFunctions.build_posts());

// create test users
// you can replace emails with your own to test email notif system
async function createTestUsers(email, password = "password123") {
  try {
    return await createTestUser(email, password);
  } catch (e) {
    // ignore error if user exists
    if (!e.message.includes("EMAIL_EXISTS")) {
      throw e;
    }
  }

  const res = await fetch(
    `http://${EMULATOR_HOST}/identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=fake-api-key`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email, password, returnSecureToken: true }),
    },
  );

  const data = await res.json();
  if (!res.ok)
    throw new Error("Could not sign in test user: " + JSON.stringify(data));
  return { uid: data.localId, idToken: data.idToken, email };
}

// test user one; email verified, notifications on
const userAccount1 = await createTestUsers("test1@example.com");
const user1 = await sync_user({
  uid: userAccount1.uid,
  email: userAccount1.email,
  name: "Test User 1",
  email_verified: true,
});
await update_user_notifications(user1._id, true);

// test user two; email not verified, notifications on (will not receive notifs since email is not verified)
const userAccount2 = await createTestUsers("test2@example.com");
const user2 = await sync_user({
  uid: userAccount2.uid,
  email: userAccount2.email,
  name: "Test User 2",
  email_verified: false,
});
await update_user_notifications(user2._id, true);

// test user three; email not verified, notifications off (will not receive notifs)
const userAccount3 = await createTestUsers("test3@example.com");
const user3 = await sync_user({
  uid: userAccount3.uid,
  email: userAccount3.email,
  name: "Test User 3",
  email_verified: false,
});
await update_user_notifications(user3._id, false);

// test user four & five; used to populate comments under these users
const userAccount4 = await createTestUsers("test4@example.com");
const user4 = await sync_user({
  uid: userAccount4.uid,
  email: userAccount4.email,
  name: "Test User 4-Commenter",
  email_verified: true,
});
const userAccount5 = await createTestUsers("test5@example.com");
const user5 = await sync_user({
  uid: userAccount5.uid,
  email: userAccount5.email,
  name: "Test User 5-Commenter",
  email_verified: true,
});

// populate comments under user4 and user5
const postsCollection = await posts();
const [post1, post2] = await postsCollection.find({}).limit(2).toArray();
if (!post1 || !post2) {
  throw new Error("No posts found in the database to add comments to");
}

const comments = [
  "Has a patch been released yet?",
  "Is there a temporary workaround?",
  "Does this affect older versions as well?",
  "Definitely prioritizing this in our next security update.",
  "Adding this to my watchlist.",
  "Has anyone else encountered this issue?",
  "Just shared this with our security team.",
  "We patched this yesterday and haven't had any issues.",
  "Can confirm the latest patch resolves the issue.",
  "Still experiencing issues after applying the patch.",
];

for (let i = 0; i < comments.length; i++) {
  const commentText = comments[i];
  const userId = i % 2 === 0 ? user4._id : user5._id;
  const postId = i % 2 === 0 ? post1._id.toString() : post2._id.toString();

  try {
    await createComment(commentText, userId, postId);
  } catch (error) {
    console.error(
      `Error creating comment "${commentText}" for user ${userId} on post ${postId}:`,
      error,
    );
  }
}

// add user1, user2, and user3 to the watchlist of post1 to test notif system
const watchUsers = [
  user1._id.toString(),
  user2._id.toString(),
  user3._id.toString(),
];
for (const userId of watchUsers) {
  await postFunctions.watchlist_post(post1._id.toString(), userId);
}

// create sample log analysis data for testing under user1
await ingest_log_analysis({
  fileName: "demo-inventory-user1.json",
  payload: SAMPLE_LOG_PAYLOAD,
  userId: user1._id,
});

console.log("5 test users created");
console.log(
  `Comments added under 2 posts titled: ${post1.title} and ${post2.title}`,
);

await closeConnection();
