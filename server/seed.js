//THIS FILE IS FOR TESTING PURPOSES TO ENSURE DB WORKS
import * as postFunctions from "./mongodb/posts.js";
import { closeConnection } from "./mongodb/mongoConnections.js";
import { loadEnvFile } from "node:process"; // https://nodejs.org/learn/command-line/how-to-read-environment-variables-from-nodejs (and then vscode highlight info)
loadEnvFile(".env");
import { sync_user, set_user_role } from "./mongodb/users.js";
import { createComment } from "./mongodb/comments.js";
import { posts } from "./mongodb/mongoCollections.js";
import { ingest_log_analysis } from "./mongodb/logs.js";
import { SAMPLE_LOG_PAYLOAD } from "./logs/analyze.js";

//pass a number to the function to get approximately that many CVEs ex: build_posts(10000) will get approximately 10000 cves. Pass 0 or leave blank to get all.
console.log(await postFunctions.build_posts(176000, 171000));

// create test users, simply for filling in data and cannot be used to log in
async function createTestUsers(email) {
  return { uid: email, email };
}

// test user one
const userAccount1 = await createTestUsers("test1@example.com");
const user1 = await sync_user({
  uid: userAccount1.uid,
  email: userAccount1.email,
  name: "Test User 1",
});

// test user two
const userAccount2 = await createTestUsers("test2@example.com");
const user2 = await sync_user({
  uid: userAccount2.uid,
  email: userAccount2.email,
  name: "Test User 2",
});

// test user three
const userAccount3 = await createTestUsers("test3@example.com");
const user3 = await sync_user({
  uid: userAccount3.uid,
  email: userAccount3.email,
  name: "Test User 3",
});

// test user four & five
const userAccount4 = await createTestUsers("test4@example.com");
const user4 = await sync_user({
  uid: userAccount4.uid,
  email: userAccount4.email,
  name: "Test User 4-Commenter",
});

const userAccount5 = await createTestUsers("test5@example.com");
const user5 = await sync_user({
  uid: userAccount5.uid,
  email: userAccount5.email,
  name: "Test User 5-Commenter",
});

// real logins for grading, these can sign in on the site
async function createLogin(email, password, displayName) {
  const send = async (action) => {
    const res = await fetch(
      `https://identitytoolkit.googleapis.com/v1/accounts:${action}?key=${process.env.NEXT_PUBLIC_FIREBASE_API_KEY}`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email, password, displayName, returnSecureToken: true }),
      },
    );
    return res.json();
  };
  let data = await send("signUp");
  // sign in instead if the login already exists
  if (data.error?.message === "EMAIL_EXISTS") data = await send("signInWithPassword");
  if (data.error) throw new Error(`Could not create ${email}: ${data.error.message}`);
  return { uid: data.localId, email, name: displayName, email_verified: false };
}

const { SEED_ADMIN_PASSWORD, SEED_USER_PASSWORD } = process.env;
if (SEED_ADMIN_PASSWORD && SEED_USER_PASSWORD) {
  const admin = await sync_user(await createLogin("grader-admin@example.com", SEED_ADMIN_PASSWORD, "Grader Admin"));
  await set_user_role(admin._id, 0);
  await sync_user(await createLogin("grader-user@example.com", SEED_USER_PASSWORD, "Grader User"));
  console.log("Grader accounts ready");
} else {
  console.log("No grader passwords in .env, skipping those accounts");
}


// populate comments under user4 and user5
const postsCollection = await posts();
const [post1, post2] = await postsCollection.find({}).limit(2).toArray();
if (!post1 || !post2) {
  throw new Error("No posts found in the database to add comments to");
}

// stop here if the test data was already added
if (post1.watchlist.length > 0) {
  console.log("Test data already added");
  await closeConnection();
  process.exit();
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

// prevent watchlist from toggling users if they are already in the watchlist
const postId = post1._id.toString();

if (postId) {
  for (const userId of watchUsers) {
    const post = await postFunctions.get_post_by_id(postId);

    if (!post.watchlist.includes(userId)) {
      await postFunctions.watchlist_post(post1._id.toString(), userId);
    }
  }
}

// create sample log analysis data for testing under user1
await ingest_log_analysis({
  fileName: "demo-inventory-user1.json",
  payload: SAMPLE_LOG_PAYLOAD,
  userId: user1._id,
});

console.log("5 test users created: cannot be used to sign in");
console.log(
  `Comments added under 2 posts titled: ${post1.title} and ${post2.title}`,
);

await closeConnection();
