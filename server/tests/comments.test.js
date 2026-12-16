/*TODO */

import {test, beforeEach, after} from 'node:test';
import assert from 'node:assert/strict';
import {ObjectId} from 'mongodb';
import {comments, posts, users} from '../mongodb/mongoCollections.js';
import {closeConnection} from '../mongodb/mongoConnections.js';
import {createComment, getCommentsByPostId} from '../mongodb/comments.js';
import {sync_user} from '../mongodb/users.js';

const postId = new ObjectId()

beforeEach(async () => {
  for(const getCollection of [comments, posts, users]){
    const collection = await getCollection()
    assert.equal(collection.dbName, 'final_project_test')
    await collection.deleteMany({})
  }
  const postsCollection = await posts()
  await postsCollection.insertOne({_id: postId, title: 'CVE-2021-44228', cve: {cve_id: 'CVE-2021-44228'}, watchlist: []})
})

after(async () => {
  await closeConnection()
})

test('comments come back newest first with the author name and date', async () => {
  const alice = await sync_user({uid: 'alice-uid', email: 'alice@test.com', name: 'Alice'})
  const bob = await sync_user({uid: 'bob-uid', email: 'bob@test.com', name: 'Bob'})
  await createComment('first', alice._id, postId.toString())
  await createComment('second', bob._id, postId.toString())

  const found = await getCommentsByPostId(postId.toString())
  assert.deepEqual(found.map((c) => [c.body, c.authorName]), [['second', 'Bob'], ['first', 'Alice']])
  assert.ok(Math.abs(Date.now() - found[0].createdAt) < 60000)
})

test('comments do not include the author email', async () => {
  const alice = await sync_user({uid: 'alice-uid', email: 'alice@test.com', name: 'Alice'})
  await createComment('hello', alice._id, postId.toString())
  const found = await getCommentsByPostId(postId.toString())
  assert.ok(!JSON.stringify(found).includes('alice@test.com'))
})

test('a post without comments returns an empty list', async () => {
  assert.deepEqual(await getCommentsByPostId(postId.toString()), [])
})