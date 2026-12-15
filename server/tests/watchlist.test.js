import {test, beforeEach, after} from 'node:test';
import assert from 'node:assert/strict';
import {posts, users} from '../mongodb/mongoCollections.js';
import {closeConnection} from '../mongodb/mongoConnections.js';
import {watchlist_post} from '../mongodb/posts.js';
import {sync_user} from '../mongodb/users.js';
import {get_watchlist_by_user} from '../mongodb/watchlist.js';

let alice, bob, oldPost, newPost

function makePost(cve_id, published_date){
  return {title: cve_id, cve: {cve_id, published_date}, comments: [], watchlist: []}
}

beforeEach(async () => {
  const postsCollection = await posts()
  const usersCollection = await users()
  assert.equal(postsCollection.dbName, 'final_project_test')
  await postsCollection.deleteMany({})
  await usersCollection.deleteMany({})

  alice = await sync_user({uid: 'alice-uid', email: 'alice@test.com', name: 'Alice'})
  bob = await sync_user({uid: 'bob-uid', email: 'bob@test.com', name: 'Bob'})
  const {insertedIds} = await postsCollection.insertMany([
    makePost('CVE-2023-0001', '2023-01-01T00:00:00.000'),
    makePost('CVE-2024-0001', '2024-01-01T00:00:00.000'),
    makePost('CVE-2025-0001', '2025-01-01T00:00:00.000')
  ])
  oldPost = insertedIds[0].toString()
  newPost = insertedIds[1].toString()
})

after(async () => {
  await closeConnection()
})

test('returns only the posts a user is watching, newest first', async () => {
  await watchlist_post(oldPost, alice._id)
  await watchlist_post(newPost, alice._id)
  await watchlist_post(oldPost, bob._id)

  const watched = await get_watchlist_by_user(alice._id)
  assert.deepEqual(watched.map((post) => post._id), [newPost, oldPost])
  assert.equal(watched[0].cve.cve_id, 'CVE-2024-0001')
})

test('does not include who else is watching', async () => {
  await watchlist_post(oldPost, alice._id)
  await watchlist_post(oldPost, bob._id)

  const [post] = await get_watchlist_by_user(alice._id)
  assert.equal(post.watchlist, undefined)
})

test('a removed post leaves the watchlist', async () => {
  await watchlist_post(oldPost, alice._id)
  await watchlist_post(oldPost, alice._id)
  assert.deepEqual(await get_watchlist_by_user(alice._id), [])
})