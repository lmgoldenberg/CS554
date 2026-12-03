import {test, beforeEach, after} from 'node:test';
import assert from 'node:assert/strict';
import {requireAdmin} from '../firebase/authHelpers.js';
import {users} from '../mongodb/mongoCollections.js';
import {closeConnection} from '../mongodb/mongoConnections.js';
import {sync_user, get_user_by_id} from '../mongodb/users.js';
import {clearEmulatorUsers, createTestUser} from './helpers/emulator.js';

const alice = {uid: 'alice-uid', email: 'alice@test.com', name: 'Alice'}

beforeEach(async () => {
  await clearEmulatorUsers()
  const usersCollection = await users()
  assert.equal(usersCollection.dbName, 'final_project_test')
  await usersCollection.deleteMany({})
})

after(async () => {
  await closeConnection()
})

test('first sign in creates a regular user', async () => {
  await sync_user(alice)
  const user = await get_user_by_id('alice-uid')
  assert.equal(user.username, 'Alice')
  assert.equal(user.email, 'alice@test.com')
  assert.equal(user.role, 1)
})

test('later sign ins update the email but keep the role and createdAt', async () => {
  const first = await sync_user(alice)
  const usersCollection = await users()
  await usersCollection.updateOne({_id: 'alice-uid'}, {$set: {role: 0}})

  const second = await sync_user({...alice, email: 'new@test.com'})
  assert.equal(second.email, 'new@test.com')
  assert.equal(second.role, 0)
  assert.deepEqual(second.createdAt, first.createdAt)
})

test('signing in from several tabs at once creates one user', async () => {
  await Promise.all(Array.from({length: 10}, () => sync_user(alice)))
  const usersCollection = await users()
  assert.equal(await usersCollection.countDocuments(), 1)
})

test('unknown user returns null', async () => {
  assert.equal(await get_user_by_id('nobody'), null)
})

test('requireAdmin rejects regular users and accepts admins', async () => {
  const {uid, email, idToken} = await createTestUser('admin@test.com')
  await sync_user({uid, email})
  await assert.rejects(requireAdmin('Bearer ' + idToken), {status: 403})

  const usersCollection = await users()
  await usersCollection.updateOne({_id: uid}, {$set: {role: 0}})
  const decoded = await requireAdmin('Bearer ' + idToken)
  assert.equal(decoded.uid, uid)
})