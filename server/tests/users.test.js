import {test, beforeEach, after} from 'node:test';
import assert from 'node:assert/strict';
import {requireUser, requireAdmin, requireAuth} from '../firebase/authHelpers.js';
import {users} from '../mongodb/mongoCollections.js';
import {closeConnection} from '../mongodb/mongoConnections.js';
import {sync_user, get_user_by_id, update_user_notifications, get_all_users, set_user_role} from '../mongodb/users.js';
import {clearEmulatorUsers, createTestUser, createGoogleTestUser} from './helpers/emulator.js';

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
  const {_id} = await sync_user(alice)
  const user = await get_user_by_id(_id)
  assert.equal(user._id, _id)
  assert.equal(user.firebaseUid, 'alice-uid')
  assert.equal(user.username, 'Alice')
  assert.equal(user.email, 'alice@test.com')
  assert.equal(user.role, 1)
})

test('a missing or blank name is saved as Anonymous', async () => {
  for(const name of [undefined, '', '   ']){
    const user = await sync_user({...alice, name})
    assert.equal(user.username, 'Anonymous')
  }
})

test('spaces around a name are removed', async () => {
  const user = await sync_user({...alice, name: '  Alice  '})
  assert.equal(user.username, 'Alice')
})

test('sync saves whether the email is verified', async() => {
  const unverified = await sync_user(alice)
  assert.equal(unverified.emailVerified, false)

  const verified = await sync_user({...alice, email_verified: true})
  assert.equal(verified.emailVerified, true)
})

test('later sign ins update the email but keep the id, role and createdAt', async () => {
  const first = await sync_user(alice)
  const usersCollection = await users()
  await usersCollection.updateOne({firebaseUid: 'alice-uid'}, {$set: {role: 0}})

  const second = await sync_user({...alice, email: 'new@test.com'})
  assert.equal(second.email, 'new@test.com')
  assert.equal(second._id, first._id)
  assert.equal(second.role, 0)
  assert.deepEqual(second.createdAt, first.createdAt)
})

test('signing in from several tabs at once creates one user', async () => {
  await Promise.all(Array.from({length: 10}, () => sync_user(alice)))
  const usersCollection = await users()
  assert.equal(await usersCollection.countDocuments(), 1)
})

test('unknown user returns null', async () => {
  assert.equal(await get_user_by_id('000000000000000000000000'), null)
})

test('requireUser returns the MongoDB user, and adds them if they are new', async () => {
  const {uid, idToken} = await createTestUser('bob@test.com')
  const created = await requireUser('Bearer ' + idToken)
  assert.equal(created.firebaseUid, uid)
  assert.equal(created.role, 1)

  const user = await requireUser('Bearer ' + idToken)
  assert.equal(user._id, created._id)
})

test('a token without a name keeps the saved name', async () => {
  await sync_user(alice)
  const {username} = await sync_user({...alice, name: undefined})
  assert.equal(username, alice.name)
})

test('requireAdmin rejects regular users and accepts admins', async () => {
  const {uid, email, idToken} = await createTestUser('admin@test.com')
  await sync_user({uid, email})
  await assert.rejects(requireAdmin('Bearer ' + idToken), {status: 403})

  const usersCollection = await users()
  await usersCollection.updateOne({firebaseUid: uid}, {$set: {role: 0}})
  const user = await requireAdmin('Bearer ' + idToken)
  assert.equal(user.firebaseUid, uid)
})

test('turning notifications off saves it and updates lastUpdatedAt', async () => {
  const created = await sync_user(alice)
  assert.equal(created.notificationEnabled, true)
  const usersCollection = await users()
  const lastWeek = new Date(Date.now() - 7 * 24 * 60 * 60 * 1000)
  await usersCollection.updateOne({firebaseUid: 'alice-uid'}, {$set: {lastUpdatedAt: lastWeek}})

  const updated = await update_user_notifications(created._id, false)
  assert.equal(updated.notificationEnabled, false)
  assert.ok(updated.lastUpdatedAt > lastWeek)
  assert.equal(updated.role, 1)
  assert.equal((await get_user_by_id(created._id)).notificationEnabled, false)
})

test('notificationEnabled must be a boolean', async () => {
  const {_id} = await sync_user(alice)
  await assert.rejects(update_user_notifications(_id, 'false'), {status: 400})
  await assert.rejects(update_user_notifications(_id, undefined), {status: 400})
  assert.equal((await get_user_by_id(_id)).notificationEnabled, true)
})

test('updating an unknown user returns null', async () => {
  assert.equal(await update_user_notifications('000000000000000000000000', false), null)
})

test('signing in with Google creates a user with their Google name', async () => {
  const {idToken} = await createGoogleTestUser('gina@gmail.com', 'Gina Google')
  const decodedToken = await requireAuth('Bearer ' + idToken)
  assert.equal(decodedToken.firebase.sign_in_provider, 'google.com')

  const {_id} = await sync_user(decodedToken)
  const user = await requireUser('Bearer ' + idToken)
  assert.equal(user._id, _id)
  assert.equal(user.username, 'Gina Google')
  assert.equal(user.email, 'gina@gmail.com')
  assert.equal(user.role, 1)
})

test('get_all_users returns everyone with string ids', async () => {
  const {_id} = await sync_user(alice)
  await sync_user({uid: 'bob-uid', email: 'bob@test.com', name: 'Bob'})
  const allUsers = await get_all_users()
  assert.equal(allUsers.length, 2)
  assert.ok(allUsers.some((user) => user._id === _id))
})

test('set_user_role makes a user an admin, and signing in again keeps it', async () => {
  const {_id} = await sync_user(alice)
  assert.equal((await set_user_role(_id, 0)).role, 0)
  assert.equal((await sync_user(alice)).role, 0)
})

test('set_user_role only accepts 0 or 1 and a real user', async () => {
  const {_id} = await sync_user(alice)
  for(const role of [2, '0', null, undefined]){
    await assert.rejects(set_user_role(_id, role), {status: 400})
  }
  await assert.rejects(set_user_role('abc', 0), {status: 400})
  assert.equal(await set_user_role('000000000000000000000000', 0), null)
  assert.equal((await get_user_by_id(_id)).role, 1)
})