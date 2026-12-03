import {test, beforeEach} from 'node:test';
import assert from 'node:assert/strict';
import {requireAuth} from '../firebase/authHelpers.js';
import {clearEmulatorUsers, createTestUser} from './helpers/emulator.js';

beforeEach(async () => {
  await clearEmulatorUsers()
})

test('valid token returns the matching uid and email', async () => {
  const user = await createTestUser('alice@test.com')
  const decoded = await requireAuth('Bearer ' + user.idToken)
  assert.equal(decoded.uid, user.uid)
  assert.equal(decoded.email, 'alice@test.com')
})

test('missing header is rejected with 401', async () => {
  await assert.rejects(requireAuth(undefined), {status: 401})
})

test('non-Bearer header is rejected with 401', async () => {
  await assert.rejects(requireAuth('Basic abc123'), {status: 401})
})

test('empty Bearer token is rejected with 401', async () => {
  await assert.rejects(requireAuth('Bearer '), {status: 401})
})

test('garbage token is rejected with 401', async () => {
  await assert.rejects(requireAuth('Bearer not-a-real-token'), {status: 401, error: 'Invalid or expired token'})
})