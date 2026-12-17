import {ObjectId} from 'mongodb';
import {users} from './mongoCollections.js';

//creates the user on their first sign in, and refreshes their username and email on every later one
export async function sync_user({uid, email, name, email_verified}){
  // email_verified comes from the firebase token,, notifications only go to verified emails
  const now = new Date()
  const username = name?.trim()
  const usersCollection = await users()
  //stops two sign ins at the same moment from creating the same user twice
  await usersCollection.createIndex({firebaseUid: 1}, {unique: true})
  const user = await usersCollection.findOneAndUpdate(
    {firebaseUid: uid},
    {
      //a token without a name must not replace a name that is already saved
      $set: {...(username && {username}), email, emailVerified: email_verified === true, lastLoggedIn: now},
      $setOnInsert: {...(!username && {username: 'Anonymous'}), role: 1, notificationEnabled: true, createdAt: now, lastUpdatedAt: now}
    },
    {upsert: true, returnDocument: 'after'}
  )
  user._id = user._id.toString()
  return user
}

//returns null if the user does not exissot
export async function get_user_by_id(_id){
  const usersCollection = await users()
  const user = await usersCollection.findOne({_id: new ObjectId(_id)})
  if(user === null) return null
  user._id = user._id.toString()
  return user
}

//returns null if the user does not exist
export async function get_user_by_firebase_uid(uid){
  const usersCollection = await users()
  const user = await usersCollection.findOne({firebaseUid: uid})
  if(user === null) return null
  user._id = user._id.toString()
  return user
}

//turns watchlist email notifications on or off, returns null if the user does not exist
export async function update_user_notifications(_id, notificationEnabled){
  if(typeof notificationEnabled !== 'boolean'){
    throw {status: 400, error: 'notificationEnabled must be true or false'}
  }
  const usersCollection = await users()
  const user = await usersCollection.findOneAndUpdate(
    {_id: new ObjectId(_id)},
    {$set: {notificationEnabled, lastUpdatedAt: new Date()}},
    {returnDocument: 'after'}
  )
  if(user === null) return null
  user._id = user._id.toString()
  return user
}

//returns every user, newest first
export async function get_all_users(){
  const usersCollection = await users()
  const allUsers = await usersCollection.find().sort({createdAt: -1}).toArray()
  return allUsers.map((user) => ({...user, _id: user._id.toString()}))
}

//role is 0 for an admin or 1 for a regular user, returns null if the user does not exist
export async function set_user_role(_id, role){
  if(!ObjectId.isValid(_id)) throw {status: 400, error: 'Invalid user id'}
  if(role !== 0 && role !== 1) throw {status: 400, error: 'role must be 0 (admin) or 1 (user)'}
  const usersCollection = await users()
  const user = await usersCollection.findOneAndUpdate(
    {_id: new ObjectId(_id)},
    {$set: {role, lastUpdatedAt: new Date()}},
    {returnDocument: 'after'}
  )
  if(user === null) return null
  user._id = user._id.toString()
  return user
}
