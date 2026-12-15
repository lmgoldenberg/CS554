import {ObjectId} from 'mongodb';
import {users} from './mongoCollections.js';

//creates the user on their first sign in, and refreshes their username and email on every later one
export async function sync_user({uid, email, name, email_verified}){
  // email_verified comes from the firebase token,, notifications only go to verified emails
  const now = new Date()
  const usersCollection = await users()
  //stops two sign ins at the same moment from creating the same user twice
  await usersCollection.createIndex({firebaseUid: 1}, {unique: true})
  const user = await usersCollection.findOneAndUpdate(
    {firebaseUid: uid},
    {
      $set: {username: name?.trim() || 'Anonymous', email, emailVerified: email_verified === true, lastLoggedIn: now},
      $setOnInsert: {role: 1, notificationEnabled: true, createdAt: now, lastUpdatedAt: now}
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