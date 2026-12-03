import {users} from './mongoCollections.js';

//creates the user on their first sign in, and refreshes their username and email on every later one
export async function sync_user({uid, email, name}){
  const now = new Date()
  const usersCollection = await users()
  return await usersCollection.findOneAndUpdate(
    {_id: uid},
    {
      $set: {username: name ?? 'Anonymous', email, lastLoggedIn: now},
      $setOnInsert: {role: 1, notificationEnabled: true, createdAt: now, lastUpdatedAt: now}
    },
    {upsert: true, returnDocument: 'after'}
  )
}

//returns null if the user does not exist
export async function get_user_by_id(uid){
  const usersCollection = await users()
  return await usersCollection.findOne({_id: uid})
}