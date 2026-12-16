import {ObjectId} from 'mongodb';
import {posts} from './mongoCollections.js';

//returns every post on the user's watchlist, newest cve first
export async function get_watchlist_by_user(user_id){
  const postsCollection = await posts()
  //finds a user's posts without reading every cve in the database
  await postsCollection.createIndex({watchlist: 1})
  const watched = await postsCollection
    .find({watchlist: new ObjectId(user_id)})
    //leaves out the watchlist field, so other users' ids are not sent
    .project({title: 1, cve: 1})
    .sort({'cve.published_date': -1})
    .toArray()
  return watched.map((post) => ({...post, _id: post._id.toString()}))
}
