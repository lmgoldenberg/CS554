import redis from 'redis'
//https://stackoverflow.com/questions/63266385/how-can-we-use-two-separate-redis-db-client-in-single-nodejs-app
//https://oneuptime.com/blog/post/2026-03-31-redis-how-to-use-select-in-redis-to-switch-between-databases/view
//all redis related lines for users

export const posts_comments_cache = redis.createClient({ database: 1 })
//export const users_cache = redis.createClient({ database: 2 })
export const logs_cache = redis.createClient({ database: 3 })
//above are 3 seperate redis clients, make sure you call the right one when you are getting/setting (ex: posts_comments_cache will not have data from users_cache)
try{
  await posts_comments_cache.connect({url: process.env.REDIS_URL || 'redis://localhost:6379'})
  //await users_cache.connect({url: process.env.REDIS_URL || 'redis://localhost:6379'})
  await logs_cache.connect({url: process.env.REDIS_URL || 'redis://localhost:6379'})
}catch(e){
  throw "failure to initialize redis connection"
}
