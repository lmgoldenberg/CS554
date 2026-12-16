import redis from 'redis'
//https://stackoverflow.com/questions/63266385/how-can-we-use-two-separate-redis-db-client-in-single-nodejs-app
//https://oneuptime.com/blog/post/2026-03-31-redis-how-to-use-select-in-redis-to-switch-between-databases/view
//all redis related lines for users

const url = process.env.REDIS_URL || 'redis://localhost:6379'
export const posts_comments_cache = redis.createClient({ url, database: 1 })
//export const users_cache = redis.createClient({ database: 2 })
export const logs_cache = redis.createClient({ url, database: 3 })
//above are 3 seperate redis clients, make sure you call the right one when you are getting/setting (ex: posts_comments_cache will not have data from users_cache)
//without these, a dropped connection never comes back
posts_comments_cache.on('error', (e) => console.log('Redis error:', e.message))
logs_cache.on('error', (e) => console.log('Redis error:', e.message))
try{
  //next build imports this file too, and does not need Redis
  if(process.env.NEXT_PHASE !== 'phase-production-build'){
    await posts_comments_cache.connect()
    await logs_cache.connect()
  }
}catch(e){
  throw "failure to initialize redis connection"
}
