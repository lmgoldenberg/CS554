//THIS FILE IS FOR TESTING PURPOSES TO ENSURE DB WORKS
import * as postFunctions from './mongodb/posts.js'
import { closeConnection } from './mongodb/mongoConnections.js';

console.log(await postFunctions.build_posts(10000))

await closeConnection();