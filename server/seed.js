//THIS FILE IS FOR TESTING PURPOSES TO ENSURE DB WORKS
import * as postFunctions from './mongodb/posts.js'
import { closeConnection } from './mongodb/mongoConnections.js';
import { loadEnvFile } from 'node:process';// https://nodejs.org/learn/command-line/how-to-read-environment-variables-from-nodejs (and then vscode highlight info)

loadEnvFile('.env')
//pass a number to the function to get approximately that many CVEs ex: build_posts(10000) will get approximately 10000 cves. Pass 0 or leave blank to get all.
console.log(await postFunctions.build_posts())

await closeConnection();