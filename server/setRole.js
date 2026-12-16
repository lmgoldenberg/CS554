//makes someone an admin or a regular user: npm run set-role -- someone@example.com admin
import {users} from './mongodb/mongoCollections.js';
import {closeConnection} from './mongodb/mongoConnections.js';

const roles = {admin: 0, user: 1}
const [email, roleName] = process.argv.slice(2)

if(!email || !Object.hasOwn(roles, roleName ?? '')){
  console.error('Usage: npm run set-role -- someone@example.com admin (or user)')
  process.exit(1)
}

const usersCollection = await users()
//firebase saves emails in lowercase
const {matchedCount} = await usersCollection.updateOne(
  {email: email.toLowerCase()},
  {$set: {role: roles[roleName], lastUpdatedAt: new Date()}}
)
console.log(matchedCount === 1 ? `${email} is now: ${roleName}` : `No account for ${email}. They need to sign in once first`)
await closeConnection()