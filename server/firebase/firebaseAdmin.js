import {initializeApp, getApps} from 'firebase-admin/app';
import {getAuth} from 'firebase-admin/auth';

//the emulator accepts unsigned (fake) tokens, so refuse to start if it is ever turned on in production
if(process.env.FIREBASE_AUTH_EMULATOR_HOST && process.env.NODE_ENV === 'production'){
  throw new Error('FIREBASE_AUTH_EMULATOR_HOST must not be set in production')
}
if(!process.env.FIREBASE_PROJECT_ID){
  throw new Error('FIREBASE_PROJECT_ID is not set, start node with --env-file=.env (or .env.test)')
}

//only start firebase-admin once
// projectId alone is enough to check login tokens, no service-account key needed
const app = getApps().length ? getApps()[0] : initializeApp({projectId: process.env.FIREBASE_PROJECT_ID})

export const adminAuth = getAuth(app)