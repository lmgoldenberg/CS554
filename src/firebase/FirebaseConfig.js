import {getApps, initializeApp} from 'firebase/app';
import {connectAuthEmulator, getAuth} from 'firebase/auth';

const firebaseConfig = {
  apiKey: process.env.NEXT_PUBLIC_FIREBASE_API_KEY,
  authDomain: process.env.NEXT_PUBLIC_FIREBASE_AUTH_DOMAIN,
  projectId: process.env.NEXT_PUBLIC_FIREBASE_PROJECT_ID,
  appId: process.env.NEXT_PUBLIC_FIREBASE_APP_ID
};

const app = getApps().length ? getApps()[0] : initializeApp(firebaseConfig);

export const auth = getAuth(app);

//connect the browser sdk to the local firebase auth emulator during dev when configured
const emulatorHost = process.env.NEXT_PUBLIC_FIREBASE_AUTH_EMULATOR_HOST;
if (emulatorHost && process.env.NODE_ENV !== 'production' && !auth.emulatorConfig) {
  connectAuthEmulator(auth, `http://${emulatorHost}`, {disableWarnings: true});
}
