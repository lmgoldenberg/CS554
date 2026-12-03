const EMULATOR_HOST = process.env.FIREBASE_AUTH_EMULATOR_HOST
const PROJECT_ID = process.env.FIREBASE_PROJECT_ID

if(!EMULATOR_HOST || !PROJECT_ID?.startsWith('demo-')){
  throw new Error('Tests must run against the Auth Emulator with a demo- project')
}

export async function clearEmulatorUsers(){
  const res = await fetch(`http://${EMULATOR_HOST}/emulator/v1/projects/${PROJECT_ID}/accounts`, {method: 'DELETE'})
  if(!res.ok) throw new Error('Could not clear emulator users: ' + res.status)
}

export async function createTestUser(email, password = 'password123'){
  //the emulator accepts any api key
  const res = await fetch(`http://${EMULATOR_HOST}/identitytoolkit.googleapis.com/v1/accounts:signUp?key=fake-api-key`, {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({email, password, returnSecureToken: true})
  })
  const data = await res.json()
  if(!res.ok) throw new Error('Could not create test user: ' + JSON.stringify(data))
  return {uid: data.localId, idToken: data.idToken, email}
}