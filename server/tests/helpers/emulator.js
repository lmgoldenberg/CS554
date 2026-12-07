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

//signs in with the emulator's fake Google provider, which accepts an unsigned id_token
export async function createGoogleTestUser(email, name){
  const googleToken = JSON.stringify({sub: email, email, email_verified: true, name})
  const res = await fetch(`http://${EMULATOR_HOST}/identitytoolkit.googleapis.com/v1/accounts:signInWithIdp?key=fake-api-key`, {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({
      postBody: `id_token=${encodeURIComponent(googleToken)}&providerId=google.com`,
      requestUri: 'http://localhost',
      returnSecureToken: true
    })
  })
  const data = await res.json()
  if(!res.ok) throw new Error('Could not create Google test user: ' + JSON.stringify(data))
  return {uid: data.localId, idToken: data.idToken, email}
}