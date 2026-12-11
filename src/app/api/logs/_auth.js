//if someone sends an Authorization header, verify their firebase token and pull their mongodb user. if not, just run in guest mode so /logs still works before login is hooked up
//lazy importing authHelpers here so next dev/build doesnt crash when FIREBASE_PROJECT_ID isnt set in .env yet
export async function resolveOptionalUser(request) {
  const authHeader = request.headers.get('authorization');
  if (!authHeader) return null;
  const {requireUser} = await import('@server/firebase/authHelpers.js');
  return await requireUser(authHeader);
}
