import {requireAuth} from '@server/firebase/authHelpers.js';
import {sync_user} from '@server/mongodb/users.js';

export async function POST(request){
  try{
    const decodedToken = await requireAuth(request.headers.get('authorization'))
    return Response.json(await sync_user(decodedToken))
  }catch(e){
    return Response.json({error: e.error ?? 'Something went wrong'}, {status: e.status ?? 500})
  }
}