import {requireUser} from '@server/firebase/authHelpers.js';
import {update_user_notifications} from '@server/mongodb/users.js';

export async function GET(request){
  try{
    const user = await requireUser(request.headers.get('authorization'))
    return Response.json(user)
  }catch(e){
    return Response.json({error: e.error ?? 'Error fetching user account'}, {status: e.status ?? 500})
  }
}

export async function PATCH(request){
  try{
    const user = await requireUser(request.headers.get('authorization'))
    //a missing or invalid JSON body becomes null, so the check below returns a 400
    const body = await request.json().catch(() => null)
    return Response.json(await update_user_notifications(user._id, body?.notificationEnabled))
  }catch(e){
    return Response.json({error: e.error ?? 'Error patching user account'}, {status: e.status ?? 500})
  }
}