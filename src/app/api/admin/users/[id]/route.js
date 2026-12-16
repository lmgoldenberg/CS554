import {requireAdmin} from '@server/firebase/authHelpers.js';
import {set_user_role} from '@server/mongodb/users.js';

export async function PATCH(request, {params}){
  try{
    const admin = await requireAdmin(request.headers.get('authorization'))
    const {id} = await params
    //stops the last admin from locking everyone out
    if(id.toLowerCase() === admin._id) throw {status: 400, error: 'You cannot change your own role'}
    //a missing or invalid JSON body becomes null, so set_user_role returns a 400
    const body = await request.json().catch(() => null)
    const user = await set_user_role(id, body?.role)
    if(user === null) throw {status: 404, error: 'User not found'}
    return Response.json(user)
  }catch(e){
    return Response.json({error: e.error ?? 'Error updating user role'}, {status: e.status ?? 500})
  }
}
