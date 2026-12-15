import {requireAdmin} from '@server/firebase/authHelpers.js';
import {get_all_users} from '@server/mongodb/users.js';

export async function GET(request){
  try{
    await requireAdmin(request.headers.get('authorization'))
    return Response.json(await get_all_users())
  }catch(e){
    return Response.json({error: e.error ?? 'Error fetching users'}, {status: e.status ?? 500})
  }
}