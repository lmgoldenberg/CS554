import {requireUser} from '@server/firebase/authHelpers.js';
import {get_watchlist_by_user} from '@server/mongodb/watchlist.js';

// works like account route
export async function GET(request){
  try{
    const user = await requireUser(request.headers.get('authorization'))
    return Response.json(await get_watchlist_by_user(user._id))
  }catch(e){
    return Response.json({error: e.error ?? 'Error fetching watchlist'}, {status: e.status ?? 500})
  }
}