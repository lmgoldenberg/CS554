import {get_log_analytics} from '@server/mongodb/logs.js';
import {applyActorCookie, resolveLogActor} from '../_auth.js';

export async function GET(request) {
  try {
    const actor = await resolveLogActor(request, {createGuestIfMissing: false});
    const analytics = await get_log_analytics({userId: actor.ownerId});
    return applyActorCookie(Response.json(analytics), actor);
  } catch (e) {
    return applyActorCookie(
      Response.json(
        {error: e.error ?? e.message ?? 'Failed to load log analytics'},
        {status: e.status ?? 500}
      )
    );
  }
}
