import {delete_log_analysis, get_log_analysis_by_id} from '@server/mongodb/logs.js';
import {applyActorCookie, assertSameOriginRequest, resolveLogActor} from '../_auth.js';

export async function GET(request, context) {
  try {
    const actor = await resolveLogActor(request, {createGuestIfMissing: false});
    if (!actor.ownerId) {
      return applyActorCookie(
        Response.json(
          {error: 'Authentication or a valid guest session is required'},
          {status: 401}
        ),
        actor
      );
    }
    const {id} = await context.params;
    const analysis = await get_log_analysis_by_id(id, actor.ownerId);
    if (!analysis) {
      return applyActorCookie(
        Response.json({error: 'Log analysis not found'}, {status: 404}),
        actor
      );
    }
    return applyActorCookie(Response.json({analysis}), actor);
  } catch (e) {
    return applyActorCookie(
      Response.json(
        {error: e.error ?? e.message ?? 'Something went wrong'},
        {status: e.status ?? 500}
      )
    );
  }
}

export async function DELETE(request, context) {
  try {
    assertSameOriginRequest(request);
    const actor = await resolveLogActor(request, {createGuestIfMissing: false});
    if (!actor.ownerId) {
      return applyActorCookie(
        Response.json(
          {error: 'Authentication or a valid guest session is required'},
          {status: 401}
        ),
        actor
      );
    }
    const {id} = await context.params;
    const result = await delete_log_analysis(id, actor.ownerId);
    if (!result) {
      return applyActorCookie(
        Response.json({error: 'Log analysis not found'}, {status: 404}),
        actor
      );
    }
    return applyActorCookie(Response.json(result), actor);
  } catch (e) {
    return applyActorCookie(
      Response.json(
        {error: e.error ?? e.message ?? 'Something went wrong'},
        {status: e.status ?? 500}
      )
    );
  }
}
