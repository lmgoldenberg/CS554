import {getOpenSearchStatus, sync_logs_to_opensearch} from '@server/mongodb/logs.js';
import {logs_cache} from '@server/redis/redis.js';
import {applyActorCookie, assertSameOriginRequest, resolveLogActor} from '../_auth.js';

export async function GET(request) {
  try {
    const actor = await resolveLogActor(request, {createGuestIfMissing: false});
    const status = await getOpenSearchStatus({userId: actor.ownerId});
    return applyActorCookie(Response.json(status), actor);
  } catch (e) {
    return applyActorCookie(
      Response.json(
        {error: e.error ?? e.message ?? 'Failed to check OpenSearch status'},
        {status: e.status ?? 500}
      )
    );
  }
}

export async function POST(request) {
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
    const result = await sync_logs_to_opensearch({userId: actor.ownerId});
    try {
      await logs_cache.flushDb();
    } catch {
      //ignore cache flush errors
    }
    const status = await getOpenSearchStatus({userId: actor.ownerId});

    if (!result.configured) {
      return applyActorCookie(
        Response.json(
          {error: result.reason || 'OPENSEARCH_URL is not configured', result, status},
          {status: 400}
        ),
        actor
      );
    }

    if (result.errors > 0 && result.indexed === 0) {
      return applyActorCookie(
        Response.json(
          {error: result.reason || 'Failed to index logs into OpenSearch', result, status},
          {status: 502}
        ),
        actor
      );
    }

    return applyActorCookie(Response.json({result, status}), actor);
  } catch (e) {
    return applyActorCookie(
      Response.json(
        {error: e.error ?? e.message ?? 'Failed to sync logs to OpenSearch'},
        {status: e.status ?? 500}
      )
    );
  }
}
