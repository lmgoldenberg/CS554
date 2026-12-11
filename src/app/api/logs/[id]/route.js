import {delete_log_analysis, get_log_analysis_by_id} from '@server/mongodb/logs.js';
import {resolveOptionalUser} from '../_auth.js';

export async function GET(request, context) {
  try {
    const user = await resolveOptionalUser(request);
    const {id} = await context.params;
    const analysis = await get_log_analysis_by_id(id, user?._id ?? null);
    if (!analysis) {
      return Response.json({error: 'Log analysis not found'}, {status: 404});
    }
    return Response.json({analysis});
  } catch (e) {
    return Response.json(
      {error: e.error ?? e.message ?? 'Something went wrong'},
      {status: e.status ?? 500}
    );
  }
}

export async function DELETE(request, context) {
  try {
    const user = await resolveOptionalUser(request);
    const {id} = await context.params;
    const result = await delete_log_analysis(id, user?._id ?? null);
    if (!result) {
      return Response.json({error: 'Log analysis not found'}, {status: 404});
    }
    return Response.json(result);
  } catch (e) {
    return Response.json(
      {error: e.error ?? e.message ?? 'Something went wrong'},
      {status: e.status ?? 500}
    );
  }
}
