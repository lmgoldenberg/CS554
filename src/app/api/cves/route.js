import {
  getCveOpenSearchStatus,
  search_cve_posts,
  sync_cves_to_opensearch
} from '@server/mongodb/posts.js';
import {requireAdmin} from '@server/firebase/authHelpers.js';

export async function GET(request) {
  try {
    const {searchParams} = new URL(request.url);
    const search = searchParams.get('search') || '';
    const severity = searchParams.get('severity') || '';
    const kevOnly = searchParams.get('kevOnly') === 'true';
    const minScore = searchParams.get('minScore') || '';
    const sort = searchParams.get('sort') || '';
    const page = Number(searchParams.get('page') || 1);
    const limit = Number(searchParams.get('limit') || 18);

    const [result, openSearchStatus] = await Promise.all([
      search_cve_posts({search, severity, kevOnly, minScore, sort, page, limit}),
      getCveOpenSearchStatus()
    ]);

    return Response.json({...result, openSearchStatus});
  } catch (e) {
    return Response.json(
      {error: e.error ?? e.message ?? 'Failed to search CVEs'},
      {status: e.status ?? 500}
    );
  }
}

export async function POST(request) {
  try {
    await requireAdmin(request.headers.get('authorization'));
    const result = await sync_cves_to_opensearch();
    const status = await getCveOpenSearchStatus();

    if (!result.configured) {
      return Response.json(
        {error: result.reason || 'OPENSEARCH_URL is not configured', result, status},
        {status: 400}
      );
    }

    if (result.errors > 0 && result.indexed === 0) {
      return Response.json(
        {error: result.reason || 'Failed to index CVEs into OpenSearch', result, status},
        {status: 502}
      );
    }

    return Response.json({result, status});
  } catch (e) {
    return Response.json(
      {error: e.error ?? e.message ?? 'Failed to sync CVEs to OpenSearch'},
      {status: e.status ?? 500}
    );
  }
}
