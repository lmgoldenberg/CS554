import {
  getCveOpenSearchStatus,
  search_cve_posts,
  sync_cves_to_opensearch
} from '@server/mongodb/posts.js';
import {requireAdmin} from '@server/firebase/authHelpers.js';
import xss from 'xss'
import { posts_comments_cache } from '@server/redis/redis';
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
    let redisKey = "cves:"+xss(search)+":"+xss(severity)+":"+xss(kevOnly)+":"+xss(minScore)+":"+xss(sort)+":"+page.toString()+":"+limit.toString()
    let redisItem;
    try{
      let x = await posts_comments_cache.get(redisKey)
      if(x !== "null"){
        redisItem = JSON.parse(x)
      }else{
        redisItem = x
      }
    }catch{
      redisItem = null
    }
    if(redisItem){
      console.log("posts_comments_cache hit " + redisKey)
      const openSearchStatus = await getCveOpenSearchStatus()
      console.log(openSearchStatus)
      return Response.json({...redisItem, openSearchStatus})
    }else{
      console.log("posts_comments_cache miss " + redisKey)
    }
    const [result, openSearchStatus] = await Promise.all([
      search_cve_posts({search: xss(search), severity: xss(severity), kevOnly: xss(kevOnly), minScore: xss(minScore), sort: xss(sort), page, limit}),/**page and limit are nums, so no xss */
      getCveOpenSearchStatus()
    ]);
    await posts_comments_cache.set(redisKey, JSON.stringify(result))//intentionally only caching the reslt, since it doesnt make sense to cache opensearch status, we can apply 1h expiration here if wanted, for now im not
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
    await posts_comments_cache.flushDb()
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
