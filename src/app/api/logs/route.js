import {MAX_LOG_FILE_BYTES, SAMPLE_LOG_PAYLOAD} from '@server/logs/analyze.js';
import { logs_cache } from '@server/redis/redis.js';
import xss from "xss"
import {
  get_log_analyses_with_source,
  ingest_log_analysis
} from '@server/mongodb/logs.js';
import {applyActorCookie, assertSameOriginRequest, resolveLogActor} from './_auth.js';

function badRequest(error) {
  return {status: 400, error};
}

//accepts either a multipart .json upload from the drag-and-drop box or a normal json body (used by the sample button / curl)
async function parseUploadRequest(request) {
  const contentType = request.headers.get('content-type') || '';

  if (contentType.includes('multipart/form-data')) {
    const formData = await request.formData();
    const file = formData.get('file');
    if (!file || typeof file.text !== 'function') {
      throw badRequest('Choose a .json file using the documented asset structure.');
    }
    if (!file.name.toLowerCase().endsWith('.json')) {
      throw badRequest('Choose a .json file using the documented asset structure.');
    }
    if (file.size > MAX_LOG_FILE_BYTES) {
      throw badRequest('The maximum file size is 2 MB.');
    }
    const rawText = await file.text();
    try {
      return {
        fileName: file.name,
        payload: JSON.parse(rawText)
      };
    } catch {
      throw badRequest('This file is not valid JSON. Check its syntax and try again.');
    }
  }

  const rawBody = await request.text();
  if (Buffer.byteLength(rawBody, 'utf8') > MAX_LOG_FILE_BYTES) {
    throw badRequest('The maximum payload size is 2 MB.');
  }

  let parsed;
  try {
    parsed = JSON.parse(rawBody);
  } catch {
    throw badRequest('This request body is not valid JSON. Check its syntax and try again.');
  }

  if (parsed && typeof parsed === 'object' && 'payload' in parsed) {
    return {
      fileName: typeof parsed.fileName === 'string' ? parsed.fileName : 'inventory.json',
      payload: parsed.payload
    };
  }

  return {
    fileName: 'inventory.json',
    payload: parsed
  };
}

export async function GET(request) {
  try {
    const actor = await resolveLogActor(request, {createGuestIfMissing: true});
    const {searchParams} = new URL(request.url);
    const search = searchParams.get('search') || '';
    const severity = searchParams.get('severity') || '';
    const kevOnly = searchParams.get('kevOnly') === 'true';
    const sort = searchParams.get('sort') || '';
    const page = Number(searchParams.get('page') || 1);
    const limit = Number(searchParams.get('limit') || 20);
    let redisKey = "logs:"+xss(actor.ownerId)+":"+xss(search)+":"+xss(severity)+":"+xss(kevOnly)+":"+xss(sort)+":"+page.toString()+":"+limit.toString()//page and limit are numbers, so they cannot be used to apply xss since they would convert to NaN and then error
    let redisItem;

    try{
      let x = await logs_cache.get(redisKey)
      if(x !== "null"){
        redisItem = JSON.parse(x)
      }else{
        redisItem = x
      }
    }catch{
      redisItem = null
    }
    if(redisItem){
      console.log("logs_cache hit " + redisKey)
      return applyActorCookie(Response.json(redisItem), actor)
    }else{
      console.log("logs_cache miss " + redisKey)
    }

    const {analyses, total, page: currentPage, limit: currentLimit, searchBackend} =
    await get_log_analyses_with_source({ //rexss me! - lewis
      userId: xss(actor.ownerId),
      search: xss(search),
      severity: xss(severity),
      kevOnly: xss(kevOnly),
      sort: xss(sort),
      page,
      limit
    });
    try {
      await logs_cache.set(redisKey, JSON.stringify({analyses, total, page:currentPage, limit:currentLimit, searchBackend, samplePayload:SAMPLE_LOG_PAYLOAD}))
    } catch {
      //ignore cache write errors
    }
    return applyActorCookie(
      Response.json({
        analyses,
        total,
        page: currentPage,
        limit: currentLimit,
        searchBackend,
        samplePayload: SAMPLE_LOG_PAYLOAD
      }),
      actor
    );
  } catch (e) {
    return Response.json(
      {error: e.error ?? e.message ?? 'Something went wrong'},
      {status: e.status ?? 500}
    );
  }
}

export async function POST(request) {
  try {
    console.log("OMG ROUTE HIT")
    assertSameOriginRequest(request);
    const actor = await resolveLogActor(request, {createGuestIfMissing: true});
    const {fileName, payload} = await parseUploadRequest(request);
    console.log("INGESTION START")
    const analysis = await ingest_log_analysis({
      fileName,
      payload,
      userId: actor.ownerId
    });
    try {
      await logs_cache.flushDb()
    } catch {
      //ignore cache flush errors
    }
    return applyActorCookie(Response.json({analysis}, {status: 201}), actor);
  } catch (e) {
    return Response.json(
      {error: e.error ?? e.message ?? 'Something went wrong'},
      {status: e.status ?? 500}
    );
  }
}
