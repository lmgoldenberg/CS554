import {MAX_LOG_FILE_BYTES, SAMPLE_LOG_PAYLOAD} from '@server/logs/analyze.js';
import {get_log_analyses, ingest_log_analysis} from '@server/mongodb/logs.js';
import {resolveOptionalUser} from './_auth.js';
import { logs_cache } from '@server/redis/redis.js';
import xss from "xss"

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
    const user = await resolveOptionalUser(request);
    const {searchParams} = new URL(request.url);
    const search = searchParams.get('search') || '';
    const severity = searchParams.get('severity') || '';
    let redisKey = "logs:"+(xss(user?._id.toString() ?? "null"))+":"+xss(search)+":"+xss(severity)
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
      return Response.json({analyses: redisItem, samplePayload: SAMPLE_LOG_PAYLOAD})
    }else{
      console.log("logs_cache miss " + redisKey)
    }
    let userid_input = null
    if(user){
      userid_input = xss(user._id)
    }
    const analyses = await get_log_analyses({
      userId: userid_input,//moved the null check to be out of the function call so i can xss the userid input if there is one
      search: xss(search),
      severity: xss(severity)
    });
    await logs_cache.set(redisKey, JSON.stringify(analyses))
    return Response.json({
      analyses,
      samplePayload: SAMPLE_LOG_PAYLOAD
    });
  } catch (e) {
    return Response.json(
      {error: e.error ?? e.message ?? 'Something went wrong'},
      {status: e.status ?? 500}
    );
  }
}

export async function POST(request) {
  try {
    const user = await resolveOptionalUser(request);
    const {fileName, payload} = await parseUploadRequest(request);
    const analysis = await ingest_log_analysis({
      fileName,
      payload,
      userId: user?._id ?? null
    });
    await logs_cache.flushDb()
    return Response.json({analysis}, {status: 201});
  } catch (e) {
    return Response.json(
      {error: e.error ?? e.message ?? 'Something went wrong'},
      {status: e.status ?? 500}
    );
  }
}
