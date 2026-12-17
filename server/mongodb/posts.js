import axios from 'axios'
import {posts} from './mongoCollections.js';
import {ObjectId} from 'mongodb';
import {get_user_by_id} from './users.js';
import {
  getCveOpenSearchStatus,
  reindexCvePosts,
  searchCvePosts
} from '../opensearch/cveIndex.js';

function sleep(ms) { //for the api, sleeps for the input in ms, https://stackoverflow.com/questions/951021/what-is-the-javascript-version-of-sleep
  return new Promise(resolve => setTimeout(resolve, ms));
}
import { getCommentsByPostId } from './comments.js';

export async function get_cve_bulk(startIndex=0, resultsperPage=2000){
  /*
   * WARNING: THIS FUNCTION HAS NO INPUT VALIDATION SINCE IT IS INTERNAL USE ONLY 
   * Inputs
   * startIndex: each CVE is indexed 0 through (totalResults-1), (totalResults = 445339 as of writing this), so if startIndex is 20, it will skip CVEs indexed 0 through 19.
   * resultsPerPage: how many CVEs you want returned on API response, the max is 2000
   * 
   * If you have a NVD_API_KEY key in your .env, it will use the key. 
   * 
   */

  return process.env.NVD_API_KEY ? await axios.get("https://services.nvd.nist.gov/rest/json/cves/2.0/?startIndex="+startIndex+"&resultsPerPage="+resultsperPage, {headers: {apiKey: process.env.NVD_API_KEY}}) :await axios.get("https://services.nvd.nist.gov/rest/json/cves/2.0/?startIndex="+startIndex+"&resultsPerPage="+resultsperPage) //https://stackoverflow.com/questions/45578844/how-to-set-header-and-options-in-axios
}

export async function build_posts(cap = 0, startIndex = 0, prevArr = []){
  /*
   * WARNING: THIS FUNCTION WILL TAKE A WHILE TO RUN(~3h max), AND MAY POTENTIALLY INFINITE LOOP, IT IS FOR INTERNAL USE ONLY, DO NOT CALL THIS FUNCTION ON RUNTIME
   * WARNING: THIS FUNCTION HAS NO INPUT VALIDATION SINCE IT IS INTERNAL USE ONLY 
   * It will populate your DB with all of the CVEs from the nvid database
   * 
   * Inputs: startIndex(optional): int, cap(optional): int, prevArr(optional): array of cves in cve schema format
   * cap: how many cves you want added/updated this may add/update up to 2000 more than your input due to api requests being in batches of 2000, so for best use make this value a multiple of 2000, leave at 0 to get all cves
   * startIndex: each CVE is indexed 0 through (totalResults-1), (totalResults = 445339 as of writing this), so if startIndex is 20, it will skip CVEs indexed 0 through 19.
   * prevArr: it is strongly suggested you do not pass this input, this is only to preserve cves already found to reduce repeated api requests if program crashes
   * 
   * This function will do the following steps 
   * Repeatedly call the API to get all of the CVEs, and for each CVE it gets, it will parse it into the cve schema format
   * it will then try to find a post that correlates to the cve using an index to accelerate search time, if one exists it will update the cve information of the post, otherwise it will wrap the cve in the post wrapper and store it as a post
   * It will return an object of the form
   * {
   *  starting_cve: startIndex (int)
   *  largest_cve_found: int
   *  cve_updates: int, //note this includes updates that change nothing if the processed cve is the same as the one in the db, may change this to only count cves that actually got changed in the future
   *  cve_additions: int
   * }
   */
  const MAX_REQUESTS = process.env.NVD_API_KEY?.trim() ? 25 : 5;
  if(MAX_REQUESTS === 25){
    console.log("API KEY DETECTED")
  }else{
    console.log("NO API KEY DETECTED")
  }
  let i = startIndex
  let cves_returned = 2000
  let cve_arr = prevArr
  console.log("ATTEMPT STARTING FROM " + i)
  let request_counter = 0;
  while(cves_returned !== 0){
    if(((cap > 0) && (i >= cap))){
      console.log("CAP HIT")
      break
    }
    try{
      let api_response = await get_cve_bulk(i)
      if(!Array.isArray(api_response.data.vulnerabilities)){
        return build_posts(cap, i, cve_arr)
      }
      cve_arr.push(api_response.data.vulnerabilities)
      cves_returned = api_response.data.resultsPerPage
      if(request_counter >= MAX_REQUESTS){
        console.log("MAX REQUESTS IN WINDOW HIT, SLEEPING")
        await sleep(30000)
      }
      i = i + cves_returned
      request_counter++;
    }catch (e){
      console.log("An error has occured, sleeping to reset window")
      await sleep(30000)
      return build_posts(cap, i, cve_arr)
    }
  }
  console.log("CVES RETRIEVED")
  cve_arr = cve_arr.flat()
  let cves_added = 0
  let cves_updated = 0
  const postsCollection = await posts();
  await postsCollection.createIndex({"cve.cve_id":1})
  let bulk_write_query_arr = []
  const opensearchBatch = []
  for(let j = 0; j < cve_arr.length; j++){
    if(j%1000 === 0){
      console.log("PROCESSING CVE " + j)
    }
    let cve_desc = "No English description available."
    for(let k = 0; k < cve_arr[j].cve.descriptions.length; k++){ //im assuming there is only 1 eng desciption per cve max, thats what it looks like, if we find more we can readjust
      if(cve_arr[j].cve.descriptions[k].lang === "en"){
        cve_desc = cve_arr[j].cve.descriptions[k].value
      }
    }
    let cve_severity = "UNKNOWN" //not all cves have a severity rating in the api reponse
    let cve_score = NaN //same reasoning as above, this may change from NaN in the future
    let cve_affected = [] //same reasoning as above
    let cve_exploitable = false
    let cve_mitigation = ''
    /**
     * Different cves have different cvss types to extract from, and some have multiple
     * The possible types are listed below, as well as their priority determining which gets used if there are multipel (in top being takes presidence over the others, and bottom having least presidence), this ordering is decided by Chandler.
     * 
     * 'cvssMetricV40',
     * 'cvssMetricV31',
     * 'cvssMetricV30',
     * 'cvssMetricV2',
     * 
     * 'ssvcV203' will not be counted due to not having a severity or cvss_score
     */
    let cvss_types = ['cvssMetricV2', 'cvssMetricV30', 'cvssMetricV31', 'cvssMetricV40'].filter((type) => cve_arr[j].cve.metrics[type])
    for(let k = 0; k < cvss_types.length; k++){
      try{
        if(cvss_types[k] === "cvssMetricV2"){
          cve_severity = cve_arr[j].cve.metrics.cvssMetricV2[0].baseSeverity
          cve_score = cve_arr[j].cve.metrics.cvssMetricV2[0].cvssData.baseScore
        }
        if(cvss_types[k] === "cvssMetricV30"){
          cve_severity = cve_arr[j].cve.metrics.cvssMetricV30[0].cvssData.baseSeverity
          cve_score = cve_arr[j].cve.metrics.cvssMetricV30[0].cvssData.baseScore
        }
        if(cvss_types[k] === "cvssMetricV31"){
          cve_severity = cve_arr[j].cve.metrics.cvssMetricV31[0].cvssData.baseSeverity
          cve_score = cve_arr[j].cve.metrics.cvssMetricV31[0].cvssData.baseScore
        }
        if(cvss_types[k] === "cvssMetricV40"){
          cve_severity = cve_arr[j].cve.metrics.cvssMetricV40[0].cvssData.baseSeverity
          cve_score = cve_arr[j].cve.metrics.cvssMetricV40[0].cvssData.baseScore
        }
      }catch(e){
        cve_severity = "UNKNOWN"
        cve_score = NaN
      }
    }
    if(Array.isArray(cve_arr[j].cve.affected)){
      cve_affected = cve_arr[j].cve.affected[0].affectedData
    }
    if(cve_arr[j].cve.cisaExploitAdd){
      cve_exploitable = true
    }
    if(cve_arr[j].cve.mitigation){
      cve_mitigation = cve_arr[j].cve.cisaRequiredAction
    }
    let processed_cve_info = {
      cve_id: cve_arr[j].cve.id,
      description: cve_desc,
      severity: cve_severity,
      cvss_score: cve_score,
      affected_products: cve_affected,
      published_date: cve_arr[j].cve.published,
      references: cve_arr[j].cve.references,
      known_exploited: cve_exploitable,
      mitigation: cve_mitigation
    }
    //https://www.geeksforgeeks.org/mongodb/mongodb-db-collection-createindex-method/
    //https://www.geeksforgeeks.org/mongodb/mongodb-db-collection-bulkwrite-method/
    //https://oneuptime.com/blog/post/2026-03-31-mongodb-bulk-write/view
    //Credit to Claude Opus 5.5 for teaching me what a mongodb index is 
    //Credit to Claude Opus 5.5 for teaching me about mongodb bulkwrite
    let cve_obj = await postsCollection.findOne({"cve.cve_id": processed_cve_info.cve_id})
    if(cve_obj !== null){
      bulk_write_query_arr.push( {updateOne: {filter: {_id: cve_obj._id}, update: {$set: {cve: processed_cve_info}} }} )
      opensearchBatch.push({...cve_obj, cve: processed_cve_info})
      cves_updated++
    }else{
      let new_post = {
        _id: new ObjectId(),
        title: processed_cve_info.cve_id,
        cve: processed_cve_info,
        //comments: [], this is now a calculated value instead of being stored in the db, this was a change from a while ago that i forgot to account for, now it is accounted for!
        watchlist: []
      }
      bulk_write_query_arr.push({insertOne: new_post})
      opensearchBatch.push(new_post)
      cves_added++
    }
  }
  await postsCollection.dropIndex({"cve.cve_id":1})
  try{
    console.log("WRITING")
    await postsCollection.bulkWrite(bulk_write_query_arr, {ordered: false})
    for (let idx = 0; idx < opensearchBatch.length; idx += 500) {
      await reindexCvePosts(opensearchBatch.slice(idx, idx + 500));
    }
  }catch(e){
    console.log("Some operations failed")
    console.log(e)
  }
  return {
    starting_cve: startIndex,
    largest_cve_found: i,
    cves_added,
    cves_updated
  }
}

export async function get_post_by_id(_id){
  /*
   * Find a post by the id of the of the post, input this value as a string
   * If a post is found, it will return it, with it's _id member of the post document as a string instead of an object id, and all of the ids in its watchlist converted to strings too.
   * If no post is found, it will return null (i can change this to a throw or something else just let me know)
   * This function will also return the array of comments objects associated with it, accessed by the key comments
  */

  if (typeof _id !== "string") throw new Error("_id must be a string");
  if (_id.trim().length === 0)
  throw new Error("_id cannot be an empty string");
  _id = _id.trim();
  if (!ObjectId.isValid(_id))
  throw new Error("_id is not a valid ObjectId");

  const postsCollection = await posts()
  let post_obj = await postsCollection.findOne({_id: new ObjectId(_id)});
  if (post_obj === null) return null;
  post_obj._id = post_obj._id.toString();
  for(let i = 0; i < post_obj.watchlist.length; i++){
    post_obj.watchlist[i] = post_obj.watchlist[i].toString()
  }
  try{ //i forgot to get comments in my previous pr, now its here, comments are only gotten for the by id request since no need for the rest
    post_obj.comments = await getCommentsByPostId(_id)
  }catch(e){
    post_obj.comments = null//adjust this to any value you'd like to have an error for failed to get comments on frontend!
  }
  return post_obj;
}

export async function get_post_by_cve_id(cve_id){
  /*
   * Find a post by the cve_id of the cve of post, input this value as a string
   * If a post is found, it will return it, with it's _id member of the post document as a string instead of an object id, and all of the ids in its watchlist converted to strings too.
   * If no post is found, it will return null (i can change this to a throw or something else just let me know)
   * This function will also return the array of comments objects associated with it, accessed by the key comments
   */

  if (typeof cve_id !== "string") throw new Error("cve_id must be a string");
  if (cve_id.trim().length === 0)
  throw new Error("cve_id cannot be an empty string");
  cve_id = cve_id.trim();
  //if needed, will add checks to ensure its in the format CVE-YEAR-NUMBER, might deprecate this function in the future so part of why i'm not doing it now

  const postsCollection = await posts()
  let post_obj = await postsCollection.findOne({"cve.cve_id": cve_id});
  if (post_obj === null) return null;
  post_obj._id = post_obj._id.toString();
  for(let i = 0; i < post_obj.watchlist.length; i++){
    post_obj.watchlist[i] = post_obj.watchlist[i].toString()
  }
  try{ //i forgot to get comments in my previous pr, now its here, comments are only gotten for the by id request since no need for the rest
    post_obj.comments = await getCommentsByPostId(post_obj._id)
  }catch(e){
    post_obj.comments = null//adjust this to any value you'd like to have an error for failed to get comments on frontend!
  }
  return post_obj;
}

// DEPRECATED
//export async function update_cve_info(_id, cve){//todo: add validation
//   /*
//    * Given a _id and a cve, (both as strings) update the cve of a post
//    * Returns the updated post
//    */
//   const postsCollection = await posts();
//   await postsCollection.updateOne({_id: new ObjectId(_id)}, {$set: 
//     {
//       cve: cve
//     }});
//   return await get_post_by_id(_id)
// }

export async function get_all_posts(){
  /*
  It does what it says...
  WARNING: This will take a little bit to run.
  ETA to run (full db): ~30 seconds - 1 minute
  For all posts, the _id and user ids in the watchlist will be converted to strings.
  This function will also return the array of comments objects associated with it, accessed by the key comments in each array member.
  */
  const postsCollection = await posts()
  let posts_arr = await postsCollection.find().toArray()
  for(let i = 0; i < posts_arr.length; i++){
    posts_arr[i]._id = posts_arr[i]._id.toString()
    for(let k = 0; k < posts_arr[i].watchlist.length; k++){
      posts_arr[i].watchlist[k] = posts_arr[i].watchlist[k].toString()
    }
    try{ //i forgot to get comments in my previous pr, now its here, comments are only gotten for the by id request since no need for the rest
      posts_arr[i].comments = await getCommentsByPostId(posts_arr[i]._id)
    }catch(e){
      posts_arr[i].comments = null//adjust this to any value you'd like to have an error for failed to get comments on frontend!
    }
  }
  return posts_arr
}

export async function watchlist_post(_id, user_id){
  /*Adds a userid to a postid watchlist
   *Inputs: _id: post _id (string), user_id: user _id (string)
   *Returns: Updated post
  */
  if (typeof _id !== "string") throw new Error("_id must be a string");
  if (_id.trim().length === 0)
  throw new Error("_id cannot be an empty string");
  _id = _id.trim();
  if (!ObjectId.isValid(_id))
  throw new Error("_id is not a valid ObjectId");

  if (typeof user_id !== "string") throw new Error("user_id must be a string");
  if (user_id.trim().length === 0)
  throw new Error("user_id cannot be an empty string");
  user_id = user_id.trim();
  if (!ObjectId.isValid(user_id))
  throw new Error("user_id is not a valid ObjectId");

  let post_obj = await get_post_by_id(_id)

  if(!post_obj){
    throw new Error("No post found")
  }

  let user_obj = await get_user_by_id(user_id)
  if(!user_obj){
    throw new Error("No user found")
  }

  let update
  if(post_obj.watchlist.includes(user_id)){
    update = {
      $pull: { watchlist: new ObjectId(user_id) },
    }
  }else{
    update = {
      $addToSet: { watchlist: new ObjectId(user_id) },
    }
  }
  const postsCollection = await posts();
  await postsCollection.updateOne({ _id: new ObjectId(_id) }, update,);
  return await get_post_by_id(_id)
}

export async function get_post_page(pagenum, amt_per_page=50){
  /*
   * Gets posts in a page style format, default is 50 but another value can be passed.
   * Inputs: pagenum (positive int above 0), amt_per_page (positive int above 0, optional)
   * Returns: an object of the following structure
   * {
   *   total_pages: int
   *   current_page: int
   *   show_previous: bool
   *   show_next: bool
   *   data: array of posts, with the length being the amount of amt_per_page.
   * }
   * This function will also return the array of comments objects associated with it, accessed by the key comments in each .data member
   * pagination rules follow the same as assignment 5, pasted below for reference
   * On page 1: show only a “Next Page” button.
   * On page 2 and beyond: show both “Previous Page” and “Next Page” buttons.
   * On the last page: show only a “Previous Page” button.
   * If there is only one page, do not show either button.
   * 
   */
  //https://www.geeksforgeeks.org/mongodb/how-to-perform-a-find-operation-with-limit-and-skip-in-mongodb-using-node-js/
  if(typeof pagenum !== 'number') throw new Error("pagenum not a number")
  if(!Number.isSafeInteger(pagenum)) throw new Error("pagenum not a safe int")
  if(pagenum < 1) throw new Error("pagenum less than 1")

  if(typeof amt_per_page !== 'number') throw new Error("amt_per_page not a number")
  if(!Number.isSafeInteger(amt_per_page)) throw new Error("amt_per_page not a safe int")
  if(amt_per_page < 1) throw new Error("amt_per_page less than 1")

  const postsCollection = await posts()
  let posts_arr = await postsCollection.find({}, {skip: ((pagenum-1)*amt_per_page),limit: amt_per_page}).toArray()
  for(let i = 0; i < posts_arr.length; i++){
    posts_arr[i]._id = posts_arr[i]._id.toString()
    for(let k = 0; k < posts_arr[i].watchlist.length; k++){
      posts_arr[i].watchlist[k] = posts_arr[i].watchlist[k].toString()
    }
    try{ //i forgot to get comments in my previous pr, now its here, comments are only gotten for the by id request since no need for the rest
      posts_arr[i].comments = await getCommentsByPostId(posts_arr[i]._id)
    }catch(e){
      posts_arr[i].comments = []//adjust this to any value you'd like to have an error for failed to get comments on frontend!
    }
  }
  //https://www.geeksforgeeks.org/mongodb/mongodb-countdocuments-method/
  //https://www.w3tutorials.net/blog/nodejs-integer-division/
  let retobj = {total_pages: Math.ceil(await postsCollection.countDocuments({})/amt_per_page),current_page: pagenum, show_previous: false, show_next: false, data: posts_arr}
  if((retobj.total_pages !== 1)){
    if(retobj.current_page === retobj.total_pages){
      retobj.show_previous = true;
    }else if(retobj.current_page === 1){
      retobj.show_next = true;
    }else{
      retobj.show_previous = true;
      retobj.show_next = true;
    }
  }
  return retobj
}

function escapePostRegex(text) {
  return String(text).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function serializePostForSearch(post) {
  return {
    _id: post._id.toString(),
    title: post.title || post.cve?.cve_id || '',
    cve: post.cve || {},
    commentsCount: Array.isArray(post.comments) ? post.comments.length : 0,
    upvotesCount: Array.isArray(post.upvotes) ? post.upvotes.length : 0,
    downvotesCount: Array.isArray(post.downvotes) ? post.downvotes.length : 0
  };
}

export async function search_cve_posts({
  search = '',
  severity = '',
  kevOnly = false,
  minScore = null,
  sort = '',
  page = 1,
  limit = 24,
  fetchFn = fetch
} = {}) {
  const safePage = Math.max(1, Number.isFinite(Number(page)) ? Math.floor(Number(page)) : 1);
  const safeLimit = Math.min(100, Math.max(1, Number.isFinite(Number(limit)) ? Math.floor(Number(limit)) : 24));
  const from = (safePage - 1) * safeLimit;

  const osResult = await searchCvePosts({
    search,
    severity,
    kevOnly: Boolean(kevOnly),
    minScore,
    sort,
    from,
    size: safeLimit,
    fetchFn
  });

  if (osResult) {
    return {
      ...osResult,
      page: safePage,
      limit: safeLimit
    };
  }

  const postsCollection = await posts();
  const baseQuery = {};

  if (typeof search === 'string' && search.trim()) {
    const rx = new RegExp(escapePostRegex(search.trim()), 'i');
    baseQuery.$or = [
      { 'cve.cve_id': rx },
      { title: rx },
      { 'cve.description': rx },
      { 'cve.affected_products.criteria': rx }
    ];
  }

  const query = { ...baseQuery };
  if (severity && severity !== 'ALL') {
    query['cve.severity'] = String(severity).trim().toUpperCase();
  }
  if (kevOnly) {
    query['cve.known_exploited'] = true;
  }
  const parsedMin = Number(minScore);
  if (minScore !== null && minScore !== '' && Number.isFinite(parsedMin) && parsedMin > 0) {
    query['cve.cvss_score'] = { $gte: parsedMin };
  }

  const mongoSort =
    sort === 'newest'
      ? { 'cve.published_date': -1, 'cve.cvss_score': -1 }
      : { 'cve.known_exploited': -1, 'cve.cvss_score': -1, 'cve.published_date': -1 };

  const [total, docs, severityAgg, kevCount] = await Promise.all([
    postsCollection.countDocuments(query),
    postsCollection
      .find(query)
      .sort(mongoSort)
      .skip(from)
      .limit(safeLimit)
      .toArray(),
    postsCollection
      .aggregate([
        { $match: baseQuery },
        { $group: { _id: '$cve.severity', count: { $sum: 1 } } }
      ])
      .toArray(),
    postsCollection.countDocuments({ ...baseQuery, 'cve.known_exploited': true })
  ]);

  const severityFacets = {};
  for (const row of severityAgg) {
    if (row._id) severityFacets[String(row._id)] = row.count;
  }

  return {
    posts: docs.map(serializePostForSearch),
    total,
    page: safePage,
    limit: safeLimit,
    facets: {
      severity: severityFacets,
      kevCount
    },
    backend: 'mongodb'
  };
}

export async function sync_cves_to_opensearch({ fetchFn = fetch, batchSize = 500 } = {}) {
  const postsCollection = await posts();
  const cursor = postsCollection.find({});
  let batch = [];
  let total = 0;
  let indexed = 0;
  let errors = 0;
  let index = 'cve-posts';
  let configured = true;
  let reason;

  let firstBatch = true;
  for await (const doc of cursor) {
    batch.push(doc);
    total++;
    if (batch.length >= batchSize) {
      const res = await reindexCvePosts(batch, {
        recreateOnSchemaMismatch: firstBatch,
        fetchFn
      });
      firstBatch = false;
      configured = res.configured;
      if (res.index) index = res.index;
      if (res.reason) reason = res.reason;
      indexed += res.indexed || 0;
      errors += res.errors || 0;
      batch = [];
      if (!configured) break;
    }
  }

  if (batch.length > 0 && configured) {
    const res = await reindexCvePosts(batch, {
      recreateOnSchemaMismatch: firstBatch,
      fetchFn
    });
    configured = res.configured;
    if (res.index) index = res.index;
    if (res.reason) reason = res.reason;
    indexed += res.indexed || 0;
    errors += res.errors || 0;
  } else if (total === 0) {
    const res = await reindexCvePosts([], {
      recreateOnSchemaMismatch: true,
      fetchFn
    });
    configured = res.configured;
    if (res.index) index = res.index;
    if (res.reason) reason = res.reason;
  }

  return { configured, total, indexed, errors, index, ...(reason ? { reason } : {}) };
}

export { getCveOpenSearchStatus };
