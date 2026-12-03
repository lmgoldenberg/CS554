//might rename posts to threads, if you have an opinion on this or if you have a better name pls lmk
/*
 * TODO
 * Watch Post
 * Vote post (0 = Clear votes, 1 = upvote, -1 = downvote)
 */
import axios from 'axios'
import * as utils from '../helpers.js'
import {posts} from './mongoCollections.js';
import {ObjectId} from 'mongodb';
export async function get_cve_bulk(startIndex=0, resultsperPage=2000){ //todo later: add fail check, add validation
  /*
   * Inputs
   * startIndex: each CVE is indexed 0 through (totalResults-1), (totalResults = 433570 as of writing this), so if startIndex is 20, it will skip CVEs indexed 0 through 19.
   * resultsPerPage: how many CVEs you want returned on API response, the max is 2000
   */
  return await axios.get("https://services.nvd.nist.gov/rest/json/cves/2.0/?startIndex="+startIndex+"&resultsPerPage="+resultsperPage)
}
export async function build_posts(startIndex = 0, prevArr = []){
  /*
   * WARNING: THIS FUNCTION WILL TAKE A WHILE TO RUN (estimated ~23h), AND MAY POTENTIALLY INFINITE LOOP, IT IS FOR INTERNAL USE ONLY, DO NOT CALL THIS FUNCTION ON RUNTIME
   * It will populate your DB with all of the CVEs from the nvid database
   * 
   * This function will do the following steps 
   * Repeatedly call the API to get all of the CVEs, and for each CVE it gets, it will parse it into the cve schema format
   * it will then try to find a post that correlates to the cve, if one exists it will update the cve information of the post, otherwise it will wrap the cve in the post wrapper and store it as a post
   * It will return an object of the form
   * {
   *  cves_found: int
   *  cve_updates: int, //note this includes updates that change nothing if the processed cve is the same as the one in the db, may change this to only count cves that actually got changed in the future
   *  cve_additions: int
   * }
   */
  let i = startIndex
  let cves_returned = 2000
  let cve_arr = prevArr
  console.log("ATTEMPT STARTING FROM " + i)
  while(cves_returned !== 0){
    try{
      let api_response = await get_cve_bulk(i)
      if(!Array.isArray(api_response.data.vulnerabilities)){
        return build_posts(i, cve_arr)
      }
      cve_arr.push(api_response.data.vulnerabilities)
      cves_returned = api_response.data.resultsPerPage
      await utils.sleep(10000)
      i = i + cves_returned
    }catch (e){
      return build_posts(i, cve_arr)
    }
  }
  console.log("CVES RETRIEVED")
  cve_arr = cve_arr.flat()
  let cves_added = 0
  let cves_updated = 0
  const postsCollection = await posts();
  for(let j = 0; j < cve_arr.length; j++){
    console.log("PROCESSING CVE " + j)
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
    let cvss_types = Object.keys(cve_arr[j].cve.metrics)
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
    let processed_cve_info = {
      cve_id: cve_arr[j].cve.id,
      description: cve_desc,
      severity: cve_severity,
      cvss_score: cve_score,
      affected_products: cve_affected,
      published_date: cve_arr[j].cve.published,
      references: cve_arr[j].cve.references,
      known_exploited: cve_exploitable
    }
    let cve_obj = await get_post_by_cve_id(processed_cve_info.cve_id)
    if(cve_obj !== null){
      await update_cve_info(cve_obj._id, processed_cve_info)
      cves_updated++
    }else{
      let new_post = {
        _id: new ObjectId(),
        title: processed_cve_info.cve_id,
        cve: processed_cve_info,
        comments: [],
        upvotes: [],
        downvotes: [],
        watchlist: []
      }
      const insertInfo = await postsCollection.insertOne(new_post);
      if (insertInfo.acknowledged && insertInfo.insertedId) cves_added++;
    }
  }
  return {
    cves_found: i,
    cves_added,
    cves_updated
  }
}

export async function get_post_by_id(_id){//todo: add validation
  /*
   * Find a post by the cve_id of the cve of post, input this value as a string
   * If a post is found, it will return it, with it's _id member of the post document as a string instead of an object id.
   * If no post is found, it will return null (i can change this to a throw or something else just let me know)
   */
  const postsCollection = await posts()
  const post_obj = await postsCollection.findOne({_id: new ObjectId(_id)});
  if (post_obj === null) return null;
  post_obj._id = post_obj._id.toString();
  return post_obj;
}
export async function get_post_by_cve_id(cve_id){//todo: add validation
  /*
   * Find a post by the cve_id of the cve of post, input this value as a string
   * If a post is found, it will return it, with it's _id member of the post document as a string instead of an object id.
   * If no post is found, it will return null (i can change this to a throw or something else just let me know)
   */
  const postsCollection = await posts()
  const post_obj = await postsCollection.findOne({"cve.cve_id": cve_id});
  if (post_obj === null) return null;
  post_obj._id = post_obj._id.toString();
  return post_obj;
}
export async function update_cve_info(_id, cve){//todo: add validation
  /*
   * Given a _id and a cve, (both as strings) update the cve of a post
   * Returns the updated post
   */
  const postsCollection = await posts();
  await postsCollection.updateOne({_id: new ObjectId(_id)}, {$set: 
    {
      cve: cve
    }});
  return await get_post_by_id(_id)
}
export async function build_posts_lite(){
  /*
   * Same as build posts, just it only gets 4000 for testing
   * Use this if you want to build the posts db faster without waiting as long (you still wait a little), but with a lot less posts.
   * WARNING: This will take a little bit to run
   */
  let i = 0
  let cves_returned = 2000
  let cve_arr = []
  console.log("ATTEMPT STARTING FROM " + i)
  for(let j = 0; j < 2; j++){
    try{
      let api_response = await get_cve_bulk(i)
      if(!Array.isArray(api_response.data.vulnerabilities)){
        throw "api failure"
      }
      cve_arr.push(api_response.data.vulnerabilities)
      cves_returned = api_response.data.resultsPerPage
      i = i + cves_returned
    }catch (e){
      throw e
    }
  }
  cve_arr = cve_arr.flat()
  let cves_added = 0
  let cves_updated = 0
  const postsCollection = await posts();
  for(let j = 0; j < cve_arr.length; j++){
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
    let cvss_types = Object.keys(cve_arr[j].cve.metrics)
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
    let processed_cve_info = {
      cve_id: cve_arr[j].cve.id,
      description: cve_desc,
      severity: cve_severity,
      cvss_score: cve_score,
      affected_products: cve_affected,
      published_date: cve_arr[j].cve.published,
      references: cve_arr[j].cve.references,
      known_exploited: cve_exploitable
    }
    let cve_obj = await get_post_by_cve_id(processed_cve_info.cve_id)
    if(cve_obj !== null){
      await update_cve_info(cve_obj._id, processed_cve_info)
      cves_updated++
    }else{
      let new_post = {
        _id: new ObjectId(),
        title: processed_cve_info.cve_id,
        cve: processed_cve_info,
        comments: [],
        upvotes: [],
        downvotes: [],
        watchlist: []
      }
      const insertInfo = await postsCollection.insertOne(new_post);
      if (insertInfo.acknowledged && insertInfo.insertedId) cves_added++;
    }
  }
  return {
    cves_found: i,
    cves_added,
    cves_updated
  }
}

export async function get_all_posts(){
  /*
  It does what it says...
  WARNING: This will take a little bit to run.
  */
 const postsCollection = await posts()
 return await postsCollection.find().toArray()
}