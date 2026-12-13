import { get_post_page } from "@server/mongodb/posts";
export async function GET(request, { params }){
  try{
    let { pagenum } = await params;
    pagenum = Number(pagenum) 
    if(typeof pagenum !== 'number') return Response.json({ error: "pagenum not a number" }, {status: 400})
    if(!Number.isSafeInteger(pagenum)) return Response.json({ error: "pagenum not a safe int" }, {status: 400})
    if(pagenum < 1) return Response.json({ error: "pagenum less than 1" }, {status: 400})
  
    const page = await get_post_page(pagenum)
    if(page.data.length < 1){
      return Response.json({ error: "Page of posts not found" }, {status: 404})
    }
    return Response.json(page, {status: 200})
  }catch(e){
    console.log(e)
    return Response.json(
      { error: e?.error ?? "Could not get page of posts" },
      { status: e?.status ?? 500 },
    );
  }
}