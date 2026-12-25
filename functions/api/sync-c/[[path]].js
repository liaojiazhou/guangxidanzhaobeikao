// Cloudflare Pages Function: proxy /api/sync-c/* -> Neon Functions (server C)
// C 数据独立存 Neon；国内直连 Neon 域名连不上，入口经官网域名转发（数据独立、入口共用）
const UPSTREAM = "https://br-polished-flower-bisgovqi-sync.compute.c-5.ap-southeast-1.aws.neon.tech";

const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS, HEAD",
  "Access-Control-Allow-Headers": "Authorization, Content-Type, X-Replicate-Secret",
  "Access-Control-Expose-Headers": "*",
  "Access-Control-Max-Age": "86400",
};

export async function onRequest(context) {
  const { request, params } = context;
  if (request.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: CORS });
  }
  const pathParts = Array.isArray(params.path) ? params.path : [params.path].filter(Boolean);
  const url = new URL(request.url);
  const target = UPSTREAM + "/" + pathParts.map(encodeURIComponent).join("/") + url.search;

  const headers = new Headers();
  const auth = request.headers.get("authorization");
  if (auth) headers.set("Authorization", auth);
  const ct = request.headers.get("content-type");
  if (ct) headers.set("Content-Type", ct);
  const rs = request.headers.get("x-replicate-secret"); // 互备 admin 接口经代理也要能带密钥
  if (rs) headers.set("X-Replicate-Secret", rs);

  const init = { method: request.method, headers, redirect: "manual" };
  if (request.method !== "GET" && request.method !== "HEAD") {
    init.body = await request.arrayBuffer();
  }

  let resp;
  try {
    resp = await fetch(target, init);
  } catch (e) {
    return new Response(JSON.stringify({ error: "upstream fetch failed" }), {
      status: 502,
      headers: { "Content-Type": "application/json", ...CORS },
    });
  }

  const outHeaders = new Headers();
  const rct = resp.headers.get("content-type");
  if (rct) outHeaders.set("Content-Type", rct);
  for (const [k, v] of Object.entries(CORS)) outHeaders.set(k, v);
  return new Response(resp.body, { status: resp.status, headers: outHeaders });
}
