// Cloudflare Pages Function: proxy /api/features-c/* -> Neon Functions features (server C)
// C 数据独立存 Neon；入口经官网域名转发（国内直连 Neon 域名连不上）。
// 上游地址不写死：Neon 部署 features 函数后，把其根地址填进 Pages 环境变量
// NEON_FEATURES_UPSTREAM（如 https://<branch>-features.compute...neon.tech），未填返回 503。
const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS, HEAD",
  "Access-Control-Allow-Headers": "Authorization, Content-Type, X-Replicate-Secret",
  "Access-Control-Expose-Headers": "*",
  "Access-Control-Max-Age": "86400",
};
export async function onRequest(context) {
  const { request, env, params } = context;
  if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: CORS });
  const upstream = String(env.NEON_FEATURES_UPSTREAM || "https://br-polished-flower-bisgovqi-features.compute.c-5.ap-southeast-1.aws.neon.tech").replace(/\/+$/, "");
  if (!upstream) {
    return new Response(JSON.stringify({ ok: false, error: "features-c-upstream-not-configured" }), {
      status: 503, headers: { "Content-Type": "application/json", ...CORS },
    });
  }
  const pathParts = Array.isArray(params.path) ? params.path : [params.path].filter(Boolean);
  const url = new URL(request.url);
  const target = upstream + "/" + pathParts.map(encodeURIComponent).join("/") + url.search;
  const headers = new Headers();
  const auth = request.headers.get("authorization");
  if (auth) headers.set("Authorization", auth);
  const ct = request.headers.get("content-type");
  if (ct) headers.set("Content-Type", ct);
  const rs = request.headers.get("x-replicate-secret"); // 互备 admin 接口经代理也要能带密钥
  if (rs) headers.set("X-Replicate-Secret", rs);
  // 统计上报要真实 IP（仅统计用，不作鉴权依据）
  const cip = request.headers.get("cf-connecting-ip");
  if (cip) headers.set("x-danzhao-client-ip", cip);
  const init = { method: request.method, headers, redirect: "manual" };
  if (request.method !== "GET" && request.method !== "HEAD") init.body = await request.arrayBuffer();
  let resp;
  try {
    resp = await fetch(target, init);
  } catch (e) {
    return new Response(JSON.stringify({ ok: false, error: "upstream fetch failed" }), {
      status: 500, headers: { "Content-Type": "application/json", ...CORS },
    });
  }
  // 缓冲完整响应体再回：直接透传 resp.body 流时实测出现 IncompleteRead
  // （JSON 被截断，客户端解析失败误判入口挂掉、无法按 error 切路）。
  // 本接口响应都是小 JSON，缓冲无压力；上游读失败转 JSON 500 可切路（502 会被 CF 换纯文本页）。
  let buf;
  try { buf = await resp.arrayBuffer(); } catch (e) {
    return new Response(JSON.stringify({ ok: false, error: "upstream read failed", retryable: true }), {
      status: 500, headers: { "Content-Type": "application/json", ...CORS },
    });
  }
  const outHeaders = new Headers();
  const rct = resp.headers.get("content-type");
  if (rct) outHeaders.set("Content-Type", rct);
  outHeaders.set("Content-Length", String(buf.byteLength));
  for (const [k, v] of Object.entries(CORS)) outHeaders.set(k, v);
  return new Response(buf, { status: resp.status, headers: outHeaders });
}
