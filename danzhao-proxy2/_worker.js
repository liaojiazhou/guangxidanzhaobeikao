const ROUTES = [
  ['/b', 'https://danzhao-beikao.pages.dev'],
  ['/c-sync', 'https://br-polished-flower-bisgovqi-sync.compute.c-5.ap-southeast-1.aws.neon.tech'],
  ['/c-features', 'https://br-polished-flower-bisgovqi-features.compute.c-5.ap-southeast-1.aws.neon.tech'],
];
const CORS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET,POST,PUT,PATCH,DELETE,OPTIONS',
  'Access-Control-Allow-Headers': '*',
  'Access-Control-Expose-Headers': '*',
};
export default {
  async fetch(request) {
    const url = new URL(request.url);
    const route = ROUTES.find(([prefix]) => url.pathname === prefix || url.pathname.startsWith(prefix + '/'));
    if (!route) {
      return new Response('danzhao-proxy2 ok\n/b/* -> danzhao-beikao\n/c-sync/* -> Neon sync\n/c-features/* -> Neon features\n', { headers: { 'Content-Type': 'text/plain; charset=utf-8', ...CORS } });
    }
    const [prefix, upstream] = route;
    if (request.method === 'OPTIONS' && prefix !== '/b') {
      return new Response(null, { status: 204, headers: CORS });
    }
    let rest = url.pathname.slice(prefix.length) || '/';
    // Pages 把 /index.html 308 跳到 /，经代理相对 Location 会跳出 /b 前缀落到 proxy2 首页；
    // /b/index.html 直接映射上游根，返回首页内容本身。
    if (prefix === '/b' && rest === '/index.html') rest = '/';
    const target = upstream + rest + url.search;
    const headers = new Headers(request.headers);
    headers.delete('host');
    const init = { method: request.method, headers, redirect: 'manual' };
    if (request.method !== 'GET' && request.method !== 'HEAD') init.body = request.body;
    let resp;
    try { resp = await fetch(target, init); } catch (e) {
      return new Response(JSON.stringify({ ok: false, error: 'upstream fetch failed', retryable: true }),
        { status: 500, headers: { 'Content-Type': 'application/json', ...CORS } });
    }
    // 缓冲完整响应体再回：透传流实测 IncompleteRead 截断 JSON，客户端无法按 error 切路。
    // API 响应都是小 JSON；/b 的 index/app.apk 较大但缓冲可接受（app.apk 约400KB）。
    let buf;
    try { buf = await resp.arrayBuffer(); } catch (e) {
      return new Response(JSON.stringify({ ok: false, error: 'upstream read failed', retryable: true }),
        { status: 500, headers: { 'Content-Type': 'application/json', ...CORS } });
    }
    const out = new Headers(resp.headers);
    out.delete('content-encoding');
    out.set('content-length', String(buf.byteLength));
    const loc = out.get('location');
    if (loc && loc.startsWith(upstream)) out.set('location', prefix + loc.slice(upstream.length));
    else if (loc && loc.startsWith('/') && !loc.startsWith('//')) out.set('location', prefix + loc);
    if (prefix !== '/b') for (const [k, v] of Object.entries(CORS)) out.set(k, v);
    return new Response(buf, { status: resp.status, statusText: resp.statusText, headers: out });
  },
};
