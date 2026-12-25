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
    const resp = await fetch(target, init);
    const out = new Headers(resp.headers);
    out.delete('content-length');
    out.delete('content-encoding');
    const loc = out.get('location');
    if (loc && loc.startsWith(upstream)) out.set('location', prefix + loc.slice(upstream.length));
    else if (loc && loc.startsWith('/') && !loc.startsWith('//')) out.set('location', prefix + loc);
    if (prefix !== '/b') for (const [k, v] of Object.entries(CORS)) out.set(k, v);
    return new Response(resp.body, { status: resp.status, statusText: resp.statusText, headers: out });
  },
};
