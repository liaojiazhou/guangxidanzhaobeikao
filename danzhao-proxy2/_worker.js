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
      return new Response('ok\n', { headers: { 'Content-Type': 'text/plain; charset=utf-8', ...CORS } });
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
    // IP 防伪造（2026-12-30）：客户端自带的 x-danzhao-client-ip/x-forwarded-for/
    // x-real-ip 一律删掉，x-danzhao-client-ip 只由本代理以 cf-connecting-ip
    // （CF 写入、伪造不了）覆写。旧版全头透传，经 /c-features 直达 Neon 时
    // 可伪造 IP 绕打分/领密钥/统计限流。
    headers.delete('x-forwarded-for');
    headers.delete('x-real-ip');
    const cip = request.headers.get('cf-connecting-ip');
    if (cip) headers.set('x-danzhao-client-ip', cip);
    else headers.delete('x-danzhao-client-ip');
    const init = { method: request.method, headers, redirect: 'manual' };
    // 请求体先缓冲（POST 都是小 JSON，同步上限 2MB）：流式 body 断连后无法重发，
    // 缓冲后才能做下面的断连重试。
    if (request.method !== 'GET' && request.method !== 'HEAD') init.body = await request.arrayBuffer();
    // 入口间歇断连服务端兜底（2027-01-02）：上游连接重置/读体截断自动重试最多
    // 3 次（300/900ms）。POST 均带 eventId 去重，重试不重复生效；拿到响应不再重试。
    // 缓冲完整响应体再回：透传流实测 IncompleteRead 截断 JSON，客户端无法按 error 切路。
    let resp, buf;
    for (let attempt = 0; attempt < 3; attempt++) {
      try {
        resp = await fetch(target, init);
        buf = await resp.arrayBuffer();
        break;
      } catch (e) {
        if (attempt === 2) {
          return new Response(JSON.stringify({ ok: false, error: 'upstream fetch failed', retryable: true }),
            { status: 500, headers: { 'Content-Type': 'application/json', ...CORS } });
        }
        await new Promise((r) => setTimeout(r, attempt === 0 ? 300 : 900));
      }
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
