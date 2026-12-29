import { createClient } from "jsr:@supabase/supabase-js@2";
// 广西单招备考 ip-stats：登录用户+游客 IP/地区上报与查询
// report：必须带本人登录令牌，只能写自己账号一行
// guest_report：游客匿名上报，只写自己的匿名设备标识一行（服务端存哈希）
// heartbeat：游客/登录用户每45秒心跳，更新最近活跃；list 按近2分钟算当前在线
// feedback_submit：仅登录提交反馈（限流+client_id 去重），匿名/无效令牌 401，坏图 400
// list：必须带小川账号登录令牌（账号 SHA-256 哈希比对，不存明文账号），返回登录用户+游客+在线数+反馈
// 部署：Edge Function 名 ip-stats，Verify JWT 关闭（函数内自己验令牌）
const OWNER_HASH = "f0e7f6b2e76198d434f5c2ac242292fdd54c828622070f5346d9d81af1df9305";
const cors = { "Access-Control-Allow-Origin": "*", "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type", "Access-Control-Allow-Methods": "POST, OPTIONS" };
const json = (o: any, s = 200) => Response.json(o, { status: s, headers: cors });
async function sha256(t: string) { const b = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(t)); return [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join(""); }
function svc() { const k = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") || JSON.parse(Deno.env.get("SUPABASE_SECRET_KEYS") || "{}").default; return createClient(Deno.env.get("SUPABASE_URL")!, k); }
function clean(v: unknown, max: number) { return String(v ?? "").replace(/[<>\u0000-\u001f]/g, "").trim().slice(0, max); }
function cleanText(v: unknown, max: number) { return String(v ?? "").replace(/[<>\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, "").trim().slice(0, max); }
// IP 只认平台请求头，不信任客户端自报 IP（可任意伪造，会污染统计与反馈限流）。
// 实测 Supabase Edge 请求头能拿到真实 IP（2026-12-23 heartbeat 传非法自报 IP 仍成功）。
// region/isp 仍是客户端自报、仅作展示，不作安全判断。x-forwarded-for 首段理论上可被
// 客户端预置伪造（取决于平台是否覆盖），故 cf-connecting-ip 优先，残余风险见部署说明。
function reqIp(req: Request) {
  const cands = [
    req.headers.get("cf-connecting-ip") || "",
    (req.headers.get("x-forwarded-for") || "").split(",")[0],
    req.headers.get("x-real-ip") || "",
  ];
  for (const c of cands) { const ip = clean(c, 45); if (/^[0-9A-Fa-f:.]+$/.test(ip) && ip.length >= 3) return ip; }
  return "";
}
Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });
  if (req.method !== "POST") return json({ error: "method not allowed" }, 405);
  try {
    const body = await req.json();
    const action = body.action || "";
    const sb = svc();
    if (action === "heartbeat") {
      const visitorId = String(body.visitor_id || "").trim();
      if (!/^[A-Za-z0-9_-]{16,64}$/.test(visitorId)) return json({ error: "游客标识不对" }, 400);
      const ip = reqIp(req);
      if (!ip) return json({ error: "IP 格式不对" }, 400);
      const visitorHash = await sha256(visitorId);
      const now = new Date().toISOString();
      const platform = body.platform === "app" ? "app" : "web";
      const region = clean(body.region, 80), isp = clean(body.isp, 80), device = clean(body.device, 120), appVersion = clean(body.app_version, 20);
      const uname = String(body.username || "").trim();
      const token = (req.headers.get("authorization") || "").replace(/^Bearer\s+/i, "");
      if (uname && token && /^[A-Za-z0-9_]{3,16}$/.test(uname)) {
        const { data: { user } } = await sb.auth.getUser(token);
        if (user && user.email === `${uname}@danzhao.local`) {
          const { data: oldU } = await sb.from("user_ip").select("region,isp,display_name,visits,first_seen,updated_at").eq("account", uname).maybeSingle();
          const gapU = oldU?.updated_at ? Date.now() - new Date(oldU.updated_at).getTime() : Infinity;
          const rowU: any = {
            account: uname, display_name: clean(body.display_name, 40) || oldU?.display_name || uname,
            ip, region: region || oldU?.region || "", isp: isp || oldU?.isp || "", platform, device, app_version: appVersion, visitor_hash: visitorHash, updated_at: now,
            visits: Math.min(1000000, Number(oldU?.visits || 0) + (gapU > 30 * 60 * 1000 ? 1 : 0)),
            first_seen: oldU?.first_seen || now,
          };
          let { error: eU } = await sb.from("user_ip").upsert(rowU, { onConflict: "account" });
          if (eU) { delete rowU.visits; delete rowU.first_seen; await sb.from("user_ip").upsert(rowU, { onConflict: "account" }); }
          return json({ ok: true, online: true });
        }
      }
      const { data: old } = await sb.from("visitor_ip")
        .select("visits,first_seen,updated_at,region,isp").eq("visitor_hash", visitorHash).maybeSingle();
      const gap = old?.updated_at ? Date.now() - new Date(old.updated_at).getTime() : Infinity;
      const { error: e } = await sb.from("visitor_ip").upsert({
        visitor_hash: visitorHash, ip,
        region: region || old?.region || "", isp: isp || old?.isp || "", platform, device, app_version: appVersion,
        visits: Math.min(1000000, Number(old?.visits || 0) + (gap > 30 * 60 * 1000 ? 1 : 0)),
        first_seen: old?.first_seen || now, updated_at: now,
      }, { onConflict: "visitor_hash" });
      if (e) return json({ error: "保存失败" }, 500);
      return json({ ok: true, online: true });
    }
    if (action === "guest_report") {
      const visitorId = String(body.visitor_id || "").trim();
      if (!/^[A-Za-z0-9_-]{16,64}$/.test(visitorId)) return json({ error: "游客标识不对" }, 400);
      const ip = reqIp(req);
      if (!ip) return json({ error: "IP 格式不对" }, 400);
      const visitorHash = await sha256(visitorId);
      const now = new Date().toISOString();
      const { data: old } = await sb.from("visitor_ip")
        .select("visits,first_seen").eq("visitor_hash", visitorHash).maybeSingle();
      const { error: e } = await sb.from("visitor_ip").upsert({
        visitor_hash: visitorHash,
        ip,
        region: clean(body.region, 80),
        isp: clean(body.isp, 80),
        platform: body.platform === "app" ? "app" : "web", device: clean(body.device, 120), app_version: clean(body.app_version, 20),
        visits: Math.min(1000000, Number(old?.visits || 0) + 1),
        first_seen: old?.first_seen || now,
        updated_at: now,
      }, { onConflict: "visitor_hash" });
      if (e) return json({ error: "保存失败" }, 500);
      return json({ ok: true, online: true });
    }
    if (action === "feedback_submit") {
      // 反馈仅登录：必须带本人 A 令牌且与 username 一致，匿名/伪造一律 401 不落库
      const fbUname = String(body.username || "").trim();
      const fbToken = (req.headers.get("authorization") || "").replace(/^Bearer\s+/i, "");
      if (!fbUname || !fbToken || !/^[A-Za-z0-9_]{3,16}$/.test(fbUname))
        return json({ ok: false, error: "unauthorized", reason: "login-required" }, 401);
      const { data: { user: fbUser } } = await sb.auth.getUser(fbToken);
      if (!fbUser || fbUser.email !== `${fbUname}@danzhao.local`)
        return json({ ok: false, error: "unauthorized", reason: "login-required" }, 401);
      // 带图校验与 B/C 同口径（A 表不存图片本体，只校验不丢弃语义：坏图直接 400）
      if (body.images != null) {
        const imgs = body.images;
        let total = 0; let bad = !Array.isArray(imgs) || imgs.length > 3;
        if (!bad) for (const x of imgs) {
          const t = String(x || "");
          total += t.length;
          if (t.length > 200000 || total > 550000 ||
              !/^data:image\/(jpeg|png|webp);base64,[A-Za-z0-9+/=]+$/.test(t)) { bad = true; break; }
        }
        if (bad) return json({ ok: false, error: "bad-images" }, 400);
      }
      const visitorId = String(body.visitor_id || "").trim();
      if (!/^[A-Za-z0-9_-]{16,64}$/.test(visitorId)) return json({ error: "游客标识不对" }, 400);
      const clientId = clean(body.client_id, 64);
      if (!/^[A-Za-z0-9_-]{8,64}$/.test(clientId)) return json({ error: "反馈编号不对" }, 400);
      const content = cleanText(body.content, 1000);
      if (content.length < 2) return json({ error: "请先写一下问题" }, 400);
      const category = ["问题", "建议", "题目错误", "其他"].includes(body.category) ? body.category : "问题";
      const visitorHash = await sha256(visitorId);
      const since = new Date(Date.now() - 10 * 60 * 1000).toISOString();
      const { count } = await sb.from("feedback").select("id", { count: "exact", head: true })
        .eq("visitor_hash", visitorHash).gte("created_at", since);
      if ((count || 0) >= 5) return json({ error: "提交太频繁了，请等一会儿再试" }, 429);
      const fbIp = reqIp(req);
      if (fbIp) {
        const { count: ipCount } = await sb.from("feedback").select("id", { count: "exact", head: true })
          .eq("ip", fbIp).gte("created_at", since);
        if ((ipCount || 0) >= 10) return json({ error: "当前网络提交太频繁了，请等一会儿再试" }, 429);
      }
      const account = fbUname, displayName = clean(body.display_name, 40) || fbUname;
      const { error: e } = await sb.from("feedback").insert({
        client_id: clientId, category, content,
        contact: clean(body.contact, 50), account, display_name: displayName,
        visitor_hash: visitorHash,
        platform: body.platform === "app" ? "app" : "web",
        app_version: clean(body.app_version, 20),
        ip: reqIp(req), region: clean(body.region, 80),
      });
      if (e && e.code === "23505") return json({ ok: true, duplicate: true });
      if (e) return json({ error: "提交失败" }, 500);
      return json({ ok: true });
    }
    const username = String(body.username || "").trim();
    if (!/^[A-Za-z0-9_]{3,16}$/.test(username)) return json({ error: "账号格式不对" }, 400);
    const token = (req.headers.get("authorization") || "").replace(/^Bearer\s+/i, "");
    if (!token) return json({ error: "请先登录" }, 401);
    const { data: { user }, error } = await sb.auth.getUser(token);
    if (error || !user || user.email !== `${username}@danzhao.local`) return json({ error: "登录状态不对" }, 403);
    if (action === "report") {
      const ip = reqIp(req);
      if (!ip) return json({ error: "IP 格式不对" }, 400);
      const nowR = new Date().toISOString();
      const { data: oldR } = await sb.from("user_ip").select("visits,first_seen,updated_at").eq("account", username).maybeSingle();
      const gapR = oldR?.updated_at ? Date.now() - new Date(oldR.updated_at).getTime() : Infinity;
      const rowR: any = {
        account: username,
        display_name: clean(body.display_name, 40),
        ip,
        region: clean(body.region, 80),
        isp: clean(body.isp, 80),
        platform: body.platform === "app" ? "app" : "web", device: clean(body.device, 120), app_version: clean(body.app_version, 20),
        visitor_hash: /^[A-Za-z0-9_-]{16,64}$/.test(String(body.visitor_id || "")) ? await sha256(String(body.visitor_id)) : "",
        updated_at: nowR,
        visits: Math.min(1000000, Number(oldR?.visits || 0) + (gapR > 30 * 60 * 1000 ? 1 : 0)),
        first_seen: oldR?.first_seen || nowR,
      };
      let { error: e } = await sb.from("user_ip").upsert(rowR, { onConflict: "account" });
      if (e) { delete rowR.visits; delete rowR.first_seen; ({ error: e } = await sb.from("user_ip").upsert(rowR, { onConflict: "account" })); }
      if (e) return json({ error: "保存失败" }, 500);
      return json({ ok: true });
    }
    if (action === "list") {
      if ((await sha256(username)) !== OWNER_HASH) return json({ error: "只有管理员能看" }, 403);
      let { data, error: e } = await sb.from("user_ip")
        .select("account,display_name,ip,region,isp,platform,device,app_version,visitor_hash,visits,first_seen,updated_at")
        .order("updated_at", { ascending: false }).limit(500);
      if (e) { /* visits 列还没加时退回旧字段，列表不拖垮 */ ({ data, error: e } = await sb.from("user_ip")
        .select("account,display_name,ip,region,isp,platform,device,app_version,visitor_hash,updated_at")
        .order("updated_at", { ascending: false }).limit(500)); }
      if (e) return json({ error: "读取失败" }, 500);
      const { data: guests, error: ge } = await sb.from("visitor_ip")
        .select("visitor_hash,ip,region,isp,platform,device,app_version,visits,first_seen,updated_at")
        .order("updated_at", { ascending: false }).limit(500);
      /* 游客表还没建时不拖垮登录用户列表，部署顺序错了也能先看账号记录 */
      const cutoff = Date.now() - 2 * 60 * 1000;
      const rows = (data || []).map((x: any) => ({ ...x, online: new Date(x.updated_at).getTime() >= cutoff }));
      const onlineHashes = new Set(rows.filter((x: any) => x.online && x.visitor_hash).map((x: any) => x.visitor_hash));
      const guestRows = (ge ? [] : (guests || [])).map((x: any) => ({
        ...x, online: new Date(x.updated_at).getTime() >= cutoff && !onlineHashes.has(x.visitor_hash),
      }));
      const onlineUsers = rows.filter((x: any) => x.online).length;
      const onlineGuests = guestRows.filter((x: any) => x.online).length;
      const { data: fb, error: fe } = await sb.from("feedback")
        .select("category,content,contact,account,display_name,platform,app_version,region,status,created_at")
        .order("created_at", { ascending: false }).limit(100);
      return json({
        feedback: fe ? [] : (fb || []),
        rows: rows.map(({ visitor_hash, ...x }: any) => x),
        guests: guestRows.map(({ visitor_hash, ...x }: any) => x),
        online: { total: onlineUsers + onlineGuests, users: onlineUsers, guests: onlineGuests, window_seconds: 120 },
      });
    }
    return json({ error: "unknown action" }, 400);
  } catch (e) { return json({ error: "服务器错误" }, 500); }
});
