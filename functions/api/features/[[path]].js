// 服务器 B 功能接口：Cloudflare Pages Function + D1（与 /api/sync 同一个 D1 绑定 DB）
// 路由：/api/features/{health,leaderboard,feedback,stats,stats/list,grade}
// 本文件由 features-bc/build.mjs 生成（wrapper-b.js + adapter-b.js + features-core.js），勿手改。
// 环境变量：SB_ANON_KEY（A 令牌兼容）、TOKEN_SECRET（自有令牌，与 sync 同一把，可选）、
//   ADMIN_USERNAME_SHA256（缺失回退客户端公开 OWNER_HASH）、豆包 DOUBAO_API_KEY || ARK_API_KEY /
//   ZHIPU_API_KEY / BAILU_API_KEY（按需，密钥不进仓库）。
const SUPABASE = "https://koxqndylpugndcpoebgr.supabase.co";
const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Authorization, Content-Type",
  "Access-Control-Max-Age": "86400",
};
function json(obj, status) {
  return new Response(JSON.stringify(obj), {
    status: status || 200,
    headers: { "Content-Type": "application/json", ...CORS },
  });
}
function b64urlDecode(str) {
  const s = str.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((str.length + 3) % 4);
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
// 鉴权与 sync 一致：自有 v1 令牌（TOKEN_SECRET + accounts 版本核对）或 A（Supabase）令牌。
async function authenticateB(env, request) {
  const auth = request.headers.get("Authorization") || "";
  if (!auth.startsWith("Bearer ")) return null;
  const token = auth.slice(7).trim();
  if (token.startsWith("v1.")) {
    const secret = env.TOKEN_SECRET;
    if (!secret) return null;
    const parts = token.split(".");
    if (parts.length !== 3) return null;
    let payload;
    try { payload = JSON.parse(new TextDecoder().decode(b64urlDecode(parts[1]))); } catch (e) { return null; }
    if (!payload || !payload.sub || !payload.exp || payload.exp < Date.now()) return null;
    const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret),
      { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key,
      new TextEncoder().encode(parts[0] + "." + parts[1])));
    let expect = "";
    for (const b of sig) expect += String.fromCharCode(b);
    expect = btoa(expect).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    if (expect !== parts[2]) return null;
    try {
      const row = await env.DB.prepare("SELECT username, version FROM accounts WHERE username=?1")
        .bind(payload.sub).first();
      if (!row || Number(row.version) !== payload.ver) return null;
    } catch (e) { return null; } // accounts 表未迁移时自有令牌不可用，走 A 令牌
    return { username: payload.sub, via: "own" };
  }
  if (!env.SB_ANON_KEY) return null;
  let r;
  try {
    r = await fetch(SUPABASE + "/auth/v1/user", { headers: { apikey: env.SB_ANON_KEY, Authorization: auth } });
  } catch (e) { return null; }
  if (!r.ok) return null;
  const u = await r.json().catch(() => null);
  const username = u && u.email ? String(u.email).split("@")[0] : "";
  return username ? { username, via: "A" } : null;
}

// ----- B 数据层：Cloudflare D1 -----
function makeFeaturesDbB(DB) {
  const run = (sql, ...binds) => DB.prepare(sql).bind(...binds).run();
  const first = (sql, ...binds) => DB.prepare(sql).bind(...binds).first();
  const all = async (sql, ...binds) => (await DB.prepare(sql).bind(...binds).all()).results || [];
  return {
    async ping() { await first("SELECT 1 AS ok"); return true; },
    async seenEvent(id) { return !!(await first("SELECT event_id FROM feature_events WHERE event_id=?1", id)); },
    async recordEvent(id, kind, actor, now) {
      await run("INSERT OR IGNORE INTO feature_events(event_id,kind,actor,created_at) VALUES(?1,?2,?3,?4)", id, kind, actor, now);
    },
    async upsertLeaderboard(r) {
      await run(
        "INSERT INTO leaderboard(username,account,day,month,total,correct,updated_at) VALUES(?1,?2,?3,?4,?5,?6,?7) " +
        "ON CONFLICT(username,day) DO UPDATE SET account=excluded.account,month=excluded.month,total=excluded.total,correct=excluded.correct,updated_at=excluded.updated_at " +
        "WHERE excluded.updated_at>leaderboard.updated_at OR (excluded.updated_at=leaderboard.updated_at AND excluded.total>=leaderboard.total)",
        r.username, r.account, r.day, r.month, r.total, r.correct, r.updated_at);
    },
    async listLeaderboard({ from, to, month, limit }) {
      if (month) return all(
        "SELECT username,account,day,month,total,correct,updated_at FROM leaderboard WHERE month=?1 ORDER BY total DESC,correct DESC LIMIT ?2",
        month, limit);
      return all(
        "SELECT username,account,day,month,total,correct,updated_at FROM leaderboard WHERE day>=?1 AND day<=?2 ORDER BY total DESC,correct DESC LIMIT ?3",
        from, to, limit);
    },
    async getFeedback(id) { return first("SELECT client_id FROM feedback WHERE client_id=?1", id); },
    async countRecentFeedback(hash, since) {
      const r = await first("SELECT COUNT(*) AS n FROM feedback WHERE visitor_hash=?1 AND created_at>=?2", hash, since);
      return Number(r && r.n) || 0;
    },
    async insertFeedback(r) {
      const res = await run(
        "INSERT OR IGNORE INTO feedback(client_id,category,content,contact,account,display_name,visitor_hash,platform,app_version,ip,region,status,created_at) " +
        "VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)",
        r.client_id, r.category, r.content, r.contact, r.account, r.display_name, r.visitor_hash,
        r.platform, r.app_version, r.ip, r.region, r.status, r.created_at);
      return !!(res && res.meta && res.meta.changes);
    },
    async listFeedback(limit) {
      return all("SELECT * FROM feedback ORDER BY created_at DESC LIMIT ?1", limit);
    },
    async getUserIp(account) { return first("SELECT * FROM user_ip WHERE account=?1", account); },
    async upsertUserIp(r) {
      await run(
        "INSERT INTO user_ip(account,display_name,ip,region,isp,platform,device,app_version,visitor_hash,visits,first_seen,updated_at) " +
        "VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12) ON CONFLICT(account) DO UPDATE SET " +
        "display_name=excluded.display_name,ip=excluded.ip,region=excluded.region,isp=excluded.isp,platform=excluded.platform," +
        "device=excluded.device,app_version=excluded.app_version,visitor_hash=excluded.visitor_hash,visits=excluded.visits,updated_at=excluded.updated_at",
        r.account, r.display_name, r.ip, r.region, r.isp, r.platform, r.device, r.app_version,
        r.visitor_hash, r.visits, r.first_seen, r.updated_at);
    },
    async getVisitorIp(hash) { return first("SELECT * FROM visitor_ip WHERE visitor_hash=?1", hash); },
    async upsertVisitorIp(r) {
      await run(
        "INSERT INTO visitor_ip(visitor_hash,ip,region,isp,platform,device,app_version,visits,first_seen,updated_at) " +
        "VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10) ON CONFLICT(visitor_hash) DO UPDATE SET " +
        "ip=excluded.ip,region=excluded.region,isp=excluded.isp,platform=excluded.platform,device=excluded.device," +
        "app_version=excluded.app_version,visits=excluded.visits,updated_at=excluded.updated_at",
        r.visitor_hash, r.ip, r.region, r.isp, r.platform, r.device, r.app_version,
        r.visits, r.first_seen, r.updated_at);
    },
    async listUserIp(limit) { return all("SELECT * FROM user_ip ORDER BY updated_at DESC LIMIT ?1", limit); },
    async listVisitorIp(limit) { return all("SELECT * FROM visitor_ip ORDER BY updated_at DESC LIMIT ?1", limit); },
    async reserveDoubao(day, est, limit, cap) {
      // 与现有 /api/grade 共用 ai_usage 同一计数；表不存在时先建（与旧接口一致）
      await run("CREATE TABLE IF NOT EXISTS ai_usage(day TEXT, provider TEXT, calls INTEGER, tokens INTEGER, PRIMARY KEY(day,provider))");
      const r = await first(
        "INSERT INTO ai_usage(day,provider,calls,tokens) SELECT ?1,'doubao',1,?2 WHERE ?2<=?3 " +
        "ON CONFLICT(day,provider) DO UPDATE SET calls=calls+1,tokens=tokens+excluded.tokens " +
        "WHERE ai_usage.tokens+excluded.tokens<=?3 AND ai_usage.calls<?4 RETURNING tokens",
        day, est, limit, cap);
      return !!r;
    },
    async settleDoubao(day, est, actual) {
      if (!actual) return;
      await run("UPDATE ai_usage SET tokens=MAX(0,tokens-?2+?3) WHERE day=?1 AND provider='doubao'", day, est, actual);
    },
    async refundDoubao(day, est) {
      await run("UPDATE ai_usage SET tokens=MAX(0,tokens-?2) WHERE day=?1 AND provider='doubao'", day, est);
    },
    async getGradeCache(id) { return first("SELECT result, username FROM ai_grade_cache WHERE event_id=?1", id); },
    async putGradeCache(id, username, provider, model, result, now) {
      await run(
        "INSERT OR IGNORE INTO ai_grade_cache(event_id,username,provider,model,result,created_at) VALUES(?1,?2,?3,?4,?5,?6)",
        id, username, provider, model, JSON.stringify(result), now);
    },
  };
}

// ===== 功能 B/C 各一份：排行榜 / 反馈 / 统计 / AI 打分代理 =====
// 路由（挂在现有同步入口下，不新建域名）：
// B: /api/sync/features/... C: /api/sync-c/features/...（经现有代理转发到 Neon）
// GET features/health 公开
// GET features/leaderboard?period=day|week|month|avatar&day=&month=&from=&to=&limit=
// 公开查询，rows 形状与 A 的 leaderboard 表一致
// POST features/leaderboard 登录上报 {eventId, rows:[{username,day,total,correct}]}（或单行字段）
// POST features/feedback 游客/登录提交 {eventId|client_id, visitor_id, category, content,...}
// GET features/feedback 管理员列表
// POST features/stats {action:heartbeat|report|guest_report, eventId, visitor_id,...}
// GET|POST features/stats/list 管理员：{rows,guests,feedback,online}（形状同 A 的 ip-stats list）
// POST features/grade {ping,provider} 公开探测；{provider,items,eventId} 需登录打分
// 去重：同一 eventId 在同一台只生效一次；B/C 双写用同一个 eventId，重复返回 duplicate:true 也算成功。
// 身份：影子阶段借 A（Supabase）校验令牌，与 sync push/pull 相同；管理员靠环境变量
// ADMIN_USERNAME_SHA256（管理员账号的 SHA-256 十六进制，不存明文）；环境变量缺失时回退到
// 客户端已公开的 OWNER_HASH 常量（只是用户名哈希，鉴权仍靠登录令牌校验用户名哈希）。
// AI 密钥只读环境变量：豆包 DOUBAO_API_KEY || ARK_API_KEY（Cloudflare 旧 grade.js 同口径，
// Secret 名为 ARK_API_KEY），其余 ZHIPU_API_KEY / BAILU_API_KEY，绝不硬编码、不回显。

const FEATURES = ["leaderboard", "feedback", "stats", "grade"];
const GRADE_MODELS = { zhipu: "glm-4.7-flash", doubao: "doubao-seed-evolving", bailu: "bailu-2.8-nvfp8"};
const BAILU_MODELS = ["bailu-auto", "bailu-2.7-free", "bailu-2.8", "bailu-2.8-free", "bailu-2.8-lite", "bailu-2.8-nvfp8"];
const LB_SEP = "\u0001";
// 客户端 index.html 已公开的 OWNER_HASH（与 ip-stats 同值）；仅 ADMIN_USERNAME_SHA256 缺失时回退。
const OWNER_HASH_FALLBACK = "f0e7f6b2e76198d434f5c2ac242292fdd54c828622070f5346d9d81af1df9305";

const fClean = (v, max) => String(v?? "").replace(/[<>\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, "").trim().slice(0, max);
const fCleanKeepSep = (v, max) => String(v?? "").replace(/[<>\u0000\u0002-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, "").trim().slice(0, max);
const fIso = (ms) => new Date(Number(ms) || 0).toISOString();
const fClampInt = (v, lo, hi) => Math.max(lo, Math.min(hi, Math.floor(Number(v) || 0)));
const fValidDay = (d) => /^\d{4}-\d{2}-\d{2}$/.test(String(d || ""));
function fTodaySH(now) { return new Date((now || Date.now()) + 8 * 3600e3).toISOString().slice(0, 10);}
function fAddDays(day, n) {
const d = new Date(day + "T00:00:00Z"); d.setUTCDate(d.getUTCDate() + n);
return d.toISOString().slice(0, 10);
}
function fWeekRange(day) {
const d = new Date(day + "T00:00:00Z");
const dow = (d.getUTCDay() + 6) % 7; // 周一=0
const mon = fAddDays(day, -dow);
return { from: mon, to: fAddDays(mon, 6)};
}
async function fSha256(t) {
const b = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(String(t)));
return [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");
}
function fReqIp(request, fallback) {
// IP 仅作统计、不作鉴权。cf-connecting-ip 由 Cloudflare 写入、客户端伪造不了，优先取它：
// B 台直连时客户端自带的 x-danzhao-client-ip 因此被忽略。C 台（Neon）无 cf 头，
// 才用自家官网代理（features-c/sync-c）以 cf-connecting-ip 覆写转发的 x-danzhao-client-ip；
// 绕过代理直连 Neon 域名伪造该头也只能污染自己的统计 IP，不影响鉴权与数据归属。
const cands = [
request.headers.get("cf-connecting-ip") || "",
request.headers.get("x-danzhao-client-ip") || "",
(request.headers.get("x-forwarded-for") || "").split(",")[0],
request.headers.get("x-real-ip") || "",
String(fallback?? ""),
];
for (const c of cands) {
const ip = fClean(c, 45);
if (/^[0-9A-Fa-f:.]+$/.test(ip) && ip.length >= 3) return ip;
}
return "";
}
async function fReadJson(request, maxBytes) {
const text = await request.text();
if (text.length > (maxBytes || 65536)) return { error: "too-large", status: 413};
try { return { body: JSON.parse(text || "{}")};}
catch (e) { return { error: "bad-json", status: 400};}
}
function fEventId(body) {
const id = fClean(body && (body.eventId || body.client_id), 128);
return /^[A-Za-z0-9_-]{8,128}$/.test(id)? id: "";
}
async function fRequireAdmin(ctx, request) {
const want = String(ctx.getEnv("ADMIN_USERNAME_SHA256") || "").trim().toLowerCase() || OWNER_HASH_FALLBACK;
const user = await ctx.verifyUser(request);
if (!user) return { error: json({ ok: false, error: "unauthorized"}, 401)};
if ((await fSha256(user.username))!== want)
return { error: json({ ok: false, error: "admin-only"}, 403)};
return { user};
}

// ---------- 排行榜 ----------
async function fLeaderboardGet(ctx, request) {
const q = new URL(request.url).searchParams;
const period = ["day", "week", "month", "avatar", "range"].includes(q.get("period"))? q.get("period"): "day";
const limit = fClampInt(q.get("limit") || 200, 1, 1000);
let from = "", to = "", month = "";
if (period === "avatar") { from = to = "1970-01-01";}
else if (period === "month") { month = /^\d{4}-\d{2}$/.test(q.get("month") || "")? q.get("month"): fTodaySH().slice(0, 7);}
else if (period === "week") { const r = fWeekRange(fValidDay(q.get("day"))? q.get("day"): fTodaySH()); from = r.from; to = r.to;}
else if (period === "range" && fValidDay(q.get("from")) && fValidDay(q.get("to"))) { from = q.get("from"); to = q.get("to");}
else { from = to = fValidDay(q.get("day"))? q.get("day"): fTodaySH();}
const rows = await ctx.db.listLeaderboard({ from, to, month, limit});
return json({
ok: true, server: ctx.server, period,
rows: rows.map((r) => ({
username: r.username, account: r.account, day: r.day, month: r.month,
total: Number(r.total) || 0, correct: Number(r.correct) || 0,
updated_at: fIso(r.updated_at), updated_at_ms: Number(r.updated_at) || 0,
})),
});
}
async function fLeaderboardPost(ctx, request) {
const user = await ctx.verifyUser(request);
if (!user) return json({ ok: false, error: "unauthorized"}, 401);
const { body, error, status} = await fReadJson(request, 262144);
if (error) return json({ ok: false, error}, status);
const eventId = fEventId(body);
if (!eventId) return json({ ok: false, error: "eventId-required"}, 400);
const lbEvKey = user.username + ":" + eventId;
if (await ctx.db.seenEvent(lbEvKey))
return json({ ok: true, server: ctx.server, duplicate: true, applied: 0});
const rawRows = Array.isArray(body.rows)? body.rows.slice(0, 62): [body];
const now = Date.now();
const rows = [];
for (const r of rawRows) {
const username = fCleanKeepSep(r && r.username, 2400);
const day = String((r && r.day) || "");
if (!username ||!fValidDay(day)) return json({ ok: false, error: "bad-row"}, 400);
const parts = username.split(LB_SEP);
const account = parts.length >= 2 && parts[1]? parts[1]: username;
if (account!== user.username) return json({ ok: false, error: "account-mismatch"}, 403);
const total = fClampInt(r.total, 0, 100000);
const correct = Math.min(total, fClampInt(r.correct, 0, 100000));
let updated = Number(r.updated_at_ms) || now;
if (updated > now + 5 * 60 * 1000) updated = now;
rows.push({ username, account, day, month: day.slice(0, 7), total, correct, updated_at: updated});
}
for (const row of rows) await ctx.db.upsertLeaderboard(row);
await ctx.db.recordEvent(lbEvKey, "leaderboard", user.username, now);
return json({ ok: true, server: ctx.server, duplicate: false, applied: rows.length});
}

// ---------- 反馈 ----------
async function fFeedbackPost(ctx, request) {
const { body, error, status} = await fReadJson(request, 65536);
if (error) return json({ ok: false, error}, status);
const clientId = fEventId(body);
if (!clientId) return json({ ok: false, error: "eventId-required"}, 400);
const visitorId = String(body.visitor_id || "").trim();
if (!/^[A-Za-z0-9_-]{16,64}$/.test(visitorId)) return json({ ok: false, error: "bad-visitor"}, 400);
const content = fClean(body.content, 1000);
if (content.length < 2) return json({ ok: false, error: "content-too-short"}, 400);
// 重复先判：断网重试/双写不被限流误伤
if (await ctx.db.getFeedback(clientId))
return json({ ok: true, server: ctx.server, duplicate: true});
const visitorHash = await fSha256(visitorId);
const recent = await ctx.db.countRecentFeedback(visitorHash, Date.now() - 10 * 60 * 1000);
if (recent >= 5) return json({ ok: false, error: "too-frequent"}, 429);
// 登录则记账号（以令牌为准，不信 body.username）；游客不记
const user = request.headers.get("Authorization")? await ctx.verifyUser(request): null;
const inserted = await ctx.db.insertFeedback({
client_id: clientId,
category: ["问题", "建议", "题目错误", "其他"].includes(body.category)? body.category: "问题",
content, contact: fClean(body.contact, 50),
account: user? user.username: "",
display_name: user? (fClean(body.display_name, 40) || user.username): "",
visitor_hash: visitorHash,
platform: body.platform === "app"? "app": "web",
app_version: fClean(body.app_version, 20),
ip: fReqIp(request, body.ip), region: fClean(body.region, 80),
status: "new", created_at: Date.now(),
});
return json({ ok: true, server: ctx.server, duplicate:!inserted});
}
function fFeedbackOut(r) {
return {
client_id: r.client_id, category: r.category, content: r.content, contact: r.contact,
account: r.account, display_name: r.display_name, platform: r.platform,
app_version: r.app_version, ip: r.ip, region: r.region, status: r.status,
created_at: fIso(r.created_at), created_at_ms: Number(r.created_at) || 0,
};
}

// ---------- 统计 ----------
async function fStatsPost(ctx, request) {
const { body, error, status} = await fReadJson(request, 65536);
if (error) return json({ ok: false, error}, status);
const action = ["heartbeat", "report", "guest_report"].includes(body.action)? body.action: "heartbeat";
const eventId = fEventId(body);
if (eventId && (await ctx.db.seenEvent(eventId)))
return json({ ok: true, server: ctx.server, duplicate: true, online: true});
const visitorId = String(body.visitor_id || "").trim();
const visitorHash = /^[A-Za-z0-9_-]{16,64}$/.test(visitorId)? await fSha256(visitorId): "";
const user = request.headers.get("Authorization")? await ctx.verifyUser(request): null;
const ip = fReqIp(request, body.ip);
if (!ip) return json({ ok: false, error: "ip-required"}, 400);
const now = Date.now();
const common = {
ip, region: fClean(body.region, 80), isp: fClean(body.isp, 80),
platform: body.platform === "app"? "app": "web",
device: fClean(body.device, 120), app_version: fClean(body.app_version, 20),
};
const asUser = user && (action === "report" ||!body.username || body.username === user.username);
if (action === "report" &&!user) return json({ ok: false, error: "unauthorized"}, 401);
if (asUser) {
const old = await ctx.db.getUserIp(user.username);
const gap = old? now - Number(old.updated_at): Infinity;
await ctx.db.upsertUserIp({
account: user.username,
display_name: fClean(body.display_name, 40) || (old && old.display_name) || user.username,
...common,
region: common.region || (old && old.region) || "",
isp: common.isp || (old && old.isp) || "",
visitor_hash: visitorHash || (old && old.visitor_hash) || "",
visits: Math.min(1000000, (old? Number(old.visits) || 0: 0) + (gap > 30 * 60 * 1000? 1: 0)),
first_seen: old? Number(old.first_seen): now,
updated_at: now,
});
} else {
if (!visitorHash) return json({ ok: false, error: "bad-visitor"}, 400);
const old = await ctx.db.getVisitorIp(visitorHash);
const gap = old? now - Number(old.updated_at): Infinity;
await ctx.db.upsertVisitorIp({
visitor_hash: visitorHash,...common,
region: common.region || (old && old.region) || "",
isp: common.isp || (old && old.isp) || "",
visits: Math.min(1000000, (old? Number(old.visits) || 0: 0) + (gap > 30 * 60 * 1000? 1: 0)),
first_seen: old? Number(old.first_seen): now,
updated_at: now,
});
}
if (eventId) await ctx.db.recordEvent(eventId, "stats:" + action, user? user.username: visitorHash.slice(0, 16), now);
return json({ ok: true, server: ctx.server, duplicate: false, online: true});
}
async function fStatsList(ctx, request) {
const adm = await fRequireAdmin(ctx, request);
if (adm.error) return adm.error;
const [users, guests, feedback] = await Promise.all([
ctx.db.listUserIp(500), ctx.db.listVisitorIp(500), ctx.db.listFeedback(100),
]);
const cutoff = Date.now() - 2 * 60 * 1000;
const rows = users.map((x) => ({
account: x.account, display_name: x.display_name, ip: x.ip, region: x.region, isp: x.isp,
platform: x.platform, device: x.device, app_version: x.app_version,
visitor_hash: x.visitor_hash, visits: Number(x.visits) || 0,
first_seen: fIso(x.first_seen), updated_at: fIso(x.updated_at),
first_seen_ms: Number(x.first_seen) || 0, updated_at_ms: Number(x.updated_at) || 0,
online: Number(x.updated_at) >= cutoff,
}));
const onlineHashes = new Set(rows.filter((x) => x.online && x.visitor_hash).map((x) => x.visitor_hash));
const guestRows = guests.map((x) => ({
visitor_hash: x.visitor_hash, ip: x.ip, region: x.region, isp: x.isp,
platform: x.platform, device: x.device, app_version: x.app_version,
visits: Number(x.visits) || 0,
first_seen: fIso(x.first_seen), updated_at: fIso(x.updated_at),
first_seen_ms: Number(x.first_seen) || 0, updated_at_ms: Number(x.updated_at) || 0,
online: Number(x.updated_at) >= cutoff &&!onlineHashes.has(x.visitor_hash),
}));
const onlineUsers = rows.filter((x) => x.online).length;
const onlineGuests = guestRows.filter((x) => x.online).length;
return json({
ok: true, server: ctx.server,
feedback: feedback.map(fFeedbackOut), rows, guests: guestRows,
online: { total: onlineUsers + onlineGuests, users: onlineUsers, guests: onlineGuests, window_seconds: 120},
});
}

// ---------- AI 打分代理 ----------
const fClampScore = (v, pts) => {
const n = Number(v);
return isFinite(n)? Math.max(0, Math.min(pts, Math.round(n * 2) / 2)): 0;
};
function fParseAiJson(text) {
const t = String(text || "").trim().replace(/^```(?:json)?\s*/i, "").replace(/\s*```$/, "");
try { return JSON.parse(t);} catch (e) { /* 截取大括号 */}
const a = t.indexOf("{"), b = t.lastIndexOf("}");
if (a >= 0 && b > a) return JSON.parse(t.slice(a, b + 1));
throw new Error("bad ai json");
}
function fBuildPrompt(item) {
const subs = Array.isArray(item && item.subs)? item.subs.slice(0, 8): [];
if (!subs.length) throw new Error("no subs");
const lines = subs.map((s, i) =>
`${i + 1}.(${Number(s.points) || 0}分)${fClean(s.q, 240)}\n参考答案:${fClean(s.reference, 300)}\n` +
`得分点:${(Array.isArray(s.rubric)? s.rubric.slice(0, 6): []).map((x) => fClean(x, 60)).join("；")}\n` +
`学生答案:${fClean(s.answer, 800) || "(没写)"}${s.sketch? "(附草图)": ""}`
).join("\n");
const prompt =
`广西单招综合探究阅卷。严格逐小问只根据学生答案打分，参考答案和得分点是标准答案、不是学生写的，绝不能当成学生答案。学生答案与题目无关、乱写、答非所问、没写，一律0分；只答到部分得分点按比例给分；意思对即给分不要求原文；0.5倍数不超满分。给分前先核对学生原文确实包含该得分点，核对不上不给。\n` +
`题:${fClean(item.title, 100)}\n材料:${fClean(item.material, 900)}\n${lines}\n` +
`只输出JSON:{"subs":[{"score":数字,"comment":"点评≤24字"}]}共${subs.length}项顺序一致。`;
const sketches = subs.map((s) => String(s.sketch || ""))
.filter((x) => x.startsWith("data:image/") && x.length <= 2000000);
return { subs, prompt, sketches};
}
async function fCallAi(ctx, provider, key, model, prompt, sketches) {
const urls = {
zhipu: "https://open.bigmodel.cn/api/paas/v4/chat/completions",
doubao: "https://ark.cn-beijing.volces.com/api/v3/chat/completions",
bailu: "https://bailucode.com/openapi/v1/chat/completions",
};
const withImg = provider!== "doubao" && sketches.length;
const content = withImg
? [{ type: "text", text: prompt},...sketches.slice(0, 3).map((url) => ({ type: "image_url", image_url: { url}}))]
: prompt;
const payload = { model, messages: [{ role: "user", content}], temperature: 0.1, max_tokens: 800};
if (provider === "zhipu") { payload.thinking = { type: "disabled"}; payload.response_format = { type: "json_object"};}
const ctrl = new AbortController();
const timer = setTimeout(() => ctrl.abort(), 60000);
let data;
try {
const r = await ctx.fetchImpl(urls[provider], {
method: "POST", signal: ctrl.signal,
headers: { "Content-Type": "application/json", Authorization: `Bearer ${key}`},
body: JSON.stringify(payload),
});
data = await r.json().catch(() => null);
if (!r.ok) throw new Error(`ai http ${r.status} ${fClean(data && data.error && (data.error.code || data.error.type), 60)}`.trim());
} finally { clearTimeout(timer);}
const text = (data && data.choices && data.choices[0] && data.choices[0].message && data.choices[0].message.content) || "";
if (!text) throw new Error("ai empty");
return { out: fParseAiJson(text), usage: Number(data && data.usage && data.usage.total_tokens) || 0};
}
function fGradeModel(ctx, provider, body) {
if (provider === "zhipu") return GRADE_MODELS.zhipu; // 智谱固定 glm-4.7-flash，不切备用模型
if (provider === "doubao") return fClean(ctx.getEnv("DOUBAO_MODEL"), 80) || GRADE_MODELS.doubao;
return BAILU_MODELS.includes(body && body.model)? body.model: GRADE_MODELS.bailu;
}
async function fGradePost(ctx, request) {
const { body, error, status} = await fReadJson(request, 12 * 1024 * 1024);
if (error) return json({ ok: false, error}, status);
const provider = ["doubao", "zhipu", "bailu"].includes(body.provider)? body.provider: "doubao";
const keyCandidates = provider === "doubao"
? [ctx.getEnv("DOUBAO_API_KEY"), ctx.getEnv("ARK_API_KEY")]
: [ctx.getEnv(provider.toUpperCase() + "_API_KEY")];
const key = String(keyCandidates.find((v) => String(v || "").trim()) || "").trim();
const model = fGradeModel(ctx, provider, body);
if (body.ping)
return json({ ok: true, pong: true, server: ctx.server, provider, model, configured:!!key});
const user = await ctx.verifyUser(request);
if (!user) return json({ ok: false, error: "unauthorized"}, 401);
if (!key) return json({ ok: false, error: "provider-not-configured", configured: false, provider}, 503);
const items = Array.isArray(body.items)? body.items.slice(0, 8): [];
if (!items.length) return json({ ok: false, error: "no-items"}, 400);
const eventId = fEventId(body);
if (eventId) {
const cached = await ctx.db.getGradeCache(eventId);
if (cached && cached.username === user.username) {
const result = typeof cached.result === "string"? JSON.parse(cached.result): cached.result;
return json({...result, server: ctx.server, duplicate: true});
}
}
// 本台内不跨 provider 回退（智谱繁忙也不切备用）；B 失败由客户端按协议切 C/旧线路
const grades = new Array(items.length);
let next = 0;
async function worker() {
while (next < items.length) {
const i = next++;
const { subs, prompt, sketches} = fBuildPrompt(items[i]);
let day = "", est = 0;
if (provider === "doubao") {
day = fTodaySH(); est = 1500;
const limit = fClampInt(ctx.getEnv("DOUBAO_DAILY_TOKEN_LIMIT") || 490000, 0, 10000000);
const cap = fClampInt(ctx.getEnv("DOUBAO_DAILY_CALL_LIMIT") || 1000, 0, 100000);
const ok = await ctx.db.reserveDoubao(day, est, limit, cap);
if (!ok) throw new Error("doubao daily limit");
}
let res;
try {
res = await fCallAi(ctx, provider, key, model, prompt, sketches);
} catch (e) {
if (day) { try { await ctx.db.refundDoubao(day, est);} catch (_) {}}
throw e;
}
if (day) { try { await ctx.db.settleDoubao(day, est, res.usage);} catch (_) {}}
const arr = Array.isArray(res.out && res.out.subs)? res.out.subs: [];
if (arr.length!== subs.length) throw new Error("subs mismatch");
const graded = subs.map((s, j) => ({
score: fClampScore(arr[j] && arr[j].score, Number(s.points) || 0),
comment: fClean(arr[j] && arr[j].comment, 160),
}));
grades[i] = {
score: graded.reduce((a, x) => a + x.score, 0), subs: graded,
provider, model, fallback: false,
};
}
}
try {
await Promise.all([worker(), worker()]);
} catch (e) {
return json({ ok: false, error: "grade-failed", detail: fClean(e && e.message, 160), provider, server: ctx.server}, 502);
}
const result = { ok: true, grades, provider, model, fallback: false, server: ctx.server, duplicate: false};
if (eventId) {
try { await ctx.db.putGradeCache(eventId, user.username, provider, model, result, Date.now());} catch (_) {}
}
return json(result);
}

async function handleFeatures(ctx, request, route) {
try {
if (route === "features/health" && request.method === "GET") {
let db = false;
try { db = await ctx.db.ping();} catch (e) { db = false;}
return json({ ok: true, server: ctx.server, db, features: FEATURES});
}
if (route === "features/leaderboard" && request.method === "GET") return await fLeaderboardGet(ctx, request);
if (route === "features/leaderboard" && request.method === "POST") return await fLeaderboardPost(ctx, request);
if (route === "features/feedback" && request.method === "POST") return await fFeedbackPost(ctx, request);
if (route === "features/feedback" && request.method === "GET") {
const adm = await fRequireAdmin(ctx, request);
if (adm.error) return adm.error;
const rows = await ctx.db.listFeedback(100);
return json({ ok: true, server: ctx.server, feedback: rows.map(fFeedbackOut)});
}
if (route === "features/stats" && request.method === "POST") return await fStatsPost(ctx, request);
if (route === "features/stats/list" && (request.method === "GET" || request.method === "POST"))
return await fStatsList(ctx, request);
if (route === "features/grade" && request.method === "POST") return await fGradePost(ctx, request);
return json({ ok: false, error: "not-found"}, 404);
} catch (e) {
return json({ ok: false, error: "features-failed", detail: fClean(e && e.message, 160), server: ctx.server}, 500);
}
}

export async function onRequest(context) {
  const { request, env, params } = context;
  if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: CORS });
  if (!env.DB) return json({ ok: false, error: "db-not-bound" }, 503);
  const parts = Array.isArray(params.path) ? params.path : [params.path].filter(Boolean);
  return handleFeatures({
    server: "B", db: makeFeaturesDbB(env.DB),
    getEnv: (k) => env[k], fetchImpl: fetch,
    verifyUser: (req) => authenticateB(env, req),
  }, request, "features/" + parts.join("/"));
}
