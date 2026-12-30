// Cloudflare Pages Function: /api/feedback 反馈统一入口（2026-12-18 安全修复）
// 背景：旧客户端把管理员个人邮箱拆分明文写在包里直连第三方发信服务，任何人拆包可得邮箱刷信。
// 新链路：客户端只调本接口 -> ①存后台（转调 Supabase ip-stats feedback_submit，client_id 去重、
// 游客/登录都可，登录时服务端验令牌记账号）②服务端转发邮箱（邮箱只存 Pages Secret
// FEEDBACK_TO_EMAIL，永不下发客户端、永不出现在响应里）。
// POST /api/feedback 提交反馈（仅登录：A 令牌或自有 v1 令牌，匿名/无效 401；
// 带图校验同 B/C：最多3张、单张<=200k字符、总<=550k、jpeg/png/webp，坏图 400；
// 图片存 B 台 D1 feedback 表不再丢弃，D1 限流每 IP 5 次/10 分钟）
// GET /api/feedback 反馈列表（仅管理员：登录令牌 + ADMIN_USERNAME_HASH 哈希比对）
// 环境变量（Pages Secret）：SB_ANON_KEY（已有）、FEEDBACK_TO_EMAIL、ADMIN_USERNAME_HASH（管理员账号
// SHA-256，与 ip-stats 里 OWNER_HASH 同值）、可选 FEEDBACK_EMAIL_PROVIDER=formsubmit|sendm8|webhook、
// FEEDBACK_WEBHOOK_URL（provider=webhook 时）。邮箱未配置时只存后台不发信，响应 email:"skipped"。
// 客户端改造：删掉包内邮箱与直连发信两条通道，改 POST 本接口（见部署说明）；过渡期重复提交
// 靠 client_id 去重，后台只存一份（邮箱可能重复一封，属可接受过渡现象）。

const SUPABASE_URL = "https://koxqndylpugndcpoebgr.supabase.co";
const CORS = {
"Access-Control-Allow-Origin": "*",
"Access-Control-Allow-Methods": "GET, POST, OPTIONS",
"Access-Control-Allow-Headers": "authorization, content-type",
"Access-Control-Max-Age": "86400",
};
const json = (o, s = 200) =>
new Response(JSON.stringify(o), { status: s, headers: { "Content-Type": "application/json",...CORS}});
const clean = (v, max) =>
String(v?? "").replace(/[<>\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, "").trim().slice(0, max);

async function sha256Hex(t) {
const b = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(t));
return [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");
}
function b64urlDecode(str) {
const t = str.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((str.length + 3) % 4);
const bin = atob(t);
const out = new Uint8Array(bin.length);
for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
return out;
}
// 自有 v1 令牌（B/C 登录用户，triOnly 会话只有这把）：与 features 接口同口径验签+版本核对
async function verifyOwnToken(env, token) {
if (!env.TOKEN_SECRET || !env.DB) return null;
const parts = token.split(".");
if (parts.length !== 3) return null;
let payload;
try { payload = JSON.parse(new TextDecoder().decode(b64urlDecode(parts[1]))); } catch { return null; }
const nowMs = Date.now();
if (!payload || typeof payload.sub !== "string" || !payload.sub ||
!Number.isSafeInteger(payload.iat) || !Number.isSafeInteger(payload.exp) ||
payload.iat > nowMs + 60 * 1000 || payload.exp <= nowMs ||
payload.exp - payload.iat > 30 * 24 * 3600 * 1000 ||
!Number.isInteger(payload.ver) || payload.ver < 1 ||
(payload.srv !== "B" && payload.srv !== "C")) return null;
const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(env.TOKEN_SECRET),
{ name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key,
new TextEncoder().encode(parts[0] + "." + parts[1])));
let expect = "";
for (const b of sig) expect += String.fromCharCode(b);
expect = btoa(expect).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
if (expect !== parts[2]) return null;
if (payload.uv) return null; // 未验证账号（抢注/heal建号）不认，与 B/C features 同口径
try {
const row = await env.DB.prepare("SELECT username, version, profile FROM accounts WHERE username=?1")
.bind(payload.sub).first();
if (!row) return null;
let prof = {};
try { prof = typeof row.profile === "string" ? JSON.parse(row.profile || "{}") : (row.profile || {}); } catch {}
const epoch = Number.isInteger(prof._tokenEpoch) ? prof._tokenEpoch : 0;
if (epoch !== payload.epoch) return null; // 改密/退出吊销后旧令牌失效，与 features 同口径
if (prof && prof._unverified) return null;
} catch { return null; }
return { username: payload.sub, token, via: "own" };
}
async function verifyLogin(request, env) {
const token = (request.headers.get("Authorization") || "").replace(/^Bearer\s+/i, "").trim();
if (!token) return null;
if (token.startsWith("v1.")) return verifyOwnToken(env, token);
if (!env.SB_ANON_KEY || token === String(env.SB_ANON_KEY).trim()) return null;
let r;
try {
r = await fetch(SUPABASE_URL + "/auth/v1/user", {
headers: { apikey: env.SB_ANON_KEY, Authorization: "Bearer " + token},
});
} catch { return null;}
if (!r.ok) return null;
const u = await r.json().catch(() => null);
const email = String(u?.email || "");
if (!email.endsWith("@danzhao.local")) return null;
return { username: email.split("@")[0], token, via: "A"};
}
// 限流三维度（2026-12-30）：IP 20 条/10 分钟、账号 5 条/10 分钟（feedback_rate
// 表 ip 列复用存桶键，账号桶加 u: 前缀）；visitor 维度由 features/ip-stats 同表计数。
// 旧版只有 IP 5 条：换 IP 即绕、且学校 NAT 共用 IP 误伤真人。
async function rateLimitBucket(env, bucket, limit) {
if (!env.DB) return true; // 无 DB 时靠 ip-stats 内部限流兜底，不阻断反馈
const win = Math.floor(Date.now() / 600e3); // 10 分钟窗口
await env.DB.prepare("CREATE TABLE IF NOT EXISTS feedback_rate(ip TEXT, win INTEGER, calls INTEGER, PRIMARY KEY(ip,win))").run();
const r = await env.DB.prepare(
"INSERT INTO feedback_rate(ip,win,calls) VALUES(?,?,1) " +
"ON CONFLICT(ip,win) DO UPDATE SET calls=calls+1 WHERE feedback_rate.calls<? RETURNING calls"
).bind(bucket, win, limit).first();
return!!r;
}
// 附图校验与 B/C features 同口径：非法返回 null
function feedbackImages(v) {
if (v == null) return [];
if (!Array.isArray(v) || v.length > 3) return null;
let total = 0; const out = [];
for (const x of v) {
const t = String(x || "");
if (t.length > 200000 || !/^data:image\/(jpeg|png|webp);base64,[A-Za-z0-9+/=]+$/.test(t)) return null;
total += t.length; if (total > 550000) return null; out.push(t);
}
return out;
}
// 转调 ip-stats（A 台后台存储；B 台 D1 同步存一份含图片，任一成功即算送达）
async function callIpStats(env, body, token) {
const headers = { "Content-Type": "application/json", apikey: env.SB_ANON_KEY || ""};
if (token) headers.Authorization = "Bearer " + token;
const r = await fetch(SUPABASE_URL + "/functions/v1/ip-stats", {
method: "POST", headers, body: JSON.stringify(body),
});
const data = await r.json().catch(() => null);
return { status: r.status, data};
}
// 服务端转发邮箱：地址只来自 Secret。失败不影响后台已存记录，响应里只报状态不报地址。
async function forwardEmail(env, item) {
const to = String(env.FEEDBACK_TO_EMAIL || "").trim();
if (!to) return "skipped";
const provider = String(env.FEEDBACK_EMAIL_PROVIDER || "formsubmit").trim();
const subject = `广西单招备考反馈`;
const text = [
`类型：${item.category}`, `内容：${item.content}`,
`联系方式：${item.contact || "未填"}`,
`账号：${item.account || ""}`, `平台：${item.platform}`,
`附图：${item.images && item.images.length ? item.images.length + "张（见后台）" : "无"}`,
`版本：${item.app_version || ""}`, `地区：${item.region || ""}`,
`反馈编号：${item.client_id}`,
].join("\n");
try {
let r;
if (provider === "webhook") {
if (!env.FEEDBACK_WEBHOOK_URL) return "skipped";
r = await fetch(env.FEEDBACK_WEBHOOK_URL, {
method: "POST", headers: { "Content-Type": "application/json"},
body: JSON.stringify({ to, subject, text}),
});
} else if (provider === "sendm8") {
r = await fetch("https://api.sendm8.com/v1/send/" + encodeURIComponent(to), {
method: "POST", headers: { "Content-Type": "application/json"},
body: JSON.stringify({ subject, text}),
});
} else {
// FormSubmit ajax 接口（与旧客户端通道相同，但地址不再进客户端）
r = await fetch("https://formsubmit.co/ajax/" + encodeURIComponent(to), {
method: "POST",
headers: { "Content-Type": "application/json", Accept: "application/json"},
body: JSON.stringify({ _subject: subject, _template: "table", _captcha: "false", message: text}),
});
}
return r.ok? "sent": "failed";
} catch { return "failed";}
}

export async function onRequest(context) {
const { request, env} = context;
if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: CORS});
try {
if (request.method === "GET") {
// 反馈列表：仅管理员。普通登录用户/匿名一律 403，不泄露任何反馈内容。
const user = await verifyLogin(request, env);
if (!user) return json({ error: "unauthorized"}, 401);
const adminHash = String(env.ADMIN_USERNAME_HASH || "").trim().toLowerCase();
if (!adminHash || (await sha256Hex(user.username))!== adminHash)
return json({ error: "只有管理员能看"}, 403);
if (user.via === "A") {
const { status, data} = await callIpStats(env, { action: "list", username: user.username}, user.token);
if (status === 200) return json({ ok: true, feedback: data?.feedback || []});
}
// 自有令牌管理员或 A 读取失败：读 B 台 D1 反馈表（含图片）
try {
const rows = await env.DB.prepare(
"SELECT client_id,category,content,images,contact,account,display_name,platform,app_version,region,status,created_at FROM feedback ORDER BY created_at DESC LIMIT 100").all();
return json({ ok: true, feedback: (rows.results || []).map((r) => ({...r,
images: (() => { try { const a = JSON.parse(r.images || "[]"); return Array.isArray(a) ? a.slice(0, 3) : []; } catch { return []; } })(),
created_at: new Date(Number(r.created_at) || 0).toISOString()}))});
} catch { return json({ error: "读取失败"}, 502); }
}
if (request.method!== "POST") return json({ error: "method not allowed"}, 405);
// 反馈仅登录：先鉴权，匿名/无效令牌一律 401，不落库不发信
const user = await verifyLogin(request, env);
if (!user) return json({ ok: false, error: "unauthorized", reason: "login-required"}, 401);
const ip = request.headers.get("cf-connecting-ip") || "unknown";
const body = await request.json().catch(() => null);
if (!body) return json({ error: "bad json"}, 400);
const item = {
client_id: clean(body.client_id, 64),
visitor_id: clean(body.visitor_id, 64),
category: ["问题", "建议", "题目错误", "其他"].includes(body.category)? body.category: "问题",
content: clean(body.content, 1000),
contact: clean(body.contact, 50),
platform: body.platform === "app"? "app": "web",
app_version: clean(body.app_version, 20),
region: clean(body.region, 80),
display_name: clean(body.display_name, 40),
};
if (!/^[A-Za-z0-9_-]{8,64}$/.test(item.client_id)) return json({ error: "反馈编号不对"}, 400);
if (!/^[A-Za-z0-9_-]{16,64}$/.test(item.visitor_id)) return json({ error: "游客标识不对"}, 400);
if (item.content.length < 2) return json({ error: "请先写一下问题"}, 400);
const images = feedbackImages(body.images);
if (images === null) return json({ ok: false, error: "bad-images"}, 400);
// 重复先判（断网重试不占限流），再按 IP+账号限流
if (env.DB) {
try {
const dupRow = await env.DB.prepare("SELECT client_id FROM feedback WHERE client_id=?")
.bind(item.client_id).first();
if (dupRow) return json({ ok: true, duplicate: true, email: "duplicate"});
} catch {}
}
if (!(await rateLimitBucket(env, "ip:" + ip, 20)) ||
    !(await rateLimitBucket(env, "u:" + user.username, 5)))
return json({ error: "提交太频繁了，请等一会儿再试"}, 429);
// B 台 D1 存一份（含图片，与 B/C 双写同表同 client_id 去重）
let duplicate = false, stored = false;
if (env.DB) {
try {
try { await env.DB.prepare("ALTER TABLE feedback ADD COLUMN images TEXT NOT NULL DEFAULT ''").run(); } catch {}
const visitorHash = await sha256Hex(item.visitor_id);
const res = await env.DB.prepare(
"INSERT OR IGNORE INTO feedback(client_id,category,content,images,contact,account,display_name,visitor_hash,platform,app_version,ip,region,status,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
.bind(item.client_id, item.category, item.content, JSON.stringify(images), item.contact,
user.username, item.display_name || user.username, visitorHash, item.platform,
item.app_version, ip, item.region, "new", Date.now()).run();
stored = true;
duplicate = !(res && res.meta && res.meta.changes > 0);
} catch { stored = false; }
}
// A 台 ip-stats 存一份（仅 A 令牌能验真；自有令牌用户靠 D1+B/C，不阻塞）
let aDuplicate = false, aStored = false;
if (user.via === "A") {
const { status, data} = await callIpStats(env, {
action: "feedback_submit",...item, username: user.username,
}, user.token).catch(() => ({ status: 0, data: null }));
if (status === 429 && !stored) return json({ error: "提交太频繁了，请等一会儿再试"}, 429);
aStored = status === 200;
aDuplicate = !!data?.duplicate;
}
if (!stored && !aStored) return json({ error: "提交失败"}, 502);
const isDup = duplicate && (user.via !== "A" || aDuplicate);
const email = isDup? "duplicate": await forwardEmail(env, {...item, images, account: user.username});
return json({ ok: true, duplicate: isDup, email});
} catch {
return json({ error: "服务器错误"}, 500);
}
}
