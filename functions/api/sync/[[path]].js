
const SUPABASE = "https://koxqndylpugndcpoebgr.supabase.co";
const MAX_PUSH_BYTES = 2 * 1024 * 1024;
const MAX_ADMIN_BYTES = 8 * 1024 * 1024; // 互备批量导入（多账号/多快照）
const MAX_AUTH_BYTES = 64 * 1024;
const MAX_PROFILE_BYTES = 16 * 1024;
const PBKDF2_ITERATIONS = 100000; // Cloudflare WebCrypto 上限即 100000，三台统一此值
const TOKEN_TTL_MS = 30 * 24 * 3600 * 1000;
const RESERVED = ["__proto__", "__guest__", "constructor", "prototype", "tostring", "valueof", "admin", "system"];

const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Authorization, Content-Type, X-Replicate-Secret",
  "Access-Control-Max-Age": "86400",
};

function json(obj, status) {
  return new Response(JSON.stringify(obj), {
    status: status || 200,
    headers: { "Content-Type": "application/json", ...CORS },
  });
}

// ---------- 编码 / 哈希工具（WebCrypto，Cloudflare / Neon / Node 均可用） ----------
const enc = new TextEncoder();
const dec = new TextDecoder();

function b64encode(bytes) {
  let s = "";
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s);
}
function b64decode(str) {
  const s = atob(str);
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}
function b64urlEncode(bytes) {
  return b64encode(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function b64urlDecode(str) {
  let s = String(str).replace(/-/g, "+").replace(/_/g, "/");
  while (s.length % 4) s += "=";
  return b64decode(s);
}
function hexEncode(bytes) {
  let s = "";
  for (let i = 0; i < bytes.length; i++) s += bytes[i].toString(16).padStart(2, "0");
  return s;
}
function timingSafeEqual(a, b) {
  const x = enc.encode(String(a)), y = enc.encode(String(b));
  let diff = x.length ^ y.length;
  const n = Math.max(x.length, y.length);
  for (let i = 0; i < n; i++) diff |= (x[i % x.length] || 0) ^ (y[i % y.length] || 0);
  return diff === 0;
}
async function sha256Hex(text) {
  const buf = await crypto.subtle.digest("SHA-256", enc.encode(text));
  return hexEncode(new Uint8Array(buf));
}
async function hmacHex(keyText, msgText) {
  const key = await crypto.subtle.importKey("raw", enc.encode(keyText), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(msgText));
  return hexEncode(new Uint8Array(sig));
}
async function pbkdf2Hash(password, saltB64, iterations) {
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt: b64decode(saltB64), iterations: iterations },
    key, 256);
  return "pbkdf2-sha256:" + iterations + ":" + b64encode(new Uint8Array(bits));
}
function parseHash(hash) {
  const m = /^pbkdf2-sha256:(\d+):([A-Za-z0-9+/=]+)$/.exec(String(hash || ""));
  if (!m) return null;
  const iterations = Number(m[1]);
  let raw;
  try { raw = b64decode(m[2]); } catch (e) { return null; }
  if (iterations < 10000 || iterations > PBKDF2_ITERATIONS || raw.length !== 32) return null;
  return { iterations: iterations };
}
function validSalt(salt) {
  if (typeof salt !== "string" || salt.length > 64) return false;
  try { const b = b64decode(salt); return b.length >= 12 && b.length <= 32; } catch (e) { return false; }
}
async function verifyPassword(password, account) {
  const p = parseHash(account.hash);
  if (!p || !validSalt(account.salt)) return false;
  const got = await pbkdf2Hash(password, account.salt, p.iterations);
  return timingSafeEqual(got, account.hash);
}
async function newCredential(password) {
  const salt = b64encode(crypto.getRandomValues(new Uint8Array(16)));
  return { salt: salt, hash: await pbkdf2Hash(password, salt, PBKDF2_ITERATIONS) };
}
function canonical(obj) {
  if (obj === null || typeof obj !== "object") return JSON.stringify(obj);
  if (Array.isArray(obj)) return "[" + obj.map(canonical).join(",") + "]";
  return "{" + Object.keys(obj).sort().map(function (k) {
    return JSON.stringify(k) + ":" + canonical(obj[k]);
  }).join(",") + "}";
}
async function accountHash(rec) {
  return sha256Hex(rec.salt + ":" + rec.hash + ":" + rec.version + ":" + canonical(rec.profile || {}));
}

// ---------- 校验 ----------
function normUsername(u) {
  const s = String(u || "").trim().toLowerCase();
  if (!/^[a-z0-9_]{2,16}$/.test(s) || RESERVED.indexOf(s) >= 0) return null;
  return s;
}
function validPassword(p) { return typeof p === "string" && p.length >= 6 && p.length <= 128; }
function cleanProfile(profile) {
  if (profile === undefined || profile === null) return {};
  if (typeof profile !== "object" || Array.isArray(profile)) return null;
  const copy = {};
  for (const k of Object.keys(profile)) {
    if (["password", "token", "secret", "salt", "hash", "_tokenepoch", "_unverified", "_auth"].indexOf(k.toLowerCase()) >= 0) continue;
    copy[k] = profile[k];
  }
  if (JSON.stringify(copy).length > MAX_PROFILE_BYTES) return null;
  return copy;
}
function clampTs(ts) {
  const now = Date.now();
  const n = Number(ts);
  if (!n || n < 0) return now;
  return Math.min(n, now + 5 * 60 * 1000); // 防时钟跑偏把未来版本顶死
}
function validVersion(v, fallback) {
  const n = Number(v);
  // 上限收紧到 100 万：version 每改一次资料/密码 +1，正常用一辈子到不了；
  // 旧上限 10 亿让抢注号能把 version 顶到天文数字，互备传播后主人改密永远 version-conflict。
  if (!Number.isInteger(n) || n < 1 || n > 1000000) return fallback;
  return n;
}
// 快照 rev 防投毒口径：rev 每同步变更 +1。极大 rev 毒快照会让主人正常 rev 永远
// stale/conflict、进度被毒数据顶死，互备还会按 rev 大者胜把毒传播三台。
const MAX_REV = 10000000;        // 已验证账号 rev 硬上限
const MAX_REV_UNVERIFIED = 100000; // 未验证（抢注/旧客户端 heal）首推 rev 上限
const MAX_REV_JUMP = 1000000;    // 单次推送 rev 相对本台已有快照的最大跳变

// ---------- 自有令牌（HMAC-SHA256）----------
// 格式 v1.<base64url(payload)>.<base64url(sig)>，payload={sub,iat,exp,ver,epoch,srv}
// B/C 配同一把 TOKEN_SECRET 时令牌互通。epoch 存 profile._tokenEpoch，只在改密时 +1：
// 改密后旧令牌失效，普通 profile 更新不误杀令牌；某台还没补写到改密时旧令牌在该台仍有效
// （最终一致的固有窗口，两确认保证至少两台已撤销）。
// 没配 TOKEN_SECRET 时降级：密码校验照常，但不发令牌（token:null），push/pull 只认 A 令牌。
// 绝不使用写死的兜底密钥。
function epochOf(account) {
  const e = account && account.profile ? Number(account.profile._tokenEpoch) : 0;
  return Number.isInteger(e) && e >= 0 ? e : 0;
}
async function issueToken(ctx, account) {
  const secret = ctx.env("TOKEN_SECRET");
  if (!secret) return { token: null, tokenMode: "none-no-secret", expires_at: null };
  const now = Date.now();
  const payload = { sub: account.username, iat: now, exp: now + TOKEN_TTL_MS, ver: account.version,
                    epoch: epochOf(account), srv: ctx.server };
  // 未验证账号（无 A 令牌抢注/旧客户端 heal 建号）：令牌带 uv 标记，features 侧拒绝冒充类写操作，
  // 客户端收到 401 会退 A 令牌重试（triCallAuth），正常用户不受影响。
  if (account.profile && account.profile._unverified) payload.uv = 1;
  const body = "v1." + b64urlEncode(enc.encode(JSON.stringify(payload)));
  const key = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(body));
  return { token: body + "." + b64urlEncode(new Uint8Array(sig)), tokenMode: "hmac", expires_at: payload.exp };
}
async function verifyOwnToken(ctx, token) {
  const secret = ctx.env("TOKEN_SECRET");
  if (!secret || !token.startsWith("v1.")) return null;
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  const body = parts[0] + "." + parts[1];
  let payload;
  try { payload = JSON.parse(dec.decode(b64urlDecode(parts[1]))); } catch (e) { return null; }
  const now = Date.now();
  if (!payload || normUsername(payload.sub) !== payload.sub ||
      !Number.isSafeInteger(payload.iat) || !Number.isSafeInteger(payload.exp) ||
      payload.iat > now + 60 * 1000 || payload.iat < now - TOKEN_TTL_MS - 60 * 1000 ||
      payload.exp <= now || payload.exp <= payload.iat || payload.exp - payload.iat > TOKEN_TTL_MS ||
      !Number.isInteger(payload.ver) || payload.ver < 1 ||
      !Number.isInteger(payload.epoch) || payload.epoch < 0 ||
      (payload.srv !== "B" && payload.srv !== "C")) return null;
  const key = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(body));
  if (!timingSafeEqual(b64urlEncode(new Uint8Array(sig)), parts[2])) return null;
  const account = await ctx.store.getAccount(payload.sub);
  if (!account) return null; // 本台还没复制到该账号：客户端应先登录/补写本台
  if (epochOf(account) !== payload.epoch) return null; // 已改密/退出吊销，旧令牌作废
  return { username: account.username, via: "own", version: account.version,
           unverified: !!(account.profile && account.profile._unverified) };
}
// 向 A（Supabase）校验现有登录令牌，影子阶段兼容路径保留。
async function verifyAToken(ctx, auth) {
  const anon = ctx.env("SB_ANON_KEY");
  if (!anon) return null;
  let r;
  try {
    r = await fetch(SUPABASE + "/auth/v1/user", { headers: { apikey: anon, Authorization: auth } });
  } catch (e) { return null; }
  if (!r.ok) return null;
  const u = await r.json().catch(function () { return null; });
  const email = u && u.email ? String(u.email) : "";
  const username = normUsername(email.split("@")[0]);
  return username ? { username: username, via: "A" } : null;
}
// 用 A（Supabase Auth）校验账号密码：密保重置只改 A 时，B/C 登录凭新密码自愈更新本台凭据；
// B/C 缺号时凭 A 密码服务端建号。只回布尔，A 会话令牌绝不回客户端、不落库。
async function verifyAPassword(ctx, username, password) {
  const anon = ctx.env("SB_ANON_KEY");
  if (!anon) return false;
  let r;
  try {
    r = await fetch(SUPABASE + "/auth/v1/token?grant_type=password", {
      method: "POST",
      headers: { apikey: anon, "Content-Type": "application/json" },
      body: JSON.stringify({ email: username + "@danzhao.local", password: password }),
    });
  } catch (e) { return false; }
  if (!r.ok) return false;
  const d = await r.json().catch(function () { return null; });
  return !!(d && d.access_token && d.user &&
            String(d.user.email || "").toLowerCase() === username + "@danzhao.local");
}
// 请求 IP（限流维度，防攻击者锁主人）：Cloudflare 直连取 cf-connecting-ip（伪造不了）；
// C 经官网代理转发 x-danzhao-client-ip（代理以 cf-connecting-ip 覆写）；直连 Neon 伪造该头
// 只能换自己的限流桶，账号维度全局上限兜底。
function reqIp(request) {
  const cands = [request.headers.get("cf-connecting-ip") || "",
                 request.headers.get("x-danzhao-client-ip") || "",
                 (request.headers.get("x-forwarded-for") || "").split(",")[0] || "",
                 request.headers.get("x-real-ip") || ""];
  for (const c of cands) {
    const ip = String(c).trim().slice(0, 45);
    if (/^[0-9A-Fa-f:.]+$/.test(ip) && ip.length >= 3) return ip;
  }
  return "";
}
async function ipKey(request) {
  const ip = reqIp(request);
  if (!ip) return "noip";
  return (await sha256Hex("dz-ip:" + ip)).slice(0, 16);
}
async function authenticate(ctx, request) {
  const auth = request.headers.get("Authorization") || "";
  if (!auth.startsWith("Bearer ")) return null;
  const token = auth.slice(7).trim();
  if (token.startsWith("v1.")) return verifyOwnToken(ctx, token);
  return verifyAToken(ctx, auth);
}

// ---------- 登录失败限速（持久库原子计数；测试注入层才回退内存计数）----------
// 部署顺序：必须先在 B/C 各自数据库执行 migration 建 auth_failures 表，再部署本函数，
// 否则登录/改密会因缺表报错。B/C 计数互相独立，不共享。
const failMap = new Map();
async function rateLimited(ctx, username, limit) {
  if (ctx.store.rateLimited) return ctx.store.rateLimited(username, limit || 10);
  const rec = failMap.get(username);
  if (!rec) return 0;
  if (Date.now() - rec.first > 10 * 60 * 1000) { failMap.delete(username); return 0; }
  return rec.count >= (limit || 10) ? Math.ceil((rec.first + 10 * 60 * 1000 - Date.now()) / 1000) : 0;
}
async function noteFail(ctx, username) {
  if (ctx.store.noteAuthFailure) return ctx.store.noteAuthFailure(username);
  const now = Date.now();
  const rec = failMap.get(username);
  if (!rec || now - rec.first > 10 * 60 * 1000) failMap.set(username, { count: 1, first: now });
  else rec.count++;
  if (failMap.size > 5000) failMap.clear();
}
async function noteOk(ctx, username) {
  if (ctx.store.clearAuthFailures) return ctx.store.clearAuthFailures(username);
  failMap.delete(username);
}

async function readJson(request, maxBytes) {
  const text = await request.text();
  if (text.length > maxBytes) return { error: "too-large", status: 413 };
  try { return { body: JSON.parse(text) }; } catch (e) { return { error: "bad-json", status: 400 }; }
}
function ackOf(ctx, eventId, hash, ts, extra) {
  return Object.assign({ server: ctx.server, eventId: eventId || null, hash: hash, ts: ts }, extra || {});
}
async function accountAck(ctx, rec, eventId, extra) {
  return ackOf(ctx, eventId, await accountHash(rec), rec.updated_at,
    Object.assign({ version: rec.version }, extra || {}));
}
function publicAccount(ctx, rec) {
  return { server: ctx.server, username: rec.username, profile: rec.profile || {},
           version: rec.version, updated_at: rec.updated_at };
}

// 从请求体取凭据：明文模式 {password}（服务端算哈希）或哈希模式 {salt,hash}
// （客户端算好同一份记录三写 A/B/C，明文不进 B/C；补写队列只存盐/哈希）。
async function credentialFrom(body, passwordField, saltField, hashField) {
  if (body[saltField] !== undefined || body[hashField] !== undefined) {
    if (!validSalt(body[saltField]) || !parseHash(body[hashField])) return null;
    return { salt: body[saltField], hash: body[hashField], mode: "hash" };
  }
  if (!validPassword(body[passwordField])) return null;
  const c = await newCredential(body[passwordField]);
  return { salt: c.salt, hash: c.hash, mode: "password" };
}

async function handleRegister(ctx, request) {
  const r = await readJson(request, MAX_AUTH_BYTES);
  if (r.error) return json({ ok: false, error: r.error }, r.status);
  const body = r.body || {};
  const username = normUsername(body.username);
  if (!username) return json({ ok: false, error: "bad-username" }, 400);
  const profile = cleanProfile(body.profile);
  if (profile === null) return json({ ok: false, error: "bad-profile" }, 400);
  const cred = await credentialFrom(body, "password", "salt", "hash");
  if (!cred) return json({ ok: false, error: "bad-credential" }, 400);
  const version = validVersion(body.version, 1);
  const ts = clampTs(body.ts);
  // 注册双路兼容（2026-12-29 安全修复）：
  // 新客户端带 A 令牌且用户名一致 -> 已验证建号/接管；旧客户端 heal 不带令牌 ->
  // 照常建号但标 _unverified（features 冒充类写操作拒绝其自有令牌、退 A 令牌），
  // 日后带 A 令牌 register 可接管并转已验证，抢注者拿不到完整权限也堵不住主人。
  let aVerified = false;
  const authHdr = request.headers.get("Authorization") || "";
  if (authHdr.startsWith("Bearer ") && !authHdr.slice(7).trim().startsWith("v1.")) {
    const aUser = await verifyAToken(ctx, authHdr);
    if (aUser && aUser.username !== username)
      return json({ ok: false, error: "username-mismatch" }, 403);
    aVerified = !!(aUser && aUser.username === username);
    // A 令牌无效/过期不硬拒：按未验证路走，响应 verified:false 提示客户端刷新令牌后重 heal。
  }
  profile._tokenEpoch = 0;
  if (aVerified) profile._auth = "a"; else profile._unverified = 1;
  // 未验证建号 version 钳到 1000 内：抢注号把 version 顶高会经互备传播，
  // 主人接管/改密被迫从极大 version 起步。已验证 heal 带真实 version 不受影响，
  // 未验证旧客户端 version 本就个位数，钳制无感。
  const rec = { username: username, salt: cred.salt, hash: cred.hash, profile: profile, updated_at: ts,
                version: aVerified ? version : Math.min(version, 1000) };

  let existing = await ctx.store.getAccount(username);
  if (!existing) {
    // 新建号按 IP 限流，防批量抢注（同校 NAT 共用 IP，上限放宽到 60/10 分钟）
    const regKey = "reg|" + (await ipKey(request));
    const regWait = await rateLimited(ctx, regKey, 60);
    if (regWait) return json({ ok: false, error: "rate-limited", retryAfter: regWait }, 429);
    const inserted = await ctx.store.insertAccount(rec);
    if (inserted) {
      await noteFail(ctx, regKey); // 复用计数表记一次建号
      const t = await issueToken(ctx, rec);
      return json(Object.assign({ ok: true, created: true, verified: aVerified }, publicAccount(ctx, rec), t,
        { ack: await accountAck(ctx, rec, body.eventId, { applied: true, deduped: false }) }), 201);
    }
    existing = await ctx.store.getAccount(username); // 并发注册竞态，重读后走已存在分支
    if (!existing) return json({ ok: false, error: "internal" }, 500);
  }
  // 已存在：凭据相同视为三写重试/补写，幂等成功（等同登录校验，不额外泄露）；
  // 凭据不同才是真冲突。绝不覆盖已有凭据（覆盖走 replicate 密钥或 change-password）。
  const same = (cred.mode === "hash" && cred.salt === existing.salt && cred.hash === existing.hash) ||
    (cred.mode === "password" && await verifyPassword(body.password, existing));
  if (!same) {
    // A 令牌已证明账号归属（密保重置后新凭据 heal / 抢注接管）：覆盖凭据、epoch+1 吊销旧令牌。
    // 无 A 证明绝不覆盖，仍 409。
    if (!aVerified)
      return json({ ok: false, error: "username-taken", version: existing.version, updated_at: existing.updated_at }, 409);
    const takeProfile = body.profile !== undefined ? profile : Object.assign({}, existing.profile);
    delete takeProfile._unverified;
    takeProfile._auth = "a";
    takeProfile._tokenEpoch = epochOf(existing) + 1;
    const takeRec = { username: username, salt: cred.salt, hash: cred.hash, profile: takeProfile,
                      updated_at: ts, version: Math.max(version, existing.version + 1) };
    if (!(await ctx.store.updateAccount(takeRec))) {
      const now = await ctx.store.getAccount(username);
      return json({ ok: false, error: "version-conflict",
                    version: now ? now.version : existing.version,
                    updated_at: now ? now.updated_at : existing.updated_at }, 409);
    }
    const tt = await issueToken(ctx, takeRec);
    return json(Object.assign({ ok: true, created: false, existed: true, takeover: true, verified: true },
      publicAccount(ctx, takeRec), tt,
      { ack: await accountAck(ctx, takeRec, body.eventId, { applied: true, deduped: false }) }));
  }
  let cur = existing;
  const wasUnverified = !!(existing.profile && existing.profile._unverified);
  if (version > existing.version || (aVerified && wasUnverified)) { // 补写新 profile，或 A 证明后转已验证
    const nextProfile = body.profile !== undefined ? profile : Object.assign({}, existing.profile);
    nextProfile._tokenEpoch = epochOf(existing);
    if (aVerified) { delete nextProfile._unverified; nextProfile._auth = "a"; }
    else if (wasUnverified) nextProfile._unverified = 1;
    else if (existing.profile && existing.profile._auth) nextProfile._auth = existing.profile._auth;
    const upd = { username: username, salt: existing.salt, hash: existing.hash,
                  profile: nextProfile,
                  updated_at: ts,
                  // version 跳变钳制：同凭据补写正常只 +1，跳变过大按 existing+1000 封顶防顶版投毒
                  version: Math.min(Math.max(version, existing.version + (aVerified && wasUnverified ? 1 : 0)),
                                    existing.version + 1000) };
    if (upd.version > existing.version && await ctx.store.updateAccount(upd)) cur = upd;
    else if (upd.version > existing.version) cur = (await ctx.store.getAccount(username)) || existing;
  }
  const t = await issueToken(ctx, cur);
  return json(Object.assign({ ok: true, created: false, existed: true, deduped: true,
                              verified: !(cur.profile && cur.profile._unverified) },
    publicAccount(ctx, cur), t,
    { ack: await accountAck(ctx, cur, body.eventId, { applied: true, deduped: true }) }));
}

async function handleLogin(ctx, request) {
  const r = await readJson(request, MAX_AUTH_BYTES);
  if (r.error) return json({ ok: false, error: r.error }, r.status);
  const body = r.body || {};
  const username = normUsername(body.username);
  if (!username || !validPassword(body.password)) return json({ ok: false, error: "invalid-credentials" }, 401);
  // 限流双维度：账号+IP 10 次/10 分钟（攻击者锁不住主人换 IP/自家 IP 登录），
  // 账号全局 100 次/10 分钟兜底分布式爆破。
  const failKey = username + "|" + (await ipKey(request));
  const wait = Math.max(await rateLimited(ctx, failKey, 10), await rateLimited(ctx, username, 100));
  if (wait) return json({ ok: false, error: "rate-limited", retryAfter: wait }, 429);
  const account = await ctx.store.getAccount(username);
  if (account && await verifyPassword(body.password, account)) {
    await noteOk(ctx, failKey);
    await noteOk(ctx, username);
    const t = await issueToken(ctx, account);
    return json(Object.assign({ ok: true, verified: !(account.profile && account.profile._unverified) },
      publicAccount(ctx, account), t));
  }
  // 本台密码不对/缺号：凭 A 密码自愈（密保重置只改了 A、或账号只在 A 注册）。
  // A 校验通过才更新本台凭据并 epoch+1 吊销旧令牌，旧密码在 B/C 随即失效。
  if (await verifyAPassword(ctx, username, body.password)) {
    const cred = await newCredential(body.password);
    if (!account) {
      const rec = { username: username, salt: cred.salt, hash: cred.hash,
                    profile: { _tokenEpoch: 0, _auth: "a" }, updated_at: Date.now(), version: 1 };
      if (await ctx.store.insertAccount(rec)) {
        await noteOk(ctx, failKey); await noteOk(ctx, username);
        const t = await issueToken(ctx, rec);
        return json(Object.assign({ ok: true, created: true, healedFromA: true, verified: true },
          publicAccount(ctx, rec), t), 201);
      }
      // 并发建号竞态：重读后按已有账号走更新路
      const raced = await ctx.store.getAccount(username);
      if (raced && await verifyPassword(body.password, raced)) {
        const t = await issueToken(ctx, raced);
        return json(Object.assign({ ok: true, healedFromA: true }, publicAccount(ctx, raced), t));
      }
    } else {
      const profile = Object.assign({}, account.profile || {});
      delete profile._unverified;
      profile._auth = "a";
      profile._tokenEpoch = epochOf(account) + 1;
      const rec = { username: username, salt: cred.salt, hash: cred.hash, profile: profile,
                    updated_at: Date.now(), version: account.version + 1 };
      if (await ctx.store.updateAccount(rec)) {
        await noteOk(ctx, failKey); await noteOk(ctx, username);
        const t = await issueToken(ctx, rec);
        return json(Object.assign({ ok: true, healedFromA: true, verified: true },
          publicAccount(ctx, rec), t));
      }
    }
  }
  if (!account) await pbkdf2Hash(body.password, b64encode(new Uint8Array(16)), PBKDF2_ITERATIONS); // 抹平时序
  await noteFail(ctx, failKey);
  await noteFail(ctx, username);
  return json({ ok: false, error: "invalid-credentials" }, 401);
}

// 取盐：客户端算哈希三写/改密 proof 前用。未知账号返回确定性假盐，避免枚举。
async function handleSalt(ctx, request) {
  const r = await readJson(request, MAX_AUTH_BYTES);
  if (r.error) return json({ ok: false, error: r.error }, r.status);
  const username = normUsername((r.body || {}).username);
  if (!username) return json({ ok: false, error: "bad-username" }, 400);
  const account = await ctx.store.getAccount(username);
  if (account) {
    const p = parseHash(account.hash);
    return json({ ok: true, server: ctx.server, salt: account.salt, iterations: p ? p.iterations : PBKDF2_ITERATIONS });
  }
  const digest = await crypto.subtle.digest("SHA-256", enc.encode("danzhao-fake-salt:" + username));
  return json({ ok: true, server: ctx.server,
                salt: b64encode(new Uint8Array(digest).slice(0, 16)), iterations: PBKDF2_ITERATIONS });
}

async function handleChangePassword(ctx, request) {
  const r = await readJson(request, MAX_AUTH_BYTES);
  if (r.error) return json({ ok: false, error: r.error }, r.status);
  const body = r.body || {};
  const username = normUsername(body.username);
  if (!username) return json({ ok: false, error: "bad-username" }, 400);
  const failKey = username + "|" + (await ipKey(request));
  const wait = Math.max(await rateLimited(ctx, failKey, 10), await rateLimited(ctx, username, 100));
  if (wait) return json({ ok: false, error: "rate-limited", retryAfter: wait }, 429);
  const cur = await ctx.store.getAccount(username);
  if (!cur) { await noteFail(ctx, failKey); await noteFail(ctx, username);
    return json({ ok: false, error: "invalid-credentials" }, 401); }
  const cred = await credentialFrom(body, "newPassword", "newSalt", "newHash");
  if (!cred) return json({ ok: false, error: "bad-credential" }, 400);
  const version = validVersion(body.version, cur.version + 1);
  // 补写重试：新凭据已是当前凭据且版本不旧 -> 幂等成功
  if (cred.mode === "hash" && cred.salt === cur.salt && cred.hash === cur.hash && version >= cur.version) {
    const t = await issueToken(ctx, cur);
    return json(Object.assign({ ok: true, deduped: true }, publicAccount(ctx, cur), t,
      { ack: await accountAck(ctx, cur, body.eventId, { applied: true, deduped: true }) }));
  }
  // 验旧凭据：明文 oldPassword，或 proof=HMAC(旧hash, "change-password:用户:eventId:version:新hash")
  // proof 模式让补写队列不存明文、且绑定单个事件不可改用。
  let oldOk = false;
  if (typeof body.oldPassword === "string") oldOk = await verifyPassword(body.oldPassword, cur);
  else if (typeof body.proof === "string" && body.eventId && cred.mode === "hash") {
    const expect = await hmacHex(cur.hash,
      "change-password:" + username + ":" + body.eventId + ":" + version + ":" + cred.hash);
    oldOk = timingSafeEqual(expect, body.proof);
  }
  if (!oldOk) { await noteFail(ctx, failKey); await noteFail(ctx, username);
    return json({ ok: false, error: "invalid-credentials" }, 401); }
  if (version <= cur.version)
    return json({ ok: false, error: "version-conflict", version: cur.version, updated_at: cur.updated_at }, 409);
  const profile = body.profile !== undefined ? cleanProfile(body.profile) : Object.assign({}, cur.profile);
  if (profile === null) return json({ ok: false, error: "bad-profile" }, 400);
  profile._tokenEpoch = epochOf(cur) + 1; // 改密撤销旧令牌
  if (cur.profile && cur.profile._unverified) profile._unverified = 1;
  if (cur.profile && cur.profile._auth) profile._auth = cur.profile._auth;
  const rec = { username: username, salt: cred.salt, hash: cred.hash, profile: profile,
                updated_at: clampTs(body.ts), version: version };
  if (!(await ctx.store.updateAccount(rec))) {
    const now = await ctx.store.getAccount(username);
    return json({ ok: false, error: "version-conflict",
                  version: now ? now.version : cur.version, updated_at: now ? now.updated_at : cur.updated_at }, 409);
  }
  await noteOk(ctx, failKey);
  await noteOk(ctx, username);
  const t = await issueToken(ctx, rec);
  return json(Object.assign({ ok: true }, publicAccount(ctx, rec), t,
    { ack: await accountAck(ctx, rec, body.eventId, { applied: true, deduped: false }) }));
}

// 退出登录吊销自有令牌：epoch+1 + version+1，本台该账号全部自有令牌立即失效
// （sync 按 epoch、features 按 epoch/version 双查）。密码不变，重新登录发新令牌。
// A 令牌不在此吊销：客户端另调 A /auth/v1/logout（只退当前 A session）。
// 重复调用时旧自有令牌已失效回 401，客户端按已吊销处理即可。
async function handleLogout(ctx, request) {
  const user = await authenticate(ctx, request);
  if (!user) return json({ ok: false, error: "unauthorized" }, 401);
  const cur = await ctx.store.getAccount(user.username);
  if (!cur) return json({ ok: true, server: ctx.server, username: user.username,
                          revoked: false, via: user.via, reason: "account-not-replicated" });
  const profile = Object.assign({}, cur.profile || {});
  profile._tokenEpoch = epochOf(cur) + 1;
  const rec = { username: cur.username, salt: cur.salt, hash: cur.hash, profile: profile,
                updated_at: Date.now(), version: cur.version + 1 };
  if (!(await ctx.store.updateAccount(rec)))
    return json({ ok: false, error: "version-conflict", version: cur.version }, 409);
  return json({ ok: true, server: ctx.server, username: cur.username, revoked: true,
                via: user.via, version: rec.version });
}

// 服务端间/管理员复制：可覆盖凭据，必须带 REPLICATE_SECRET（环境变量），没配则关闭（fail-closed）。
// 客户端绝不能持有这把密钥；客户端三写走 register/change-password，见 PROTOCOL.md。
// 互备任务（tools/mutual-backup.mjs）另用同密钥的 admin/export|import 批量对账三台。
function requireReplicate(ctx, request) {
  const secret = ctx.env("REPLICATE_SECRET");
  if (!secret) return json({ ok: false, error: "replicate-disabled" }, 503);
  const given = request.headers.get("X-Replicate-Secret") ||
    (request.headers.get("Authorization") || "").replace(/^Bearer\s+/i, "");
  if (!given || !timingSafeEqual(given, secret)) return json({ ok: false, error: "unauthorized" }, 401);
  return null;
}
// 应用一条账号复制记录：不存在则插入；version 大覆盖；同 version 且 updated_at 更新且内容不同覆盖。
// 返回 {applied, deduped, stale, cur}，replicate 与 admin/import 共用，保证幂等口径一致。
async function applyAccountRecord(ctx, rec) {
  const cur = await ctx.store.getAccount(rec.username);
  // 防投毒传播：未验证记录不许以极大 version 覆盖已验证记录（抢注号经互备扩散）。
  // 正常互备里未验证记录 version 只比已验证高个位数（heal/改密），+1000 余量足够。
  if (cur && !(cur.profile && cur.profile._unverified) &&
      rec.profile && rec.profile._unverified && rec.version > cur.version + 1000)
    return { applied: false, deduped: false, stale: true, cur: cur };
  if (!cur) {
    if (await ctx.store.insertAccount(rec)) return { applied: true, created: true, deduped: false, stale: false, cur: rec };
  } else if (rec.version > cur.version ||
             (rec.version === cur.version && rec.updated_at > cur.updated_at &&
              (rec.hash !== cur.hash || rec.salt !== cur.salt ||
               canonical(rec.profile) !== canonical(cur.profile || {})))) {
    const applied = rec.version > cur.version
      ? await ctx.store.updateAccount(rec)
      : await ctx.store.forceUpdateAccount(rec);
    if (applied) return { applied: true, deduped: false, stale: false, cur: rec };
  }
  const now = (await ctx.store.getAccount(rec.username)) || cur || rec;
  const identical = now.salt === rec.salt && now.hash === rec.hash && now.version >= rec.version &&
    canonical(now.profile || {}) === canonical(rec.profile || {});
  return { applied: false, deduped: identical, stale: !identical, cur: now };
}
function accountRecordFrom(body) {
  const username = normUsername(body && body.username);
  if (!username || !validSalt(body.salt) || !parseHash(body.hash)) return null;
  const profile = cleanProfile(body.profile);
  if (profile === null) return null;
  return { username: username, salt: body.salt, hash: body.hash, profile: profile,
           updated_at: clampTs(body.updated_at || body.ts), version: validVersion(body.version, 1) };
}
async function handleReplicate(ctx, request) {
  const denied = requireReplicate(ctx, request);
  if (denied) return denied;
  const r = await readJson(request, MAX_AUTH_BYTES);
  if (r.error) return json({ ok: false, error: r.error }, r.status);
  const body = r.body || {};
  const rec = accountRecordFrom(body);
  if (!rec) return json({ ok: false, error: "bad-record" }, 400);
  const res = await applyAccountRecord(ctx, rec);
  return json({ ok: true, server: ctx.server, applied: res.applied, deduped: res.deduped,
                stale: res.stale, version: res.cur.version, updated_at: res.cur.updated_at,
                ack: await accountAck(ctx, res.cur, body.eventId,
                  { applied: res.applied, deduped: res.deduped, stale: res.stale }) },
              res.created ? 201 : 200);
}

// 管理员导出（互备拉取）：GET admin/export?kind=accounts|snapshots&cursor=<last username>&limit=
// keyset 分页按 username 升序；nextCursor 为 null 表示取完。账号行含盐/哈希，只给持密钥的互备脚本。
async function handleAdminExport(ctx, request) {
  const denied = requireReplicate(ctx, request);
  if (denied) return denied;
  const q = new URL(request.url).searchParams;
  const kind = q.get("kind") === "snapshots" ? "snapshots" : "accounts";
  const cursor = String(q.get("cursor") || "").slice(0, 64);
  const cap = kind === "snapshots" ? 50 : 200;
  let limit = Math.floor(Number(q.get("limit")) || cap);
  limit = Math.max(1, Math.min(cap, limit));
  const rows = kind === "snapshots"
    ? await ctx.store.listSnapshots(cursor, limit + 1)
    : await ctx.store.listAccounts(cursor, limit + 1);
  const page = rows.slice(0, limit);
  return json({ ok: true, server: ctx.server, kind: kind, rows: page,
                nextCursor: rows.length > limit && page.length ? page[page.length - 1].username : null });
}
// 管理员导入（互备回写）：POST admin/import {accounts:[...], snapshots:[{username,hash,data,updated_at}]}
// 幂等 upsert：账号同 replicate 规则；快照按 updated_at 只进不退，同时间戳以 hash 字典序大者为准
// （互备脚本合并时同一规则，保证三台收敛到同一份）。单条坏数据计入 rejected，不拖垮整批。
async function handleAdminImport(ctx, request) {
  const denied = requireReplicate(ctx, request);
  if (denied) return denied;
  const r = await readJson(request, MAX_ADMIN_BYTES);
  if (r.error) return json({ ok: false, error: r.error }, r.status);
  const body = r.body || {};
  const accounts = Array.isArray(body.accounts) ? body.accounts.slice(0, 200) : [];
  const snapshots = Array.isArray(body.snapshots) ? body.snapshots.slice(0, 50) : [];
  const out = { accounts: { applied: 0, deduped: 0, stale: 0, rejected: 0 },
                snapshots: { applied: 0, deduped: 0, stale: 0, rejected: 0 } };
  for (const item of accounts) {
    const rec = accountRecordFrom(item || {});
    if (!rec) { out.accounts.rejected++; continue; }
    const res = await applyAccountRecord(ctx, rec);
    if (res.applied) out.accounts.applied++;
    else if (res.deduped) out.accounts.deduped++;
    else out.accounts.stale++;
  }
  for (const item of snapshots) {
    const username = normUsername(item && item.username);
    if (!username || typeof item.hash !== "string" || !item.hash ||
        !item.data || typeof item.data !== "object" || Array.isArray(item.data) ||
        JSON.stringify(item.data).length > MAX_PUSH_BYTES) { out.snapshots.rejected++; continue; }
    // 毒快照不互备传播：未验证期快照（_dzUv）与极大 rev 快照一律拒导入，
    // 只留在来源台，主人已验证 push 覆盖后新快照无标、互备自然恢复传播。
    if (item.data._dzUv || (Number.isInteger(item.data.rev) && item.data.rev > MAX_REV)) {
      out.snapshots.rejected++; continue;
    }
    const ts = clampTs(item.updated_at || item.ts);
    const cur = await ctx.store.getSnapshot(username);
    if (cur && (cur.updated_at > ts ||
        (cur.updated_at === ts && String(cur.hash) >= item.hash))) {
      if (cur.updated_at === ts && cur.hash === item.hash) out.snapshots.deduped++;
      else out.snapshots.stale++;
      continue;
    }
    if (await ctx.store.upsertSnapshot(username, item.hash, item.data, ts)) out.snapshots.applied++;
    else out.snapshots.stale++;
  }
  return json({ ok: true, server: ctx.server, applied: out.accounts.applied + out.snapshots.applied,
                accounts: out.accounts, snapshots: out.snapshots });
}

// 管理员查账号版本（密保重置三台一致用）：A 的 reset-password 传播新凭据前先问
// B/C 当前 version/epoch，取三台最大 +1 再写，避免 A 的 version 比 B/C 旧时
// replicate 被当 stale 丢弃、三台密码不一致。只回版本号，不回盐/哈希/profile。
async function handleAdminAccountVersion(ctx, request) {
  const denied = requireReplicate(ctx, request);
  if (denied) return denied;
  const r = await readJson(request, MAX_AUTH_BYTES);
  if (r.error) return json({ ok: false, error: r.error }, r.status);
  const username = normUsername((r.body || {}).username);
  if (!username) return json({ ok: false, error: "bad-username" }, 400);
  const cur = await ctx.store.getAccount(username);
  if (!cur) return json({ ok: true, server: ctx.server, username: username, exists: false, version: 0, epoch: 0 });
  return json({ ok: true, server: ctx.server, username: username, exists: true,
                version: cur.version, epoch: epochOf(cur),
                unverified: !!(cur.profile && cur.profile._unverified),
                updated_at: cur.updated_at });
}

async function handleProfile(ctx, request) {
  const user = await authenticate(ctx, request);
  if (!user) return json({ ok: false, error: "unauthorized" }, 401);
  const r = await readJson(request, MAX_AUTH_BYTES);
  if (r.error) return json({ ok: false, error: r.error }, r.status);
  const body = r.body || {};
  const profile = cleanProfile(body.profile);
  if (profile === null || body.profile === undefined) return json({ ok: false, error: "bad-profile" }, 400);
  const cur = await ctx.store.getAccount(user.username);
  if (cur) {
    profile._tokenEpoch = epochOf(cur);
    if (user.via === "A") profile._auth = "a"; // A 令牌写 profile 即证明归属，转已验证
    else if (cur.profile && cur.profile._unverified) profile._unverified = 1;
    else if (cur.profile && cur.profile._auth) profile._auth = cur.profile._auth;
  }
  if (!cur) return json({ ok: false, error: "account-not-replicated" }, 404);
  const version = validVersion(body.version, cur.version + 1);
  if (version <= cur.version) {
    if (canonical(profile) === canonical(cur.profile || {}))
      return json(Object.assign({ ok: true, deduped: true }, publicAccount(ctx, cur),
        { ack: await accountAck(ctx, cur, body.eventId, { applied: true, deduped: true }) }));
    return json({ ok: false, error: "version-conflict", version: cur.version, updated_at: cur.updated_at }, 409);
  }
  const rec = { username: cur.username, salt: cur.salt, hash: cur.hash, profile: profile,
                updated_at: clampTs(body.ts), version: version };
  if (!(await ctx.store.updateAccount(rec)))
    return json({ ok: false, error: "version-conflict", version: cur.version }, 409);
  const t = await issueToken(ctx, rec);
  return json(Object.assign({ ok: true }, publicAccount(ctx, rec), t,
    { ack: await accountAck(ctx, rec, body.eventId, { applied: true, deduped: false }) }));
}

async function handleAccount(ctx, request) {
  const user = await authenticate(ctx, request);
  if (!user) return json({ ok: false, error: "unauthorized" }, 401);
  const cur = await ctx.store.getAccount(user.username);
  if (!cur) return json({ ok: true, server: ctx.server, username: user.username, exists: false, via: user.via });
  return json(Object.assign({ ok: true, exists: true, via: user.via }, publicAccount(ctx, cur)));
}

// 三写数据推送：eventId 去重 + 快照按 ts 只进不退。ack 表示本台已持久化 >= 该版本，
// stale（本台已有更新快照）也算 ack，客户端据此凑两确认、决定补写队列去留。
async function handlePush(ctx, request) {
  const user = await authenticate(ctx, request);
  if (!user) return json({ ok: false, error: "unauthorized" }, 401);
  const r = await readJson(request, MAX_PUSH_BYTES);
  if (r.error) return json({ ok: false, error: r.error }, r.status);
  const body = r.body || {};
  if (typeof body.hash !== "string" || !body.hash || !body.data || typeof body.data !== "object")
    return json({ ok: false, error: "bad-body" }, 400);
  if (body.username && normUsername(body.username) !== user.username)
    return json({ ok: false, error: "username-mismatch" }, 403);
  const ts = clampTs(body.ts);
  const eventId = body.eventId ? String(body.eventId).slice(0, 128) : null;
  // CAS：快照带 rev 时以 rev 为准，旧 rev 不覆盖新数据（两设备竞态/旧包补写）；
  // 同 rev 不同 hash 先到为准并回 conflict，客户端 reconcile 合并后 rev+1 再推。
  // 无 rev 的旧包退回 ts 只进不退。stale/conflict 仍回 ack，客户端不无限重试。
  // 防投毒（2026-12-29）：极大 rev / rev 异常跳变直接 conflict 不落库；
  // 未验证账号推的快照打 _dzUv 标（服务端注入、客户端自带会被剥掉重打），
  // 互备不传播带标快照；主人已验证后带标毒快照不挡覆盖、pull 也不回毒数据。
  const inRev = Number.isInteger(body.data.rev) && body.data.rev >= 0 ? body.data.rev : null;
  const curSnap0 = await ctx.store.getSnapshot(user.username);
  const curPoison = !!(curSnap0 && curSnap0.data && curSnap0.data._dzUv);
  const revCap = user.unverified ? MAX_REV_UNVERIFIED : MAX_REV;
  if (inRev !== null && inRev > revCap)
    return json({ ok: true, server: ctx.server, username: user.username, hash: body.hash, via: user.via,
                  ack: ackOf(ctx, eventId, body.hash, ts,
                    { applied: false, deduped: false, stale: true, conflict: true,
                      reason: "rev-too-large",
                      rev: curSnap0 && curSnap0.data && Number.isInteger(curSnap0.data.rev) && !curPoison
                        ? curSnap0.data.rev : 0 }) });
  if (inRev !== null && !(curPoison && !user.unverified)) {
    const curSnap = curSnap0;
    const curRev = curSnap && curSnap.data && Number.isInteger(curSnap.data.rev) ? curSnap.data.rev : null;
    if (curRev !== null && inRev > curRev + MAX_REV_JUMP)
      return json({ ok: true, server: ctx.server, username: user.username, hash: body.hash, via: user.via,
                    ack: ackOf(ctx, eventId, body.hash, ts,
                      { applied: false, deduped: false, stale: true, conflict: true,
                        reason: "rev-jump", rev: curRev }) });
    if (curRev !== null && inRev < curRev)
      return json({ ok: true, server: ctx.server, username: user.username, hash: body.hash, via: user.via,
                    ack: ackOf(ctx, eventId, body.hash, ts,
                      { applied: false, deduped: false, stale: true, rev: curRev }) });
    if (curRev !== null && inRev === curRev && curSnap.hash !== body.hash)
      return json({ ok: true, server: ctx.server, username: user.username, hash: body.hash, via: user.via,
                    ack: ackOf(ctx, eventId, body.hash, ts,
                      { applied: false, deduped: false, stale: true, conflict: true, rev: curRev }) });
    if (curRev !== null && inRev === curRev && curSnap.hash === body.hash)
      return json({ ok: true, server: ctx.server, username: user.username, hash: body.hash, via: user.via,
                    ack: ackOf(ctx, eventId, body.hash, ts,
                      { applied: false, deduped: true, stale: false, rev: curRev }) });
  }
  // 未验证推送不许覆盖已验证快照（无 rev 旧包也一样）：带标毒快照可被未验证者
  // 自己更新（旧客户端 heal 正常同步），无标快照只能已验证者写。
  if (user.unverified && curSnap0 && !curPoison)
    return json({ ok: true, server: ctx.server, username: user.username, hash: body.hash, via: user.via,
                  ack: ackOf(ctx, eventId, body.hash, ts,
                    { applied: false, deduped: false, stale: true, conflict: true, reason: "unverified-over-verified" }) });
  let deduped = false;
  if (eventId) {
    const acks = (body.acks && typeof body.acks === "object") ? JSON.stringify(body.acks).slice(0, 4096) : null;
    deduped = !(await ctx.store.insertEvent(
      { id: eventId, username: user.username, hash: body.hash, ts: ts, acks: acks, created_at: Date.now() }));
  }
  // 落库副本打标/剥标：未验证推入标 _dzUv=1（互备拒传播、主人验证后可覆盖）；
  // 已验证推入剥掉客户端可能自带的 _dzUv，防止把正常快照伪装成毒快照被互备丢弃。
  const storeData = Object.assign({}, body.data);
  if (user.unverified) storeData._dzUv = 1; else delete storeData._dzUv;
  // 已验证覆盖毒快照时 ts 可能比毒快照旧（毒 ts 被顶到未来 5 分钟内），upsert 按 ts
  // 只进不退会挡住覆盖；此时把 ts 抬到毒快照 ts 保证覆盖成功。
  const storeTs = curPoison && !user.unverified && curSnap0 ? Math.max(ts, curSnap0.updated_at) : ts;
  const applied = await ctx.store.upsertSnapshot(user.username, body.hash, storeData, storeTs);
  return json({ ok: true, server: ctx.server, username: user.username, hash: body.hash, via: user.via,
                ack: ackOf(ctx, eventId, body.hash, ts, { applied: applied, deduped: deduped, stale: !applied }) });
}

async function handlePull(ctx, request) {
  const user = await authenticate(ctx, request);
  if (!user) return json({ ok: false, error: "unauthorized" }, 401);
  const row = await ctx.store.getSnapshot(user.username);
  if (!row) return json({ ok: true, server: ctx.server, username: user.username, empty: true, via: user.via });
  // 毒快照隔离：未验证期写入的快照，主人已验证后 pull 当空处理，绝不把抢注者
  // 数据合并进主人进度；主人随后 push 正常数据即可覆盖（push 侧已放行）。
  if (row.data && row.data._dzUv && !user.unverified)
    return json({ ok: true, server: ctx.server, username: user.username, empty: true, via: user.via, poisoned: true });
  return json({ ok: true, server: ctx.server, username: user.username, hash: row.hash,
                updated_at: row.updated_at, data: row.data, via: user.via });
}

async function handleEvents(ctx, request) {
  const user = await authenticate(ctx, request);
  if (!user) return json({ ok: false, error: "unauthorized" }, 401);
  const rows = await ctx.store.listEvents(user.username, 100);
  return json({ ok: true, server: ctx.server, username: user.username, events: rows });
}

async function handle(ctx, request, route) {
  if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: CORS });
  try {
    if (route === "health") {
      const h = await ctx.store.health();
      return json({ ok: true, server: ctx.server, db: h.db, protocol: 2, sec: 2,
        caps: { logout: true, registerA: true, loginAHeal: true, pushCas: true,
                poisonGuard: true, accountVersion: true },
        auth: { ownAccounts: h.accounts, token: !!ctx.env("TOKEN_SECRET"),
                aToken: !!ctx.env("SB_ANON_KEY"), replicate: !!ctx.env("REPLICATE_SECRET"),
                admin: !!ctx.env("REPLICATE_SECRET") } });
    }
    if (!ctx.store.ready()) return json({ ok: false, error: "db-not-bound" }, 503);
    if (route === "register" && request.method === "POST") return await handleRegister(ctx, request);
    if (route === "login" && request.method === "POST") return await handleLogin(ctx, request);
    if (route === "salt" && request.method === "POST") return await handleSalt(ctx, request);
    if (route === "change-password" && request.method === "POST") return await handleChangePassword(ctx, request);
    if (route === "logout" && request.method === "POST") return await handleLogout(ctx, request);
    if (route === "replicate" && request.method === "POST") return await handleReplicate(ctx, request);
    if (route === "admin/export" && request.method === "GET") return await handleAdminExport(ctx, request);
    if (route === "admin/import" && request.method === "POST") return await handleAdminImport(ctx, request);
    if (route === "admin/account-version" && request.method === "POST") return await handleAdminAccountVersion(ctx, request);
    if (route === "profile" && request.method === "POST") return await handleProfile(ctx, request);
    if (route === "account" && request.method === "GET") return await handleAccount(ctx, request);
    if (route === "push" && request.method === "POST") return await handlePush(ctx, request);
    if (route === "pull" && request.method === "GET") return await handlePull(ctx, request);
    if (route === "events" && request.method === "GET") return await handleEvents(ctx, request);
    return json({ ok: false, error: "not-found" }, 404);
  } catch (e) {
    const msg = String((e && e.message) || e);
    console.error("sync-" + ctx.server + " error:", msg);
    if (/no such table|does not exist|no such column/i.test(msg))
      return json({ ok: false, error: "schema-missing", hint: "run migration v2 sql" }, 503);
    return json({ ok: false, error: "internal" }, 500);
  }
}


// 服务器 B：Cloudflare Pages Function + D1（独立数据库）
// 路由：/api/sync/health|register|login|salt|change-password|logout|replicate|admin/export|admin/import|profile|account|push|pull|events
// 部署前提：Pages 绑定 D1（变量名 DB）并执行 d1-schema.sql（新库）或 d1-migration-v2.sql（旧库升级）；
// 环境变量：TOKEN_SECRET（B/C 同一把，令牌互通）、REPLICATE_SECRET（可选）、SB_ANON_KEY（A 令牌兼容）。
// 本文件由 three-server/tools/gen-servers.mjs 生成，改逻辑改生成器后重跑，勿手改本文件。
function d1Store(db) {
  function norm(row) {
    if (!row) return null;
    let profile = {};
    try { profile = JSON.parse(row.profile || "{}"); } catch (e) { profile = {}; }
    return { username: row.username, salt: row.salt, hash: row.hash, profile: profile,
             updated_at: Number(row.updated_at), version: Number(row.version) };
  }
  function changes(res) { return res && res.meta ? Number(res.meta.changes || 0) : 0; }
  return {
    ready: function () { return !!db; },
    health: async function () {
      let ok = false, accounts = false;
      if (db) {
        try { await db.prepare("SELECT 1 AS ok").first(); ok = true; } catch (e) { ok = false; }
        if (ok) {
          try { await db.prepare("SELECT username FROM accounts LIMIT 1").first(); accounts = true; }
          catch (e) { accounts = false; }
        }
      }
      return { db: ok, accounts: accounts };
    },
    getAccount: async function (username) {
      const row = await db.prepare(
        "SELECT username, salt, hash, profile, updated_at, version FROM accounts WHERE username = ?1"
      ).bind(username).first();
      return norm(row);
    },
    insertAccount: async function (rec) {
      const res = await db.prepare(
        "INSERT OR IGNORE INTO accounts (username, salt, hash, profile, updated_at, version) VALUES (?1, ?2, ?3, ?4, ?5, ?6)"
      ).bind(rec.username, rec.salt, rec.hash, JSON.stringify(rec.profile || {}), rec.updated_at, rec.version).run();
      return changes(res) > 0;
    },
    updateAccount: async function (rec) {
      const res = await db.prepare(
        "UPDATE accounts SET salt = ?2, hash = ?3, profile = ?4, updated_at = ?5, version = ?6 WHERE username = ?1 AND version < ?6"
      ).bind(rec.username, rec.salt, rec.hash, JSON.stringify(rec.profile || {}), rec.updated_at, rec.version).run();
      return changes(res) > 0;
    },
    forceUpdateAccount: async function (rec) {
      const res = await db.prepare(
        "UPDATE accounts SET salt = ?2, hash = ?3, profile = ?4, updated_at = ?5, version = ?6 WHERE username = ?1 AND version = ?6 AND updated_at < ?5"
      ).bind(rec.username, rec.salt, rec.hash, JSON.stringify(rec.profile || {}), rec.updated_at, rec.version).run();
      return changes(res) > 0;
    },
    insertEvent: async function (ev) {
      const res = await db.prepare(
        "INSERT OR IGNORE INTO sync_events (id, username, hash, ts, acks, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)"
      ).bind(ev.id, ev.username, ev.hash, ev.ts, ev.acks, ev.created_at).run();
      return changes(res) > 0;
    },
    upsertSnapshot: async function (username, hash, data, ts) {
      const res = await db.prepare(
        "INSERT INTO sync_snapshots (username, hash, data, updated_at) VALUES (?1, ?2, ?3, ?4) " +
        "ON CONFLICT(username) DO UPDATE SET hash=excluded.hash, data=excluded.data, updated_at=excluded.updated_at " +
        "WHERE excluded.updated_at >= sync_snapshots.updated_at"
      ).bind(username, hash, JSON.stringify(data), ts).run();
      return changes(res) > 0;
    },
    getSnapshot: async function (username) {
      const row = await db.prepare(
        "SELECT hash, data, updated_at FROM sync_snapshots WHERE username = ?1"
      ).bind(username).first();
      if (!row) return null;
      let data = null;
      try { data = JSON.parse(row.data); } catch (e) { data = null; }
      return { hash: row.hash, data: data, updated_at: Number(row.updated_at) };
    },
    listAccounts: async function (cursor, limit) {
      const res = await db.prepare(
        "SELECT username, salt, hash, profile, updated_at, version FROM accounts WHERE username > ?1 ORDER BY username LIMIT ?2"
      ).bind(cursor || "", limit).all();
      return (res.results || []).map(norm);
    },
    listSnapshots: async function (cursor, limit) {
      const res = await db.prepare(
        "SELECT username, hash, data, updated_at FROM sync_snapshots WHERE username > ?1 ORDER BY username LIMIT ?2"
      ).bind(cursor || "", limit).all();
      return (res.results || []).map(function (row) {
        let data = null;
        try { data = JSON.parse(row.data); } catch (e) { data = null; }
        return { username: row.username, hash: row.hash, data: data, updated_at: Number(row.updated_at) };
      });
    },
    listEvents: async function (username, limit) {
      const res = await db.prepare(
        "SELECT id, hash, ts, created_at FROM sync_events WHERE username = ?1 ORDER BY created_at DESC LIMIT ?2"
      ).bind(username, limit).all();
      return (res.results || []).map(function (row) {
        return { eventId: row.id, hash: row.hash, ts: Number(row.ts || 0), created_at: Number(row.created_at) };
      });
    },
    rateLimited: async function (username, limit) {
      const now = Date.now(), windowMs = 10 * 60 * 1000;
      const row = await db.prepare("SELECT first_at, count FROM auth_failures WHERE username = ?1").bind(username).first();
      if (!row) return 0;
      const first = Number(row.first_at), count = Number(row.count);
      if (now - first >= windowMs) {
        await db.prepare("DELETE FROM auth_failures WHERE username = ?1 AND first_at = ?2").bind(username, first).run();
        return 0;
      }
      return count >= (limit || 10) ? Math.max(1, Math.ceil((first + windowMs - now) / 1000)) : 0;
    },
    noteAuthFailure: async function (username) {
      const now = Date.now(), windowMs = 10 * 60 * 1000;
      await db.prepare("INSERT INTO auth_failures (username, first_at, count) VALUES (?1, ?2, 1) ON CONFLICT(username) DO UPDATE SET first_at = CASE WHEN ?2 - auth_failures.first_at >= ?3 THEN ?2 ELSE auth_failures.first_at END, count = CASE WHEN ?2 - auth_failures.first_at >= ?3 THEN 1 ELSE auth_failures.count + 1 END")
        .bind(username, now, windowMs).run();
    },
    clearAuthFailures: async function (username) {
      await db.prepare("DELETE FROM auth_failures WHERE username = ?1").bind(username).run();
    },
  };
}
export async function onRequest(context) {
  const request = context.request, env = context.env || {}, params = context.params || {};
  const parts = Array.isArray(params.path) ? params.path : [params.path].filter(Boolean);
  const ctx = { server: "B", store: d1Store(env.DB),
                env: function (name) { return env[name] || null; } };
  return handle(ctx, request, parts.join("/"));
}
