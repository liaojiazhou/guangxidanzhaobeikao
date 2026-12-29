// 三台互备：定期把 A(Supabase) / B(Cloudflare D1) / C(Neon) 的账号、数据快照、
// 排行榜、反馈、统计拉齐——任一台丢数据/落后，其余两台的最新记录自动补回。
//
// 用法：
//   node tools/mutual-backup.mjs              # 真跑（读环境变量里的密钥）
//   node tools/mutual-backup.mjs --dry-run    # 只拉取+合并+打印计划，不写任何一台
//   node tools/mutual-backup.mjs --selftest   # 内置假三台数据断言合并逻辑，不联网
//
// 环境变量（密钥只从环境读，绝不写文件、绝不打印）：
//   REPLICATE_SECRET            必填，三台 admin 接口密钥（与服务端同值）；
//                               A 优先走 Edge Function mutual-admin（函数内用平台
//                               自动注入的 service_role 读写，外部不用拿 sb_secret_）
//   SUPABASE_SERVICE_ROLE_KEY   可选，A 直连 PostgREST 的兜底密钥（也认
//                               SUPABASE_SECRET_KEY 别名）；mutual-admin 通时不需要
//   SUPABASE_URL / B_SYNC_URL / B_FEATURES_URL / C_SYNC_URL / C_FEATURES_URL
//                               可选，覆盖默认地址（C 默认直连 Neon，不经官网代理，
//                               这样官网挂了互备照样能跑；代理已修转发密钥头，
//                               改走 https://danzhao-beikao.pages.dev/api/sync-c 也行）
// SB_ANON_KEY 本脚本不需要（那是 B/C 服务端校验 A 令牌用的，已配在服务端）。
//
// 合并规则（与服务端 import 的幂等口径一致，保证收敛、重复跑无副作用）：
//   账号    username 为键，version 大者胜，同 version 比 updated_at，再比内容字典序
//   快照    username 为键，data.rev 大者胜，同 rev 比 updated_at，再比 hash
//   排行榜  (username,day) 为键，updated_at 大者胜，同时间比 total/correct
//   反馈    client_id 为键，内容取最早一条，status 取推进最远的一条（new<read<done）
//   统计    account/visitor_hash 为键，updated_at 大者胜，visits 取 max、first_seen 取 min
// 回写只写缺失或落后的台；每请求重试 3 次；一台拉取失败时其余两台照常互备、
// 退出码 1 告警；不足两台成功则不写任何数据、退出码 1。
//
// A 侧已知边界：account_replicas.owner / user_progress.user_id 关联 Supabase Auth 用户。
// 只在 B/C 注册、A 里没有 Auth 账号的人，账号/快照补不进 A（没有 owner 可填，
// 且 Auth 密码哈希无法从 PBKDF2 记录反推重建）；脚本会数出 skipped 并打印用户名，
// 这类账号靠 B/C 两台互备 + 下次登录 A 时客户端 heal 补齐。其余表（排行榜/反馈/
// 统计）无此限制，三台全补。
import { createHash } from "node:crypto";
import assert from "node:assert/strict";

const DEFAULTS = {
  SUPABASE_URL: "https://koxqndylpugndcpoebgr.supabase.co",
  B_SYNC_URL: "https://danzhao-beikao.pages.dev/api/sync",
  B_FEATURES_URL: "https://danzhao-beikao.pages.dev/api/features",
  C_SYNC_URL: "https://br-polished-flower-bisgovqi-sync.compute.c-5.ap-southeast-1.aws.neon.tech",
  C_FEATURES_URL: "https://br-polished-flower-bisgovqi-features.compute.c-5.ap-southeast-1.aws.neon.tech",
};
const KINDS = ["accounts", "snapshots", "leaderboard", "feedback", "user_ip", "visitor_ip"];
const STATUS_RANK = { new: 0, read: 1, seen: 1, done: 2, resolved: 2, closed: 2 };
const LB_SEP = "\u0001";

// ---------- 纯合并逻辑（selftest 直接测这一层） ----------
export function canonical(obj) {
  if (obj === null || typeof obj !== "object") return JSON.stringify(obj);
  if (Array.isArray(obj)) return "[" + obj.map(canonical).join(",") + "]";
  return "{" + Object.keys(obj).sort()
    .map((k) => JSON.stringify(k) + ":" + canonical(obj[k])).join(",") + "}";
}
const cmpStr = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
const toMs = (v) => {
  const n = Number(v);
  if (n > 0) return Math.floor(n);
  const t = Date.parse(String(v || ""));
  return Number.isFinite(t) && t > 0 ? t : 0;
};

// 通用合并：stores={A:[rows],B:[rows],C:[rows]}，keyOf 取键，scoreOf 取可比分数数组，
// equalOf 判断某台现有行是否已与赢家等值（等值不回写），mergeOf 可对赢家做字段合并。
function mergeKind(stores, keyOf, scoreOf, equalOf, mergeOf) {
  const byKey = new Map();
  for (const site of ["A", "B", "C"]) {
    for (const row of stores[site] || []) {
      const key = keyOf(row);
      if (!key) continue;
      if (!byKey.has(key)) byKey.set(key, {});
      byKey.get(key)[site] = row;
    }
  }
  const winners = new Map();
  const needs = { A: [], B: [], C: [] };
  for (const [key, per] of byKey) {
    let winner = null;
    for (const site of ["A", "B", "C"]) {
      const row = per[site];
      if (!row) continue;
      if (!winner) { winner = row; continue; }
      const a = scoreOf(row), b = scoreOf(winner);
      let c = 0;
      for (let i = 0; i < Math.max(a.length, b.length) && !c; i++) {
        const x = a[i], y = b[i];
        c = typeof x === "number" && typeof y === "number" ? Math.sign(x - y) : cmpStr(String(x ?? ""), String(y ?? ""));
      }
      if (c > 0) winner = row;
    }
    if (mergeOf) winner = mergeOf(winner, per);
    winners.set(key, winner);
    for (const site of ["A", "B", "C"]) {
      if (!per[site] || !equalOf(per[site], winner)) needs[site].push(winner);
    }
  }
  return { winners, needs };
}

export function mergeAccounts(stores) {
  return mergeKind(stores,
    (r) => r.username,
    // 已验证记录优先于未验证：抢注号在 B/C 建的未验证记录 version 顶再高，
    // 也不能盖过 A 的已验证记录传播三台；全未验证时仍按 version 收敛（旧客户端 heal）。
    (r) => [(r.profile && r.profile._unverified) ? 0 : 1,
            Number(r.version) || 0, toMs(r.updated_at), canonical(r)],
    (cur, win) => cur.version === win.version && toMs(cur.updated_at) === toMs(win.updated_at) &&
      cur.salt === win.salt && cur.hash === win.hash &&
      canonical(cur.profile || {}) === canonical(win.profile || {}));
}
export function mergeSnapshots(stores) {
  const rev = (r) => Number(r.data && r.data.rev) || 0;
  return mergeKind(stores,
    // __guest__ 是 B/C 保留名、admin/import 必拒，纳入合并会每轮报待补永不收敛；游客快照不互备。
    // 毒快照（未验证期 _dzUv / rev>1000万）同样排除：不当赢家、不传播；
    // 其它台有正常快照时赢家会回写覆盖毒快照那台，全部是毒则原地不动等主人覆盖。
    (r) => (r.username === "__guest__" || (r.data && r.data._dzUv) || rev(r) > 10000000
      ? null : r.username),
    (r) => [rev(r), toMs(r.updated_at), String(r.hash || "")],
    (cur, win) => rev(cur) === rev(win) && toMs(cur.updated_at) === toMs(win.updated_at) &&
      canonical(cur.data) === canonical(win.data));
}
export function mergeLeaderboard(stores) {
  return mergeKind(stores,
    (r) => r.username + "\u0000" + r.day,
    (r) => [toMs(r.updated_at), Number(r.total) || 0, Number(r.correct) || 0, canonical(r)],
    (cur, win) => toMs(cur.updated_at) === toMs(win.updated_at) &&
      Number(cur.total) === Number(win.total) && Number(cur.correct) === Number(win.correct) &&
      String(cur.account || "").slice(0, 64) === String(win.account || "").slice(0, 64),
    // 赢家 total/correct 钳到单日上限 1000（与 B/C 上报、A 触发器同口径），
    // 历史被刷到 5000 的行互备时顺手压回，不再三台传播高分。
    (winner) => {
      const total = winner.day === "1970-01-01" ? 0
        : Math.max(0, Math.min(1000, Number(winner.total) || 0));
      return { ...winner, total, correct: Math.min(total, Math.max(0, Number(winner.correct) || 0)) };
    });
}
export function mergeFeedback(stores) {
  return mergeKind(stores,
    (r) => r.client_id,
    // 内容取最早一条：分数取负 created_at，status 在 mergeOf 里单独取最远
    (r) => [-toMs(r.created_at), canonical(r)],
    (cur, win) => (STATUS_RANK[cur.status] || 0) >= (STATUS_RANK[win.status] || 0),
    (winner, per) => {
      let status = winner.status || "new";
      for (const site of ["A", "B", "C"]) {
        const r = per[site];
        if (r && (STATUS_RANK[r.status] || 0) > (STATUS_RANK[status] || 0)) status = r.status;
      }
      return { ...winner, status };
    });
}
function mergeStats(stores, keyField) {
  const fields = ["display_name", "ip", "region", "isp", "platform", "device", "app_version", "visitor_hash"];
  return mergeKind(stores,
    (r) => r[keyField],
    (r) => [toMs(r.updated_at), Number(r.visits) || 0, canonical(r)],
    (cur, win) => toMs(cur.updated_at) === toMs(win.updated_at) &&
      // cur.visits=null 表示该台表里没有 visits 列（A user_ip 现状），存不进去，
      // 不能因此每轮判定待补；等 A 补列后 visits 变数字、比较自动恢复
      (cur.visits == null || Number(cur.visits || 0) === Number(win.visits || 0)) &&
      fields.every((f) => String(cur[f] ?? "") === String(win[f] ?? "")),
    (winner, per) => {
      let visits = Number(winner.visits) || 0, first = toMs(winner.first_seen);
      for (const site of ["A", "B", "C"]) {
        const r = per[site];
        if (!r) continue;
        visits = Math.max(visits, Number(r.visits) || 0);
        const f = toMs(r.first_seen);
        if (f && (!first || f < first)) first = f;
      }
      return { ...winner, visits: Math.min(1000000, visits), first_seen: first || toMs(winner.updated_at) };
    });
}
export const mergeUserIp = (stores) => mergeStats(stores, "account");
export const mergeVisitorIp = (stores) => mergeStats(stores, "visitor_hash");
const MERGERS = {
  accounts: mergeAccounts, snapshots: mergeSnapshots, leaderboard: mergeLeaderboard,
  feedback: mergeFeedback, user_ip: mergeUserIp, visitor_ip: mergeVisitorIp,
};

// ---------- HTTP（重试 3 次，日志不带密钥/哈希） ----------
async function fetchRetry(url, init, label) {
  let lastErr = null;
  for (let attempt = 1; attempt <= 3; attempt++) {
    try {
      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), 30000);
      let resp;
      try { resp = await fetch(url, { ...init, signal: ctrl.signal }); }
      finally { clearTimeout(timer); }
      const text = await resp.text();
      let json = null;
      try { json = JSON.parse(text); } catch (e) { /* 非 JSON 响应 */ }
      if (resp.ok) return { status: resp.status, json, text };
      lastErr = new Error(label + " HTTP " + resp.status +
        (json && (json.error || json.message || json.msg)
          ? " " + String(json.error || json.message || json.msg).slice(0, 160) : ""));
      lastErr.status = resp.status;
      lastErr.body = json;
      if (resp.status < 500 && resp.status !== 429) throw lastErr; // 4xx 重试无意义
    } catch (e) {
      lastErr = e;
      if (e.status && e.status < 500 && e.status !== 429) throw e;
    }
    if (attempt < 3) await new Promise((r) => setTimeout(r, attempt * 1000));
  }
  throw lastErr;
}
const trimSlash = (u) => String(u || "").replace(/\/+$/, "");

// B/C 拉取：admin/export 分页（sync: accounts/snapshots；features: 其余四类）
async function fetchBC(site, syncBase, featBase, secret) {
  const headers = { "X-Replicate-Secret": secret };
  const out = {};
  const pull = async (base, kind, limit) => {
    const rows = [];
    let cursor = "";
    for (;;) {
      const q = "?kind=" + kind + "&limit=" + limit +
        (cursor ? "&cursor=" + encodeURIComponent(cursor) : "");
      const { json } = await fetchRetry(base + "/admin/export" + q,
        { headers }, site + " export " + kind);
      if (!json || json.ok !== true || !Array.isArray(json.rows))
        throw new Error(site + " export " + kind + " 响应形状不对");
      rows.push(...json.rows);
      if (!json.nextCursor) return rows;
      cursor = json.nextCursor;
    }
  };
  out.accounts = await pull(syncBase, "accounts", 200);
  out.snapshots = await pull(syncBase, "snapshots", 50);
  for (const kind of ["leaderboard", "feedback", "user_ip", "visitor_ip"])
    out[kind] = await pull(featBase, kind, 1000);
  return out;
}

// A 鉴权头：新版 sb_secret_ 密钥不是 JWT，只能放 apikey 头，
// 放进 Authorization: Bearer 会被 Supabase 判 401；旧版 service_role JWT 两头都带。
function supabaseHeaders(key, extra) {
  const headers = { apikey: key, ...(extra || {}) };
  if (!String(key).startsWith("sb_")) headers.Authorization = "Bearer " + key;
  return headers;
}

// A 拉取：service_role REST 分页 + 形状归一化（时间统一毫秒）
async function fetchA(base, key) {
  const headers = supabaseHeaders(key);
  const pull = async (table, order, pageSize) => {
    const rows = [];
    for (let offset = 0; ; offset += pageSize) {
      const url = base + "/rest/v1/" + table + "?select=*&order=" + order +
        "&limit=" + pageSize + "&offset=" + offset;
      const { json } = await fetchRetry(url, { headers }, "A 拉取 " + table);
      if (!Array.isArray(json)) throw new Error("A 拉取 " + table + " 响应形状不对");
      rows.push(...json);
      if (json.length < pageSize) return rows;
    }
  };
  const [accounts, progress, leaderboard, feedback, userIp, visitorIp] = [
    await pull("account_replicas", "username.asc", 1000),
    await pull("user_progress", "username.asc", 100),
    await pull("leaderboard", "username.asc,day.asc", 1000),
    await pull("feedback", "created_at.asc,client_id.asc", 1000),
    await pull("user_ip", "account.asc", 1000),
    await pull("visitor_ip", "visitor_hash.asc", 1000),
  ];
  return normalizeA({ accounts, progress, leaderboard, feedback, userIp, visitorIp });
}
function normalizeA({ accounts, progress, leaderboard, feedback, userIp, visitorIp }) {
  const sha = (obj) => createHash("sha256").update(canonical(obj)).digest("hex");
  return {
    raw: { accounts, progress },
    accounts: accounts.map((r) => ({
      username: r.username, salt: r.salt, hash: r.hash, profile: r.profile || {},
      version: Number(r.version) || 1, updated_at: toMs(r.updated_at),
    })),
    snapshots: progress.filter((r) => r.username && r.data && typeof r.data === "object")
      .map((r) => ({
        username: r.username, data: r.data, hash: sha(r.data),
        updated_at: Math.max(toMs(r.updated_at), toMs(r.data.updatedAt)),
      })),
    leaderboard: leaderboard.map((r) => {
      const parts = String(r.username || "").split(LB_SEP);
      return {
        username: r.username, day: r.day, month: r.month || String(r.day || "").slice(0, 7),
        account: (parts.length >= 2 && parts[1] ? parts[1] : r.username).slice(0, 64),
        total: Number(r.total) || 0, correct: Number(r.correct) || 0,
        updated_at: toMs(r.updated_at),
      };
    }),
    feedback: feedback.map((r) => ({ ...r, created_at: toMs(r.created_at) })),
    user_ip: userIp.map((r) => ({
      ...r, visits: "visits" in r ? Number(r.visits) || 0 : null,
      first_seen: toMs(r.first_seen), updated_at: toMs(r.updated_at),
    })),
    visitor_ip: visitorIp.map((r) => ({
      ...r, visits: "visits" in r ? Number(r.visits) || 0 : null,
      first_seen: toMs(r.first_seen), updated_at: toMs(r.updated_at),
    })),
  };
}
// A Auth 用户映射（username -> uuid），补账号/快照进 A 时填 owner/user_id 用
async function fetchAuthUsers(base, key) {
  const headers = supabaseHeaders(key);
  const map = new Map();
  for (let page = 1; ; page++) {
    const { json } = await fetchRetry(
      base + "/auth/v1/admin/users?page=" + page + "&per_page=1000",
      { headers }, "A 拉取 Auth 用户");
    const users = (json && json.users) || [];
    for (const u of users) {
      const name = String(u.email || "").split("@")[0].toLowerCase();
      if (name && u.id) map.set(name, u.id);
    }
    if (users.length < 1000) return map;
  }
}

// A 优先走 Edge Function mutual-admin：GET export?kind= 分页拉六类、
// POST import 回写，形状与 B/C admin 接口对齐；只需 REPLICATE_SECRET 头，
// 不用在外部持有 sb_secret_/service_role。函数没部署/不通时 main 回落直连。
function mutualAdminBase(base) { return base + "/functions/v1/mutual-admin"; }
async function fetchAFunction(base, secret) {
  const headers = { "X-Replicate-Secret": secret };
  const pull = async (kind, limit) => {
    const rows = [];
    let cursor = "";
    for (;;) {
      const q = "?kind=" + kind + "&limit=" + limit +
        (cursor ? "&cursor=" + encodeURIComponent(cursor) : "");
      const { json } = await fetchRetry(mutualAdminBase(base) + "/export" + q,
        { headers }, "A 函数 export " + kind);
      if (!json || json.ok !== true || !Array.isArray(json.rows))
        throw new Error("A 函数 export " + kind + " 响应形状不对");
      rows.push(...json.rows);
      if (!json.nextCursor) return rows;
      cursor = json.nextCursor;
    }
  };
  const [accounts, progress, leaderboard, feedback, userIp, visitorIp] = [
    await pull("accounts", 1000), await pull("snapshots", 100),
    await pull("leaderboard", 1000), await pull("feedback", 1000),
    await pull("user_ip", 1000), await pull("visitor_ip", 1000),
  ];
  return normalizeA({ accounts, progress, leaderboard, feedback, userIp, visitorIp });
}
async function writeAFunction(base, secret, needs) {
  const headers = { "X-Replicate-Secret": secret, "Content-Type": "application/json" };
  const counts = { accounts: 0, snapshots: 0, leaderboard: 0, feedback: 0, user_ip: 0, visitor_ip: 0 };
  const skipped = { accounts: [], snapshots: [] };
  // 快照体积大单独按字节切批，其余五类一包发（函数内再分批 upsert）
  const batches = [{ accounts: needs.accounts, leaderboard: needs.leaderboard,
    feedback: needs.feedback, user_ip: needs.user_ip, visitor_ip: needs.visitor_ip }];
  for (const part of chunkByBytes(needs.snapshots, 4 * 1024 * 1024))
    batches.push({ snapshots: part });
  for (const payload of batches) {
    if (!Object.values(payload).some((v) => v && v.length)) continue;
    const { json } = await fetchRetry(mutualAdminBase(base) + "/import",
      { method: "POST", headers, body: JSON.stringify(payload) }, "A 函数 import");
    if (!json || json.ok !== true) throw new Error("A 函数 import 响应形状不对");
    for (const k of Object.keys(counts)) counts[k] += Number(json.counts?.[k]) || 0;
    skipped.accounts.push(...(json.skipped?.accounts || []));
    skipped.snapshots.push(...(json.skipped?.snapshots || []));
  }
  return { counts, skipped };
}

// ---------- 回写 ----------
function chunk(arr, n) {
  const out = [];
  for (let i = 0; i < arr.length; i += n) out.push(arr.slice(i, i + n));
  return out;
}
// 快照按体积切批（单批约 4MB 内），避免超服务端 admin/import 上限
function chunkByBytes(arr, maxBytes) {
  const out = [];
  let cur = [], size = 0;
  for (const row of arr) {
    const n = JSON.stringify(row).length;
    if (cur.length && size + n > maxBytes) { out.push(cur); cur = []; size = 0; }
    cur.push(row); size += n;
  }
  if (cur.length) out.push(cur);
  return out;
}
async function writeBC(site, syncBase, featBase, secret, needs) {
  const headers = { "X-Replicate-Secret": secret, "Content-Type": "application/json" };
  const post = async (base, payload, label) => {
    const { json } = await fetchRetry(base + "/admin/import",
      { method: "POST", headers, body: JSON.stringify(payload) }, label);
    if (!json || json.ok !== true) throw new Error(label + " 响应形状不对");
    return json;
  };
  const counts = {};
  counts.accounts = 0;
  for (const part of chunk(needs.accounts, 100))
    counts.accounts += (await post(syncBase, { accounts: part }, site + " 补账号")).accounts.applied;
  counts.snapshots = 0;
  for (const part of chunkByBytes(needs.snapshots, 4 * 1024 * 1024))
    counts.snapshots += (await post(syncBase, { snapshots: part }, site + " 补快照")).snapshots.applied;
  for (const kind of ["leaderboard", "feedback", "user_ip", "visitor_ip"]) {
    counts[kind] = 0;
    for (const part of chunk(needs[kind], 500))
      counts[kind] += (await post(featBase, { [kind]: part }, site + " 补 " + kind))[kind].applied;
  }
  return counts;
}
async function writeA(base, key, needs, rawA, authUsers) {
  const headers = supabaseHeaders(key, {
    "Content-Type": "application/json",
    Prefer: "resolution=merge-duplicates,return=minimal",
  });
  const upsert = async (table, conflict, rows, label) => {
    let done = 0;
    for (const part of chunk(rows, 500)) {
      let payload = part;
      for (let tries = 0; ; tries++) {
        try {
          await fetchRetry(base + "/rest/v1/" + table + "?on_conflict=" + conflict,
            { method: "POST", headers, body: JSON.stringify(payload) }, label);
          break;
        } catch (e) {
          // A 某表缺列（老表未加 app_version 等）时去掉该列重试，不拖垮整批
          const msg = JSON.stringify(e.body || "") + " " + e.message;
          const m = /'([a-z_]+)' column|column "([a-z_]+)"/.exec(msg);
          const col = m && (m[1] || m[2]);
          if (!col || tries >= 6 || !(col in (payload[0] || {}))) throw e;
          payload = payload.map((r) => { const c = { ...r }; delete c[col]; return c; });
        }
      }
      done += part.length;
    }
    return done;
  };
  const counts = {}, skipped = { accounts: [], snapshots: [] };
  const ownerOf = new Map((rawA.accounts || []).map((r) => [r.username, r.owner]));
  const acctRows = [];
  for (const r of needs.accounts) {
    const owner = ownerOf.get(r.username) || authUsers.get(r.username);
    if (!owner) { skipped.accounts.push(r.username); continue; }
    acctRows.push({
      username: r.username, salt: r.salt, hash: r.hash, profile: r.profile || {},
      version: r.version, updated_at: toMs(r.updated_at), owner,
    });
  }
  counts.accounts = await upsert("account_replicas", "username", acctRows, "A 补账号");
  const uidOf = new Map((rawA.progress || []).map((r) => [r.username, r.user_id]));
  const snapRows = [];
  for (const r of needs.snapshots) {
    const uid = uidOf.get(r.username) || authUsers.get(r.username);
    if (!uid) { skipped.snapshots.push(r.username); continue; }
    snapRows.push({
      user_id: uid, username: r.username, data: r.data,
      updated_at: new Date(toMs(r.updated_at) || Date.now()).toISOString(),
    });
  }
  counts.snapshots = 0;
  for (const part of chunkByBytes(snapRows, 4 * 1024 * 1024))
    counts.snapshots += await upsert("user_progress", "user_id", part, "A 补快照");
  counts.leaderboard = await upsert("leaderboard", "username,day",
    needs.leaderboard.map((r) => ({
      username: r.username, day: r.day, month: r.month || r.day.slice(0, 7),
      total: r.total, correct: r.correct,
      updated_at: new Date(toMs(r.updated_at) || Date.now()).toISOString(),
    })), "A 补排行榜");
  counts.feedback = await upsert("feedback", "client_id",
    needs.feedback.map((r) => ({
      client_id: r.client_id, category: r.category || "问题", content: r.content,
      contact: r.contact || "", account: r.account || "", display_name: r.display_name || "",
      visitor_hash: r.visitor_hash || "", platform: r.platform === "app" ? "app" : "web",
      app_version: r.app_version || "", ip: r.ip || "", region: r.region || "",
      status: r.status || "new",
      created_at: new Date(toMs(r.created_at) || Date.now()).toISOString(),
    })), "A 补反馈");
  const statRow = (r, keyField) => ({
    [keyField]: r[keyField],
    ...(keyField === "account" ? { display_name: r.display_name || r.account } : {}),
    ip: r.ip || "", region: r.region || "", isp: r.isp || "",
    platform: r.platform === "app" ? "app" : "web", device: r.device || "",
    app_version: r.app_version || "",
    ...(keyField === "account" ? { visitor_hash: r.visitor_hash || "" } : {}),
    visits: Number(r.visits) || 0,
    first_seen: new Date(toMs(r.first_seen) || toMs(r.updated_at) || Date.now()).toISOString(),
    updated_at: new Date(toMs(r.updated_at) || Date.now()).toISOString(),
  });
  counts.user_ip = await upsert("user_ip", "account",
    needs.user_ip.map((r) => statRow(r, "account")), "A 补用户统计");
  counts.visitor_ip = await upsert("visitor_ip", "visitor_hash",
    needs.visitor_ip.map((r) => statRow(r, "visitor_hash")), "A 补游客统计");
  return { counts, skipped };
}

// ---------- 主流程 ----------
async function main() {
  const dryRun = process.argv.includes("--dry-run");
  const env = (k) => process.env[k] || DEFAULTS[k] || "";
  const secret = process.env.REPLICATE_SECRET || "";
  const serviceKey = process.env.SUPABASE_SERVICE_ROLE_KEY || process.env.SUPABASE_SECRET_KEY || "";
  if (!secret) {
    console.error("缺环境变量：REPLICATE_SECRET（值只放 Secrets/环境，不要写进文件）");
    process.exit(2);
  }
  const aBase = trimSlash(env("SUPABASE_URL"));
  let aViaFunction = false;
  const sites = {
    A: async () => {
      try {
        const data = await fetchAFunction(aBase, secret);
        aViaFunction = true;
        return data;
      } catch (e) {
        if (!serviceKey) throw e;
        console.error("A 函数 mutual-admin 不通（" + e.message + "），回落直连 PostgREST");
        return fetchA(aBase, serviceKey);
      }
    },
    B: () => fetchBC("B", trimSlash(env("B_SYNC_URL")), trimSlash(env("B_FEATURES_URL")), secret),
    C: () => fetchBC("C", trimSlash(env("C_SYNC_URL")), trimSlash(env("C_FEATURES_URL")), secret),
  };
  const data = {}, failed = [];
  for (const site of ["A", "B", "C"]) {
    try {
      data[site] = await sites[site]();
      console.log(site + " 拉取：" + KINDS.map((k) => k + "=" + data[site][k].length).join(" "));
    } catch (e) {
      failed.push(site);
      console.error(site + " 拉取失败：" + e.message +
        (/401|503|404/.test(e.message)
          ? "（查 REPLICATE_SECRET 是否已配到该台、admin 接口/mutual-admin 函数是否已部署）" : ""));
    }
  }
  const okSites = ["A", "B", "C"].filter((s) => data[s]);
  if (okSites.length < 2) {
    console.error("成功拉取的台不足两台，不写任何数据，避免拿残缺数据覆盖。");
    process.exit(1);
  }
  // 丢掉空快照（{} 不算数据，绝不拿它覆盖别台真数据）
  for (const site of okSites)
    data[site].snapshots = data[site].snapshots
      .filter((r) => r.data && typeof r.data === "object" && Object.keys(r.data).length > 0);
  const needs = { A: {}, B: {}, C: {} };
  for (const kind of KINDS) {
    const stores = {};
    for (const site of ["A", "B", "C"]) stores[site] = data[site] ? data[site][kind] : [];
    const merged = MERGERS[kind](stores);
    for (const site of ["A", "B", "C"]) needs[site][kind] = data[site] ? merged.needs[site] : [];
    console.log(kind + " 合并后 " + merged.winners.size + " 条；待补 " +
      okSites.map((s) => s + "=" + needs[s][kind].length).join(" "));
  }
  if (dryRun) {
    console.log("--dry-run：只打印计划，未写任何一台。");
    if (failed.length) { console.error("拉取失败的台：" + failed.join(",")); process.exit(1); }
    return;
  }
  let writeFailed = false;
  for (const site of okSites) {
    try {
      let counts, skipped = null;
      if (site === "A" && aViaFunction) {
        ({ counts, skipped } = await writeAFunction(aBase, secret, needs.A));
      } else if (site === "A") {
        const needAuth = needs.A.accounts.length || needs.A.snapshots.length;
        const authUsers = needAuth
          ? await fetchAuthUsers(aBase, serviceKey) : new Map();
        ({ counts, skipped } = await writeA(
          aBase, serviceKey, needs.A, data.A.raw, authUsers));
      } else if (site === "B") {
        counts = await writeBC("B", trimSlash(env("B_SYNC_URL")), trimSlash(env("B_FEATURES_URL")), secret, needs.B);
      } else {
        counts = await writeBC("C", trimSlash(env("C_SYNC_URL")), trimSlash(env("C_FEATURES_URL")), secret, needs.C);
      }
      console.log(site + " 补写完成：" + KINDS.map((k) => k + "=" + (counts[k] || 0)).join(" "));
      if (skipped && (skipped.accounts.length || skipped.snapshots.length))
        console.log("A 跳过（无 Auth 账号，靠 B/C 互备+登录 heal）：" +
          "accounts=" + skipped.accounts.slice(0, 20).join(",") +
          " snapshots=" + skipped.snapshots.slice(0, 20).join(","));
    } catch (e) {
      writeFailed = true;
      console.error(site + " 补写失败：" + e.message);
    }
  }
  if (failed.length || writeFailed) {
    console.error("互备未完全成功（拉取失败：" + (failed.join(",") || "无") +
      "，补写失败：" + (writeFailed ? "有" : "无") + "），下轮自动重试。");
    process.exit(1);
  }
  console.log("三台互备完成。");
}

// ---------- 自测：假三台断言合并 + 幂等 ----------
function selftest() {
  let n = 0;
  const ok = (name, cond) => { assert(cond, name); n++; console.log("ok -", name); };
  const acct = (u, v, t, tag) => ({ username: u, salt: "s" + tag, hash: "h" + tag,
    profile: { display_name: tag }, version: v, updated_at: t });
  // 账号：version 优先，缺失台要补，落后台要补，已最新台不补
  let m = mergeAccounts({
    A: [acct("alice", 2, 100, "a2"), acct("bob", 1, 100, "b1")],
    B: [acct("alice", 3, 90, "a3")],
    C: [acct("alice", 3, 90, "a3"), acct("carol", 1, 50, "c1")],
  });
  ok("账号 version 大者胜", m.winners.get("alice").profile.display_name === "a3");
  ok("账号待补 A=alice+carol", m.needs.A.length === 2);
  ok("账号待补 B=bob+carol", m.needs.B.length === 2);
  ok("账号待补 C=bob", m.needs.C.length === 1 && m.needs.C[0].username === "bob");
  // 同 version 比 updated_at
  m = mergeAccounts({ A: [acct("dave", 2, 200, "new")], B: [acct("dave", 2, 100, "old")], C: [] });
  ok("账号同 version 新时间胜", m.winners.get("dave").profile.display_name === "new" &&
    m.needs.B.length === 1 && m.needs.A.length === 0);
  // 快照：rev 优先于时间
  const snap = (u, rev, t, v) => ({ username: u, hash: "h" + rev, updated_at: t, data: { rev, v } });
  m = mergeSnapshots({
    A: [snap("alice", 5, 100, "a")], B: [snap("alice", 4, 999, "b")], C: [],
  });
  ok("快照 rev 大者胜", m.winners.get("alice").data.v === "a" &&
    m.needs.B.length === 1 && m.needs.C.length === 1 && m.needs.A.length === 0);
  // 排行榜：时间优先、同时间 total 大者
  const lb = (u, d, total, t) => ({ username: u, account: u, day: d, month: d.slice(0, 7),
    total, correct: total, updated_at: t });
  m = mergeLeaderboard({
    A: [lb("alice", "2026-12-24", 10, 100)],
    B: [lb("alice", "2026-12-24", 8, 200), lb("bob", "2026-12-24", 3, 100)],
    C: [lb("alice", "2026-12-24", 10, 100)],
  });
  ok("排行榜新时间胜", m.winners.get("alice\u00002026-12-24").total === 8);
  ok("排行榜待补", m.needs.A.length === 2 && m.needs.B.length === 0 && m.needs.C.length === 2);
  // 反馈：内容取最早、status 取最远、只补 status 落后/缺失台
  const fb = (id, content, status, t) => ({ client_id: id, content, status, created_at: t });
  m = mergeFeedback({
    A: [fb("fb00000001", "原内容", "new", 100)],
    B: [fb("fb00000001", "原内容", "done", 100)],
    C: [],
  });
  ok("反馈 status 取最远", m.winners.get("fb00000001").status === "done");
  ok("反馈待补 A+C 不补 B", m.needs.A.length === 1 && m.needs.B.length === 0 && m.needs.C.length === 1);
  // 统计：visits max、first_seen min、赢家字段
  const ui = (a, visits, first, t, ip) => ({ account: a, display_name: a, ip, region: "",
    isp: "", platform: "web", device: "", app_version: "", visitor_hash: "",
    visits, first_seen: first, updated_at: t });
  m = mergeUserIp({
    A: [ui("alice", 9, 50, 100, "1.1.1.1")],
    B: [ui("alice", 3, 10, 200, "2.2.2.2")],
    C: [],
  });
  const w = m.winners.get("alice");
  ok("统计赢家+visits max+first min", w.ip === "2.2.2.2" && w.visits === 9 && w.first_seen === 10);
  ok("统计待补三台（B 要补 visits max）", m.needs.A.length === 1 && m.needs.B.length === 1 && m.needs.C.length === 1);
  // 幂等：把 needs 应用回各台后再合并，待补全零
  const stores = {
    A: [acct("alice", 2, 100, "a2")], B: [acct("alice", 3, 90, "a3"), acct("bob", 1, 1, "b")], C: [],
  };
  const first = mergeAccounts(stores);
  for (const site of ["A", "B", "C"]) {
    const map = new Map(stores[site].map((r) => [r.username, r]));
    for (const row of first.needs[site]) map.set(row.username, row);
    stores[site] = [...map.values()];
  }
  const second = mergeAccounts(stores);
  ok("合并幂等：补齐后再跑待补为零",
    second.needs.A.length === 0 && second.needs.B.length === 0 && second.needs.C.length === 0);
  // 收敛回归：__guest__ 快照不互备、排行榜 account 截断等值、A 缺 visits 列不判定待补
  m = mergeSnapshots({ A: [snap("__guest__", 1, 100, "g")], B: [], C: [] });
  ok("__guest__ 快照不纳入互备", m.winners.size === 0 && m.needs.B.length === 0);
  const longAcc = "img:" + "x".repeat(200);
  m = mergeLeaderboard({
    A: [{ username: "u\u0001" + longAcc, account: longAcc, day: "2026-12-24", total: 0, correct: 0, updated_at: 100 }],
    B: [{ username: "u\u0001" + longAcc, account: longAcc.slice(0, 64), day: "2026-12-24", total: 0, correct: 0, updated_at: 100 }],
    C: [{ username: "u\u0001" + longAcc, account: longAcc.slice(0, 64), day: "2026-12-24", total: 0, correct: 0, updated_at: 100 }],
  });
  ok("排行榜 account 截断后等值不待补", m.needs.A.length === 0 && m.needs.B.length === 0 && m.needs.C.length === 0);
  const noVisits = ui("alice", null, 0, 200, "2.2.2.2");
  m = mergeUserIp({ A: [noVisits], B: [ui("alice", 7, 10, 200, "2.2.2.2")], C: [ui("alice", 7, 10, 200, "2.2.2.2")] });
  ok("A 缺 visits 列不判定待补、B/C 已齐不待补", m.needs.A.length === 0 && m.needs.B.length === 0 && m.needs.C.length === 0);
  console.log("\nselftest 全部通过（" + n + " 项）");
}

if (process.argv.includes("--selftest")) selftest();
else if (process.argv.includes("--help")) {
  console.log("用法：node tools/mutual-backup.mjs [--dry-run|--selftest]\n" +
    "环境变量：REPLICATE_SECRET（必填）、SUPABASE_SERVICE_ROLE_KEY（可选兜底）；" +
    "SUPABASE_URL/B_SYNC_URL/B_FEATURES_URL/C_SYNC_URL/C_FEATURES_URL（可选覆盖）");
} else {
  main().catch((e) => { console.error("互备失败：" + e.message); process.exit(1); });
}
