// 广西单招备考 grade-answer v2：AI打分 + explain/advice（讲题默认白鹿快，智谱12秒超时快速回退）
// 讲题 {action:"explain",provider,question:{text,options,answer,chosen,explain,ask}} -> {text,provider,model,fallback}
// 建议 {action:"advice",provider,stats,detail} -> {text,provider,model,fallback}
// 部署：Supabase Edge Function 名 grade-answer，Verify JWT 关闭（与旧版一致）
// 密钥：只放函数环境变量 ZHIPU_API_KEY / BAILU_API_KEY，不进软件包、不进仓库
// 请求 {provider?:"zhipu"|"bailu", items:[{subj,title,material,subs:[{q,points,reference,rubric:[],answer,sketch}]}]}
//   指定 provider 就先用它，失败自动回退另一个；不指定保持现状：智谱主打分、
//   含草图图片直接走白鹿、智谱失败回退白鹿 bailu-auto。
// 探测 {ping:true, provider} -> {ok:true,pong:true,provider,model,configured}，不调用模型。
// 返回 {grades:[{score,subs:[{score,comment}],provider,model}],provider,model,fallback}
//   provider/model 是实际用的（回退时与请求的不同，fallback=true），顺序与请求一致。
import { createClient } from "jsr:@supabase/supabase-js@2";
const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};
const json = (o: any, s = 200) => Response.json(o, { status: s, headers: cors });
const RATE_BUCKET = new Map<string, number[]>();
function checkRate(key: string, limit: number, windowMs: number) {
  const now = Date.now();
  const arr = (RATE_BUCKET.get(key) || []).filter((t) => now - t < windowMs);
  if (arr.length >= limit) return false;
  arr.push(now);
  RATE_BUCKET.set(key, arr);
  if (RATE_BUCKET.size > 5000) {
    for (const [k, v] of RATE_BUCKET) if (!v.length || now - v[v.length - 1] > windowMs) RATE_BUCKET.delete(k);
  }
  return true;
}
function getReqIp(req: Request) {
  const cands = [
    req.headers.get("cf-connecting-ip") || "",
    (req.headers.get("x-forwarded-for") || "").split(",")[0],
    req.headers.get("x-real-ip") || "",
  ];
  for (const c of cands) { const ip = String(c).trim().slice(0, 45); if (/^[0-9A-Fa-f:.]+$/.test(ip)) return ip; }
  return "unknown";
}
async function verifyJwt(req: Request) {
  const token = (req.headers.get("authorization") || "").replace(/^Bearer\s+/i, "");
  const url = Deno.env.get("SUPABASE_URL") || "";
  const key = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") || (() => { try { return JSON.parse(Deno.env.get("SUPABASE_SECRET_KEYS") || "{}").default || ""; } catch { return ""; } })();
  if (!token || !url || !key) return null;
  try {
    const sb = createClient(url, key);
    const { data: { user }, error } = await sb.auth.getUser(token);
    return error || !user ? null : user;
  } catch { return null; }
}
type Provider = "zhipu" | "bailu";
const ZHIPU_MODEL = "glm-4.7-flash";
const ZHIPU_API = "https://open.bigmodel.cn/api/paas/v4/chat/completions";
const BAILU_MODEL = "bailu-auto";
const BAILU_API = "https://bailucode.com/openapi/v1/chat/completions";
const MODEL_OF: Record<Provider, string> = { zhipu: ZHIPU_MODEL, bailu: BAILU_MODEL };

function clean(v: unknown, max: number) {
  return String(v ?? "").replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, "").trim().slice(0, max);
}
function clampScore(v: unknown, pts: number) {
  const n = Number(v);
  if (!isFinite(n)) return 0;
  return Math.max(0, Math.min(pts, Math.round(n * 2) / 2));
}
function parseJSON(text: string) {
  const t = String(text || "").trim().replace(/^```(?:json)?\s*/i, "").replace(/\s*```$/, "");
  try { return JSON.parse(t); } catch { /* 继续截取 */ }
  const a = t.indexOf("{"), b = t.lastIndexOf("}");
  if (a >= 0 && b > a) return JSON.parse(t.slice(a, b + 1));
  throw new Error("bad json");
}
async function fetchJSON(url: string, init: RequestInit, timeoutMs: number) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const r = await fetch(url, { ...init, signal: ctrl.signal });
    const data = await r.json().catch(() => null);
    if (!r.ok) throw new Error(`http ${r.status} ${data?.error?.code || data?.error?.type || ""}`);
    return data;
  } finally { clearTimeout(timer); }
}

function buildPrompt(item: any) {
  const subs = Array.isArray(item?.subs) ? item.subs.slice(0, 8) : [];
  if (!subs.length) throw new Error("no subs");
  const lines = subs.map((s: any, i: number) =>
    `第${i + 1}小题（满分${Number(s.points) || 0}分）：${clean(s.q, 500)}\n` +
    `参考答案：${clean(s.reference, 800)}\n` +
    `得分点：${(Array.isArray(s.rubric) ? s.rubric : []).map((x: any) => clean(x, 120)).join("；")}\n` +
    `学生答案：${clean(s.answer, 1500) || "（没写）"}${s.sketch ? "\n（附草图图片，见下）" : ""}`
  ).join("\n\n");
  const prompt =
    `你是广西单招职业适应性测试综合探究题的阅卷老师。按得分点严格打分：答到得分点才给分，意思对即可、不要求原文；没写或写错给0分；分数可以是0.5的倍数，不得超过每小题满分。\n` +
    `题目：${clean(item.title, 200)}\n材料：${clean(item.material, 2500)}\n\n${lines}\n\n` +
    `只输出JSON，不要解释：{"subs":[{"score":数字,"comment":"一句话点评，不超过60字，指出答到/漏掉什么"}]}，subs共${subs.length}项，顺序与小题一致。`;
  const sketches = subs.map((s: any) => clean(s.sketch, 2000000)).filter((x: string) => x.startsWith("data:image/"));
  return { subs, prompt, sketches };
}

async function callGLM(key: string, prompt: string, sketches: string[], timeoutMs = 45000, maxTokens = 1536) {
  const userContent: any = sketches.length
    ? [{ type: "text", text: prompt }, ...sketches.slice(0, 3).map((url: string) => ({ type: "image_url", image_url: { url } }))]
    : prompt;
  const send = (content: any) => fetchJSON(ZHIPU_API, {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: `Bearer ${key}` },
    body: JSON.stringify({
      model: ZHIPU_MODEL,
      messages: [{ role: "user", content }],
      temperature: 0.1,
      max_tokens: maxTokens,
      thinking: { type: "disabled" },
      response_format: { type: "json_object" },
    }),
  }, timeoutMs);
  let data: any;
  try {
    data = await send(userContent);
  } catch (e) {
    if (!sketches.length) throw e;
    // 模型不收图片时退回纯文字再试一次，草图小题按文字答案打分
    data = await send(prompt);
  }
  const content = data?.choices?.[0]?.message?.content;
  if (!content) throw new Error("glm empty");
  return parseJSON(content);
}

async function callBailu(key: string, prompt: string, sketches: string[], timeoutMs = 90000, maxTokens = 4096) {
  const content: any = sketches.length
    ? [{ type: "text", text: prompt }, ...sketches.slice(0, 3).map((url: string) => ({ type: "image_url", image_url: { url } }))]
    : prompt;
  const send = (c: any) => fetchJSON(BAILU_API, {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: `Bearer ${key}` },
    body: JSON.stringify({ model: BAILU_MODEL, max_tokens: maxTokens, temperature: 0.1, messages: [{ role: "user", content: c }] }),
  }, timeoutMs);
  let data: any;
  try { data = await send(content); } catch (e) { if (!sketches.length) throw e; data = await send(prompt); }
  const text = data?.choices?.[0]?.message?.content || "";
  if (!text) throw new Error("bailu empty");
  return parseJSON(text);
}

async function gradeItem(keys: Record<Provider, string>, item: any, requested: Provider | "") {
  const { subs, prompt, sketches } = buildPrompt(item);
  const order: Provider[] = requested === "bailu" ? ["bailu", "zhipu"]
    : requested === "zhipu" ? ["zhipu", "bailu"]
    : sketches.length ? ["bailu", "zhipu"] : ["zhipu", "bailu"];
  let lastErr: unknown = null;
  for (const provider of order) {
    const key = keys[provider];
    if (!key) { lastErr = new Error(`${provider} key not set`); continue; }
    try {
      const out = provider === "zhipu"
        ? await callGLM(key, prompt, sketches)
        : await callBailu(key, prompt, sketches);
      const arr = Array.isArray(out?.subs) ? out.subs : [];
      if (arr.length !== subs.length) throw new Error("subs mismatch");
      const graded = subs.map((s: any, i: number) => ({
        score: clampScore(arr[i]?.score, Number(s.points) || 0),
        comment: clean(arr[i]?.comment, 160),
      }));
      return {
        score: graded.reduce((a: number, x: any) => a + x.score, 0),
        subs: graded,
        provider,
        model: MODEL_OF[provider],
        fallback: provider !== order[0],
      };
    } catch (e) { lastErr = e; }
  }
  throw lastErr instanceof Error ? lastErr : new Error("grade failed");
}

async function callText(keys: Record<Provider,string>, prompt: string, requested: Provider|"") {
  // 讲题/建议默认白鹿（实测更快成功）；选智谱也只等12秒，超时立刻回退白鹿
  const order: Provider[] = requested==="zhipu" ? ["zhipu","bailu"] : ["bailu","zhipu"];
  let lastErr: unknown = null;
  for (const provider of order) {
    const key = keys[provider]; if (!key) continue;
    try {
      const out = provider==="zhipu" ? await callGLM(key, prompt, [], 12000, 700) : await callBailu(key, prompt, [], 30000, 800);
      const text = clean(out?.text, 2000);
      if (!text) throw new Error("empty text");
      return { text, provider, model: MODEL_OF[provider], fallback: provider!==order[0] };
    } catch(e){ lastErr=e; }
  }
  throw lastErr instanceof Error ? lastErr : new Error("ai failed");
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });
  if (req.method !== "POST") return json({ error: "method not allowed" }, 405);
  const keys: Record<Provider, string> = {
    zhipu: Deno.env.get("ZHIPU_API_KEY") || "",
    bailu: Deno.env.get("BAILU_API_KEY") || "",
  };
  try {
    const rawText = await req.text();
    if (rawText.length > 10 * 1024 * 1024) return json({ error: "payload too large" }, 413);
    const body = JSON.parse(rawText || "{}");
    const requested: Provider | "" = body?.provider === "bailu" ? "bailu"
      : body?.provider === "zhipu" ? "zhipu" : "";
    if (body?.ping) {
      const provider = requested || "zhipu";
      return json({ ok: true, pong: true, provider, model: MODEL_OF[provider], configured: !!keys[provider] });
    }
    // 默认要求登录令牌防匿名盗刷；如需临时放开游客，可在环境变量设 ALLOW_ANON_GRADE=true
    const allowAnon = (Deno.env.get("ALLOW_ANON_GRADE") || "").toLowerCase() === "true";
    const user = await verifyJwt(req);
    if (!allowAnon && !user) return json({ error: "unauthorized" }, 401);
    const rateKey = user ? `u:${user.id}` : `ip:${getReqIp(req)}`;
    if (!checkRate(rateKey, 20, 10 * 60 * 1000)) return json({ error: "too many requests" }, 429);
    if (body?.action === "explain" || body?.action === "advice") {
      if (!keys.zhipu && !keys.bailu) return json({ error: "no api key set" }, 500);
      let prompt = "";
      if (body.action === "explain") {
        const q = body.question || {};
        prompt = "你是广西单招职业适应性测试老师，用中文给学生讲题，通俗简短（300字内）：先说为什么选正确答案，再说学生选的为什么不对（选对就夸一句并给记忆法），最后给一句口诀。" +
          (q.ask ? "学生追问：" + clean(q.ask,200) + "，重点回答追问。" : "") +
          "\n题目：" + clean(q.text,800) + "\n选项：" + (Array.isArray(q.options)?q.options.map((x:any)=>clean(x,200)).join("；"):"") +
          "\n正确答案：" + clean(q.answer,200) + "\n学生选择：" + clean(q.chosen,200) + "\n原解析：" + clean(q.explain,800) +
          "\n只输出JSON：{\"text\":\"讲解\"}";
      } else {
        prompt = "你是广西单招备考老师。根据学生各科错题数和正确率，用中文给学习建议（300字内）：指出最弱科目、每天1.5小时怎么分配、先补什么、错题怎么重做，具体可执行。" +
          "\n错题统计：" + clean(body.stats,500) + "\n各科详情：" + clean(body.detail,800) +
          "\n只输出JSON：{\"text\":\"建议\"}";
      }
      return json(await callText(keys, prompt, requested));
    }
    if (!keys.zhipu && !keys.bailu) return json({ error: "no api key set" }, 500);
    const items = Array.isArray(body?.items) ? body.items.slice(0, 8) : [];
    if (!items.length) return json({ error: "no items" }, 400);
    // 最多 3 道并行，兼顾速度和免费档并发限制；任一失败整体报错，前端保留原分数
    const grades: any[] = new Array(items.length);
    let next = 0;
    async function worker() {
      while (next < items.length) {
        const i = next++;
        grades[i] = await gradeItem(keys, items[i], requested);
      }
    }
    await Promise.all([worker(), worker(), worker()]);
    const providers = [...new Set(grades.map((g) => g.provider))];
    const provider = providers.length === 1 ? providers[0] : grades[0].provider;
    return json({
      grades,
      provider,
      model: MODEL_OF[provider as Provider],
      fallback: grades.some((g) => g.fallback) || providers.length > 1,
    });
  } catch (e) {
    return json({ error: "grade failed", detail: String((e as Error)?.message || e).slice(0, 200) }, 502);
  }
});
