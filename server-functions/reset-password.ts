// reset-password v4 = 仅密保找回（邮箱找回已删除）
// 保留 lookup（查问题）、save（设置密保）、reset（答对重置），含账号+IP双维度限流、加盐 PBKDF2（兼容旧 SHA-256 并自动升级）、全量分页查找用户。
import { createClient } from "jsr:@supabase/supabase-js@2";
const cors={"Access-Control-Allow-Origin":"*","Access-Control-Allow-Headers":"authorization, x-client-info, apikey, content-type","Access-Control-Allow-Methods":"POST, OPTIONS"};
const json=(o:any,s=200)=>Response.json(o,{status:s,headers:cors});
const PBKDF2_ITERS=100000;
function b64enc(bytes:Uint8Array){let s="";for(let i=0;i<bytes.length;i++)s+=String.fromCharCode(bytes[i]);return btoa(s);}
function b64dec(str:string){const s=atob(str);const out=new Uint8Array(s.length);for(let i=0;i<s.length;i++)out[i]=s.charCodeAt(i);return out;}
function timingSafeEqual(a:string,b:string){
  if(a.length!==b.length)return false;
  let diff=0;
  for(let i=0;i<a.length;i++)diff|=a.charCodeAt(i)^b.charCodeAt(i);
  return diff===0;
}
async function sha256(t:string){const b=await crypto.subtle.digest("SHA-256",new TextEncoder().encode(t));return [...new Uint8Array(b)].map(x=>x.toString(16).padStart(2,"0")).join("");}
async function hashAnswer(answer:string,saltB64?:string){
  const salt=saltB64||b64enc(crypto.getRandomValues(new Uint8Array(16)));
  const key=await crypto.subtle.importKey("raw",new TextEncoder().encode(answer),"PBKDF2",false,["deriveBits"]);
  const bits=await crypto.subtle.deriveBits({name:"PBKDF2",hash:"SHA-256",salt:b64dec(salt),iterations:PBKDF2_ITERS},key,256);
  return `pbkdf2-sha256:${PBKDF2_ITERS}:${salt}:${b64enc(new Uint8Array(bits))}`;
}
async function verifyAnswer(answer:string,stored:string){
  try{return await verifyAnswerInner(answer,stored);}catch(_){return {ok:false,legacy:false};}
}
async function verifyAnswerInner(answer:string,stored:string){
  if(!stored)return {ok:false,legacy:false};
  if(stored.startsWith("pbkdf2-sha256:")){
    const parts=stored.split(":");
    if(parts.length!==4)return {ok:false,legacy:false};
    const iters=Number(parts[1]), salt=parts[2];
    if(!Number.isFinite(iters)||iters<10000||iters>500000||!salt)return {ok:false,legacy:false};
    const key=await crypto.subtle.importKey("raw",new TextEncoder().encode(answer),"PBKDF2",false,["deriveBits"]);
    const bits=await crypto.subtle.deriveBits({name:"PBKDF2",hash:"SHA-256",salt:b64dec(salt),iterations:iters},key,256);
    const got=`pbkdf2-sha256:${iters}:${salt}:${b64enc(new Uint8Array(bits))}`;
    return {ok:timingSafeEqual(got,stored),legacy:false};
  }
  // 兼容旧版无盐 SHA-256，校验通过后自动升级为加盐 PBKDF2
  const leg=await sha256(answer);
  return {ok:timingSafeEqual(leg,stored),legacy:true};
}
function svc(){const k=Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")||JSON.parse(Deno.env.get("SUPABASE_SECRET_KEYS")||"{}").default;return createClient(Deno.env.get("SUPABASE_URL")!,k);}
async function authUser(sb:any,req:Request,username:string){
  const token=(req.headers.get("authorization")||"").replace(/^Bearer\s+/i,"");
  if(!token)return null;
  const {data:{user},error}=await sb.auth.getUser(token);
  if(error||!user||user.email!==`${username}@danzhao.local`)return null;
  return user;
}
async function findUserByEmail(sb:any,email:string){
  let page=1;
  const perPage=1000;
  while(page<=50){
    const {data,error}=await sb.auth.admin.listUsers({page,perPage});
    if(error||!data?.users?.length)return null;
    const hit=data.users.find((u:any)=>u.email===email);
    if(hit)return hit;
    if(data.users.length<perPage)return null;
    page++;
  }
  return null;
}
Deno.serve(async(req)=>{
 if(req.method==="OPTIONS")return new Response("ok",{headers:cors});
 if(req.method!=="POST")return json({error:"method not allowed"},405);
 try{
  const body=await req.json(); const action=body.action||"reset"; const username=String(body.username||"").trim();
  if(!/^[A-Za-z0-9_]{3,16}$/.test(username))return json({error:"账号格式不对"},400);
  const sb=svc(); const ip=(req.headers.get("cf-connecting-ip")||(req.headers.get("x-forwarded-for")||"").split(",")[0]||req.headers.get("x-real-ip")||"").trim().slice(0,45);
  if(action==="lookup"){
    const {data}=await sb.from("recovery").select("question").eq("username",username).maybeSingle();
    return json({question:data?.question||null});
  }
  if(action==="save"){
    if(!await authUser(sb,req,username))return json({error:"只能设置自己的安全问题"},403);
    const question=String(body.question||"").trim(), answer=String(body.answer||"").trim();
    if(!question||question.length>100||!answer||answer.length>100)return json({error:"问题或答案不完整"},400);
    const {error:e}=await sb.from("recovery").upsert({username,question,answer_hash:await hashAnswer(answer),updated_at:new Date().toISOString()},{onConflict:"username"});
    if(e)return json({error:"保存失败"},500);
    return json({ok:true});
  }
  if(action==="reset"){
    const answer=String(body.answer||"").trim(), newPassword=String(body.newPassword||"");
    if(!answer||answer.length>100||newPassword.length<6||newPassword.length>128)return json({error:"参数不完整或密码长度不对"},400);
    const since=new Date(Date.now()-15*60*1000).toISOString();
    const {count:userFails}=await sb.from("recovery_attempts").select("id",{count:"exact",head:true}).eq("username",username).eq("ok",false).gte("created_at",since);
    if((userFails||0)>=5)return json({error:"尝试太多次，请15分钟后再试"},429);
    if(ip){
      const {count:ipFails}=await sb.from("recovery_attempts").select("id",{count:"exact",head:true}).eq("ip",ip).eq("ok",false).gte("created_at",since);
      if((ipFails||0)>=15)return json({error:"当前网络尝试太多次，请15分钟后再试"},429);
    }
    const {data:rec}=await sb.from("recovery").select("answer_hash").eq("username",username).maybeSingle();
    const chk=rec?await verifyAnswer(answer,rec.answer_hash):{ok:false,legacy:false};
    await sb.from("recovery_attempts").insert({username,ip,ok:chk.ok});
    if(!rec)return json({error:"该账号未设置安全问题"},404);
    if(!chk.ok)return json({error:"安全问题答案不对"},403);
    const user=await findUserByEmail(sb,`${username}@danzhao.local`);
    if(!user)return json({error:"账号不存在"},404);
    const {error}=await sb.auth.admin.updateUserById(user.id,{password:newPassword});
    if(error)return json({error:"重置失败"},500);
    if(chk.legacy){
      try{await sb.from("recovery").update({answer_hash:await hashAnswer(answer),updated_at:new Date().toISOString()}).eq("username",username);}catch(_){}
    }
    return json({ok:true});
  }
  return json({error:"unknown action"},400);
 }catch(e){console.error(e);return json({error:"服务器错误"},500);}
});
