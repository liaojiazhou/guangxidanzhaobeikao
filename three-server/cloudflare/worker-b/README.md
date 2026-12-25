# B 台第二入口（独立 Worker）部署说明

## 这是什么
B 台原来只有官网一个入口 `danzhao-beikao.pages.dev/api/sync|features`（Pages Functions + D1）。
本目录把同一套 sync + features 逻辑合并成一个独立 Worker，绑**同一个 D1**，
路由保持 `/api/sync/*` 与 `/api/features/*` 不变。部署后 B 台双入口：

- 入口 0（官网）：`https://danzhao-beikao.pages.dev/api/sync` / `.../api/features`
- 入口 1（直连）：`https://danzhao-b.<你的子域>.workers.dev/api/sync` / `.../api/features`

客户端已预埋直连域名 `https://danzhao-b.liaojiazhou.workers.dev`（index.html 里
`SYNC_B_DIRECT` / `FEAT_B_DIRECT` 两行常量）。**部署时 Worker 名字必须叫 `danzhao-b`，
且账号 workers.dev 子域必须是 `liaojiazhou`**，域名才对得上；子域不同就改客户端那两行常量。
官网挂了自动切直连、直连挂了切回官网，同库数据不丢。部署前客户端试直连会失败并自动
切回官网，不影响使用（读竞速、写顺序切换，4xx 不切换）。

## 文件
- `worker.js`：合并成品（build.mjs 从 `../functions/api/sync/[[path]].js` 与
  `../functions/api/features/[[path]].js` 原样生成，两份各包一层作用域防同名冲突）。勿手改。
- `build.mjs`：改了 Pages 那两份源码后跑 `node build.mjs` 重新生成 worker.js，再重新部署。
- `simulate.mjs`：本地假 env/假 D1 模拟（`node simulate.mjs`，12 项全过才算好）。
- `wrangler.toml`：命令行部署模板（database_id 占位，从控制台抄）。

## 绑定与环境变量（值只填控制台，绝不写进任何文件）
- D1 绑定：变量名 `DB`，绑官网 Pages 正在用的同一个数据库（不要新建空库！）。
- 必填（与官网 Pages 现有值**完全相同**，从 Pages 项目 Settings → Variables and Secrets 对照抄）：
  - `TOKEN_SECRET`（自有令牌，B/C 同一把；填错则直连入口不认现有令牌）
  - `REPLICATE_SECRET`（复制/补写校验）
  - `SB_ANON_KEY`（A 台令牌兼容）
  - `ARK_API_KEY`（豆包打分；代码也认 `DOUBAO_API_KEY`，二选一，与官网一致即可）
- 按官网现状同步（官网有就填、没有可不填）：
  - `DOUBAO_DAILY_TOKEN_LIMIT`（豆包每日 token 上限；不填默认 490000）
  - `DOUBAO_DAILY_CALL_LIMIT`（不填默认 1000）、`DOUBAO_MODEL`（不填用默认模型）
  - `ZHIPU_API_KEY`、`BAILU_API_KEY`（features 打分备用 provider）
  - `ADMIN_USERNAME_SHA256`（不填回退客户端公开 OWNER_HASH）
- 注意豆包限额计数存在同一 D1 的 `ai_usage` 表，官网与直连共用一份计数，不会双倍额度。

## 控制台部署步骤（主会话浏览器做）
1. Cloudflare 控制台 → Workers & Pages → Create → Workers → Create Worker，
   名字填 `danzhao-b`，先 Deploy 占位版。
2. 进该 Worker → Edit code，把 `worker.js` 全文粘贴覆盖 → Deploy。
   （或本地 `wrangler deploy`：先把 wrangler.toml 里 database_name/database_id 填好。）
3. Worker → Settings → Bindings → Add → D1 database：变量名 `DB`，
   选官网 Pages 绑的同一个库 → 保存/部署。
4. Worker → Settings → Variables and Secrets：按上表逐个加（密钥类选 Secret 类型），
   值从官网 Pages 项目同名变量对照抄 → 保存/部署。
5. 确认 workers.dev 子域：Worker 概览页 URL 应为 `danzhao-b.liaojiazhou.workers.dev`；
   不是这个子域就改客户端 `SYNC_B_DIRECT`/`FEAT_B_DIRECT` 两行再打包。

## 部署后验证（浏览器打开或 curl）
- `https://danzhao-b.liaojiazhou.workers.dev/` → `{"ok":true,"server":"B","entry":"worker-direct",...}`
- `.../api/sync/health` → `protocol:2`、`db:true`、`auth.ownAccounts/token/aToken/replicate` 全 true
  （ownAccounts 为 false 说明绑错库/表没迁移，先停下核对 D1）。
- `.../api/features/health` → `features:["leaderboard","feedback","stats","grade"]`、`db:true`
- POST `.../api/features/grade` body `{"ping":true,"provider":"doubao"}` → `configured:true`
- 真机装新包 → 设置里 B 台测速应显示「双入口自动切换（当前官网/直连）」且能测出 ms；
  再把官网入口临时改错或断官网验证能切直连（可选，改前记原值）。

## 还差什么（本地已做完、部署待主会话）
- 本地：worker.js 合并完成、node 语法检查过、假 env/db 模拟 12 项全过（含注册/登录/push/pull）。
- 待部署：控制台建 Worker、绑 D1、填变量、按上表验证 URL（需登录 Cloudflare，本子任务无浏览器）。
- 待确认：账号 workers.dev 子域是否确为 `liaojiazhou`；不是则改客户端两行常量。
