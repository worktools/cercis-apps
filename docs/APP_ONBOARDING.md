# 应用接入与 CLI 开发指南

本文面向应用开发者与本地 AI Agent，说明如何使用 `cercis` CLI、项目清单 `cercis.cirru`、增量数据库迁移与 `tests/*.cirru` 行为回归，将前后端全栈应用部署到 Cercis Apps（以 `https://cercis.topix.im` 为例）。

- Raw Markdown 地址：`https://raw.githubusercontent.com/worktools/cercis-apps/main/docs/APP_ONBOARDING.md`
- 应用级独立鉴权文档：`https://raw.githubusercontent.com/worktools/cercis-apps/main/docs/APP_AUTH.md`

## 1. 安装 CLI 与浏览器授权登录

```bash
# 从源码安装 cercis CLI
cargo install --git https://github.com/worktools/cercis-apps.git cercis-cli

# 触发浏览器网页确认授权（凭证保存在 ~/.config/cercis/credentials.json，权限 0600）
cercis login --server-url https://cercis.topix.im

# 验证当前登录身份（支持 --format json 供 AI Agent 解析）
cercis whoami
cercis whoami --format json
```

多环境可使用 `--profile <name>` 隔离凭证，避免依赖全局环境变量污染。

## 2. 域名与环境规则

假设平台基域为 `apps.topix.im`，控制台域名为 `cercis.topix.im` 与 `apps.topix.im`：

| 用途 | 域名格式 | 绑定的数据库 |
| --- | --- | --- |
| 管理控制台与控制面 API | `https://cercis.topix.im` / `https://apps.topix.im` | 平台元数据 `platform_meta.redb` |
| 应用正式主版本（Production） | `https://<slug>.apps.topix.im` | 应用持久主库 `app_<slug>_prod` |
| 隔离 CoW 预览分支（Preview） | `https://rev<seq>--<slug>.apps.topix.im` | 从主库毫秒级 `reflink` 分叉的 `app_<slug>_r<seq>` |

> 预览前缀固定为 `rev<seq>--<slug>`，保证双连字符 `--` 位于第 5 位及之后，符合 IDNA2008（RFC 5891）标签规则，可自动签发 Let's Encrypt HTTPS 证书。

## 3. 脚手架模板与项目清单：`cercis.cirru`（优先）与 `cercis.toml`（兜底）

在项目根目录运行 `cercis init` 默认生成 `cercis.cirru`（如需 TOML 可传 `--manifest-format toml`），并支持三种开箱即用的脚手架模板：

```bash
# 1. 完整全栈模板（Respo 前端 + Calcit WASI 0.2 HTTP 后端 + UnionID 迁移 + /_cercis/auth 门禁 + tests/*.cirru）
cercis init my-notes --slug my-notes --template calcit-fullstack

# 2. 纯静态 / 单页前端模板
cercis init my-spa --slug my-spa --template static-spa

# 3. 仅在现有项目中生成最小 cercis.cirru 清单
cercis init . --slug existing-app --template minimal
```

若目录中同时存在 `cercis.cirru` 与 `cercis.toml`，CLI 会报错提示仅保留一份。

```cirru
{}
  :app $ {}
    :slug |notes
    :name "|Calcit Full-Stack Notes"
    :api-prefix |/api/
  :build $ {}
    :frontend-cmd "|calcit calcit.cirru --entry web js && npx vite build"
    :frontend-dir |dist
    :wasm-cmd "|calcit calcit.cirru wasi --world http --entry http --output build/program.wasm"
    :wasm-file |build/program.wasm
    :migrations-dir |migrations
  :test $ {}
    :local-cmd "|calcit calcit.cirru --check-only"
    :health-path |/api/health
    :expect-status 200
    :scenarios-dir |tests
  :auth $ {}
    :mode |cercis-users
    :allow-signup true
    :protect-api |required
  :runtime $ {}
    :allowed-egress-origins $ []
```

## 4. 全栈部署、验证与上线闭环

```bash
# 1. 部署为隔离 CoW 预览分支（默认不直接切线上；首次部署可加 --create-if-missing）
cercis deploy --dir . --create-if-missing --summary "Add user notes filter"

# 2. 在隔离 CoW 预览分支上执行健康检查 + 全部 tests/*.cirru 行为回归，通过后自动标记 verified
cercis verify notes --revision 4 --dir .

# 3. 确认无误后原子提升为主版本（自动对主库做迁移前 CoW 备份并增量应用新迁移）
cercis promote notes 4

# 4. 如有异常，一键回滚到上一个主版本（保留线上业务数据）
cercis rollback notes
```

可选严格门禁：创建应用时传入 `--require-verified`（或通过 `PATCH /api/v1/apps/{slug}` 开启）后，未通过 `cercis verify` 的预览版本会被服务端拒绝 `promote`（返回 `409 Conflict`）。

## 5. 增量数据库迁移与破坏性变更拦截

1. 将有序 UnionID DDL 脚本放在 `migrations/` 下，按编号命名（如 `001_init.unid`、`002_add_archive.unid`）。
2. 每个数据库内维护 `_cercis_migrations (name, sha256, applied_at_ms)` 账本：
   - 已执行且 SHA-256 一致的脚本自动幂等跳过；
   - 严禁修改已上线历史脚本（校验和不匹配直接返回 `409 Conflict`），应新增编号脚本。
3. **破坏性操作静态拦截**：`drop table`、`drop type`、`truncate` 以及无 `filter`/`where` 条件的 `delete` 默认在部署前直接拦截；确需执行时必须显式传入 `--allow-destructive`。
4. **CoW 迁移前后表/行数对比（`migration_diff`）**：预览分叉执行迁移前后自动比对用户表清单与行数；若出现表消失或存量行数减少，`promote` 默认拦截，需显式 `--allow-destructive` 确认。

## 6. 行为沉淀与 CoW 回归测试（`tests/*.cirru`）

在 `tests/` 目录下按编号沉淀关键业务行为（如 `tests/01-notes-crud.cirru`）。每次 `cercis verify <slug> --revision <seq>` 都会在**自带真实存量数据的 CoW 预览库**上按序重放，不污染生产：

```cirru
{}
  :name "|notes auth gate, CRUD & legacy data compatibility"
  :steps $ []
    {} (:name "|anonymous /api/notes is blocked with 401")
      :method |GET
      :path |/api/notes
      :expect-status 401
    {} (:name "|register isolated test user via /_cercis/auth/register")
      :method |POST
      :path |/_cercis/auth/register
      :body $ {} (:username |cercis_verify_user) (:email |verify@example.com) (:password |verify-pass-1234)
      :expect-status 201
      :expect-json $ {} (:ok true)
      :capture $ {} (:token |token)
    {} (:name "|existing prod notes remain readable with Bearer token")
      :method |GET
      :path |/api/notes
      :headers $ {} (:Authorization "|Bearer {{token}}")
      :expect-status 200
      :expect-json $ {} (:ok true)
      :capture $ {} (:initial-count |notes.length)
    {} (:name "|create a regression note on isolated CoW branch")
      :method |POST
      :path |/api/notes
      :headers $ {} (:Authorization "|Bearer {{token}}")
      :body $ {} (:title "|regression-probe") (:tag |test)
      :expect-status 201
      :expect-json $ {} (:ok true)
        :note $ {} (:title "|regression-probe") (:tag |test)
    {} (:name "|note count incremented without losing legacy rows")
      :method |GET
      :path |/api/notes
      :headers $ {} (:Authorization "|Bearer {{token}}")
      :expect-status 200
      :assert-expr "|notes.length == initial-count + 1"
```

支持的字段与断言：
- `:method`：`GET` / `POST` / `PUT` / `PATCH` / `DELETE`（默认 `GET`）
- `:path` / `:headers` / `:body`：支持 `{{var}}` 插值引用前序 `:capture` 变量
- `:expect-status`：期望 HTTP 状态码（默认 `200`）
- `:expect-json`：局部递归匹配，响应包含额外字段不影响断言
- `:capture`：点路径提取（支持数组下标如 `notes.0.title` 与 `.length`）
- `:assert-expr`：支持 `==`、`!=`、`>=`、`>`、`<=`、`<` 及整数 `+` / `-` 运算
- **生产防误写守卫**：不带 `--revision` 对线上主版本执行含写操作（`POST`/`PUT`/`PATCH`/`DELETE`）的用例时，CLI 默认拒绝执行，防止误写生产数据。

## 7. 数据库排障、错误聚合、环境变量与运行日志

```bash
# 查看主库或指定 CoW 预览分支的用户表与当前行数（自动隐藏平台内建 _cercis_* 表）
cercis db tables notes
cercis db tables notes --revision 4

# 执行 UnionID 查询（默认强制只读拦截；仅 Owner/Admin 显式加 --write 才允许写操作并记入审计日志）
cercis db query notes "from notes | take 10"
cercis db query notes "from notes" --revision 4

# 查看某应用通过 /_cercis/auth/* 注册的独立终端用户列表
cercis db users notes

# 查看聚合的高优异常（WASI 5xx / Trap / 15s 超时 / 前端未捕获 JS 异常）
cercis errors notes --limit 20
cercis errors

# 设置加密环境变量与允许 WASI 后端访问的外部域名白名单
cercis env set notes OPENAI_API_KEY=sk-... --allow-egress https://api.openai.com

# 查看某应用（或指定预览分支）最近的 WASI HTTP 请求与 stderr 日志
cercis logs notes --revision 4 --limit 30

# 查看/固定/清理预览版本
cercis rev list notes
cercis rev pin notes 4
cercis rev delete notes 3
cercis rev prune notes --keep 3

# 单应用 CoW 数据库快照、导出与毫秒级时间点回退（恢复前自动留一份安全快照）
cercis db snapshot-create notes --label before-release
cercis db snapshots notes
cercis db export notes notes
cercis db restore notes <snapshot_name>

# 轻量实时排障（7 项全链路体检 + 带 x-cercis-request-id 的请求追踪与 WASI stderr 关联）
cercis doctor notes
cercis doctor notes --revision 6
cercis trace notes /api/health
cercis trace notes /api/notes --app-token cercis_u_...
cercis logs notes --request-id <req_id>

# 内嵌离线开发/Agent 契约速查（含 UnionID 语法、鉴权与 CDN 规范）
cercis docs --contract
cercis docs --unid

# 一键部署并自动验证、浏览器直达、Shell 自动补全
cercis deploy --dir . --verify
cercis open notes
cercis open notes --revision 7
cercis completions zsh > ~/.zfunc/_cercis

# 模板版本追踪与安全升级（三方哈希比对，绝不覆盖用户改过的业务文件）
cercis template list
cercis template status --dir .
cercis template upgrade --dir .          # dry-run 预览
cercis template upgrade --dir . --apply  # 仅升级未改动的脚手架与缺失文件

# 本地零配置全栈联调（自动拉起本地 UnionID + 热重载 WASI 0.2 + 模拟鉴权 + Vite 代理）
cercis dev --dir .
cercis dev --dir . --port 8788 --dev-user alice --dev-role admin

# 应用级定时任务（在 cercis.cirru 中声明 :schedules，按间隔触发 WASI /_cercis/cron/<name>）
cercis cron list notes
cercis cron sync --dir .
cercis cron run notes daily-cleanup --revision 7
```

在 `cercis.cirru` 中声明定时任务示例（最小间隔 `30s`，支持 `s` / `m` / `h` / `d`）：

```cirru
:schedules $ []
  {} (:name |daily-cleanup)
    :every |24h
    :path |/_cercis/cron/daily-cleanup
```

平台定时触发时会自动注入可信请求头 `x-cercis-cron-name`、`x-cercis-user-role: system` 与 `x-cercis-request-id: cron_...`，外网直接访问 `/_cercis/cron/*` 会被网关拦截返回 `403`。

## 8. 前端静态资源 COS / CDN（`/cercis/<slug>/`）授权直传与路径预检

平台全局共享同一个对象存储桶（`tiye-cn-1306748783`）与全局 CDN 域名（如 `https://cos-sh.tiye.me`），并在 `/cercis/` 下按应用自动隔离路径为 **`cercis/<slug>/...`**（对应完整 CDN 前缀 `https://cos-sh.tiye.me/cercis/<slug>/`）。

本地构建前端时，`dist/index.html` 直接引用该应用的 CDN 地址，CLI 在上传前会自动校验 HTML 中的资源路径，防止漏配 `VITE_BASE_URL`、写错其他应用 slug 或缺漏构建产物导致线上 404：

```bash
# 1. 查看平台全局 CDN 状态及当前应用的专属 CDN 地址与构建配置指引
cercis cdn status --slug notes
cercis cdn guide notes

# 2. 本地构建并在上传前执行 HTML 资源路径与产物完整性预检
VITE_BASE_URL="https://cos-sh.tiye.me/cercis/notes/" npx vite build --base="https://cos-sh.tiye.me/cercis/notes/"
cercis cdn check notes --dir .

# 3. 向服务端申请 /cercis/<slug>/ 下的短期预签名 PUT 地址并直传文件
cercis cdn presign notes ./dist/assets/index.js
cercis cdn put "<upload_url>" ./dist/assets/index.js

# 4. 一步完成“HTML 路径预检 + 申请授权地址 + 并发推送静态资源（相同 SHA-256 自动跳过）”
cercis cdn push notes ./dist

# 5. cercis deploy 全自动闭环：
#    执行 :frontend-cmd 时自动注入 VITE_BASE_URL="https://cos-sh.tiye.me/cercis/<slug>/"，
#    自动校验 dist/index.html 的 CDN 引用路径并将非 HTML 静态资源直传至 /cercis/<slug>/
cercis deploy --dir .
```

在 `cercis.cirru` 中推荐将 `:frontend-cmd` 写为：

```cirru
:build $ {}
  :frontend-cmd "|calcit calcit.cirru --entry web js && npx vite build --base=${VITE_BASE_URL:-/}"
  :frontend-dir |dist
```

前端页面也可将 `window.onerror` / `unhandledrejection` 上报至同域内置端点 `POST /_cercis/telemetry/error`（JSON `{"message":"...","path":location.pathname}`），错误会与后端 WASI 5xx / Trap 一并出现在 `cercis errors <slug>` 及管理控制台中。

WASI 后端运行时自动注入以下只读环境变量：
- `UNIONID_URL`、`UNIONID_TOKEN`（自动指向当前主库或当前 CoW 预览库）
- `CERCIS_APP_SLUG`、`CERCIS_REVISION`、`CERCIS_ENV`（`production` 或 `preview`）

## 限制

- WASI 后端组件需符合标准 `wasi:http/proxy@0.2.x`，单次请求硬超时为 15 秒（超时自动中止实例并返回 `504 Gateway Timeout`），且默认仅允许出站访问内置 `unionid` 与 `--allow-egress` 显式声明的源站。
- 单次部署请求体（前端 `tar.gz` + WASI `.wasm`）上限为 32 MiB，预览分支默认 TTL 为 72 小时（可用 `--ttl-hours 0` 或 `cercis rev pin` 保留）。
