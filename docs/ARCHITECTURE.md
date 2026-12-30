# `worktools/cercis-apps` 单机轻量版详细架构与技术规范（v2）

> **核心定位**：运行在单台 Linux 虚拟机（如腾讯云 CVM）上的轻量全栈快照应用平台。以 **前端静态产物 + 标准 WASI 0.2 HTTP 后端组件 + 独立 UnionID 数据库（CoW 分支）** 为最小原子交付单元（Revision），支持多版本同时在线预览、主版本数据跨版本延续、毫秒级回滚与全链路 Scale-to-0。

---

## 1. 已确认核心决策汇总

| 决策项 | 选定方案 | 关键约束与演进策略 |
| :--- | :--- | :--- |
| **1. WASI 后端规范** | **社区标准 `wasi:http/proxy@0.2.x`**（`incoming-handler` + 受控 `outgoing-handler` + `wasi:cli/environment`） | `calcit wasi --world http` 已原生生成标准 `0.2.12` Component（自动将 `unionid.calcit` 的 `calcit:http/upstream` 静态组合为标准 `outgoing-handler`），同时天然兼容 Rust / TinyGo / MoonBit / JS 组件。`json-over-wasi` 仅列为远期兜底预案，首期不引入非标 ABI。 |
| **2. 域名与 DNSPod 路由** | **独立二级域下的单层泛域名**：`apps.<root>`（控制台）+ `*.apps.<root>`（应用与预览） | 预览域名采用双连字符单层标签 `r<seq>--<app>.apps.<root>`，**仅需 2 条 DNSPod 解析记录与 1 张泛域名证书**，与现有 `timegrass.topix.im`、`copyboard.topix.im` 等一级子域名 **100% 零冲突**，且新增应用/版本无需调用 DNSPod API。 |
| **3. 前端静态存储** | **`BlobStore` Trait 抽象，首期本机内容寻址目录直出** | 代码与配置中明确预留 `TODO(storage-cos-s3)` 扩展点，后续按需平滑切换腾讯云 COS / S3 + CDN。 |
| **4. 控制台与交互重心** | **CLI 本地工作流为主 + 轻量 Respo 网页授权与 WebMCP 面板** | 本地通过 `cercis login` 触发浏览器网页确认授权（Device Code + Loopback 唤醒），凭据独立保存在 `~/.config/cercis/credentials.json`（`0600`，按 server profile 隔离，不与本地其他环境变量 Token 混用）；日常提交、分支预览、冒烟验证（`cercis verify`）、Promote/Rollback 主要由 `cercis` CLI（支持 `--format json`）完成；网页端（Respo + Calcit）聚焦**登录、CLI 授权确认、清晰状态/日志只读总览**，并将管理变更操作大量通过 **`respo-webmcp` 工具集**暴露给浏览器端 Agent。 |

---

## 2. 总体架构与 DNSPod 无冲突泛域名设计

### 2.1 单机拓扑图

```mermaid
flowchart TB
    Client["浏览器 / cercis CLI / AI Agent"] --> TLS["Caddy 或 Nginx (终止 TLS: apps.topix.im & *.apps.topix.im)"]
    TLS -->|"Host + X-Forwarded-Proto"| Gateway["cercis-server (Rust + Axum 单进程: 控制面 + 数据面网关)"]

    subgraph VM["腾讯云 Linux CVM (ext4 根盘 + XFS reflink=1 数据卷)"]
        Gateway -->|"Host == apps.topix.im"| Console["控制面 API (/api/v1/*) + Respo Web 控制台"]
        Gateway -->|"Host == <app> 或 r<N>--<app>"| Router["数据面 Host 解析器"]

        Console --> MetaDB["平台元数据库 (platform_meta.redb)"]
        Console -->|"POST /v1/admin/dbs/fork & DELETE"| UnionID["unionid server --db-dir (v0.16.0)"]

        Router -->|"静态资源 & SPA Fallback"| Blob["LocalFsBlobStore (/data/cercis/blobs/sha256/...)"]
        Router -->|"/api/* 动态请求"| WasmPool["cercis-runtime (Wasmtime 0.2 HTTP 池 + .cwasm 缓存 + 空闲卸载)"]

        WasmPool -->|"受控出站 HTTP (127.0.0.1:7879 + per-Revision Bearer Token)"| UnionID
        UnionID --> XFSVol["/data/cercis/unionid-dbs/*.redb (XFS reflink=1)"]
    end
```

### 2.2 DNSPod 解析与泛域名证书方案（防冲突设计）

假设根域名为 `topix.im`，现有业务已占用 `copyboard.topix.im`、`timegrass.topix.im`、`woodenlist.topix.im` 等记录：

1. **为什么不使用 `*.topix.im`，而使用 `*.apps.topix.im`**：
   - 避免泛解析兜底劫持根域下未注册或维护中的其他子域名；
   - 证书边界完全独立，不影响现有各服务的 TLS 证书续期配置。
2. **为什么预览域名使用 `r2--todo.apps.topix.im` 而非 `r2.todo.apps.topix.im`**：
   - X.509 标准泛域名证书 `*.apps.topix.im` **仅匹配单层标签**（不能匹配含 `.` 的多级子域 `r2.todo.apps.topix.im`）。
   - 规定应用 `slug` 语法为 `^[a-z0-9]+(-[a-z0-9]+)*$`（允许单横线如 `my-todo`，**禁止连续双横线 `--`**，保留 `admin`、`api`、`www` 等关键字）：
     - `https://apps.topix.im` → `cercis-apps` 管理控制台与平台 API
     - `https://my-todo.apps.topix.im` → `my-todo` 当前激活的 **主版本（Active Revision）**
     - `https://r12--my-todo.apps.topix.im` → `my-todo` 的 **第 12 号快照预览版（Revision 12）**
3. **DNSPod 仅需一次性配置 2 条记录**：
   - `apps` (`A` 记录) → `<CVM 公网 IP>`
   - `*.apps` (`A` 记录) → `<CVM 公网 IP>`
   - 此后平台内创建 100 个应用、1000 个预览版本均**零 DNS 变更、零传播等待**。
4. **TLS 自动签发与续期（适配 DNSPod）**：
   - 推荐使用 **`acme.sh --dns dns_dp`**（原生支持 DNSPod Token `DP_Id` / `DP_Key`，无需使用 `xcaddy` 重新编译自定义 Caddy 插件，可直接配合系统标准 Caddy 或现有 Nginx）：
     ```bash
     acme.sh --issue --dns dns_dp -d apps.topix.im -d '*.apps.topix.im'
     acme.sh --install-cert -d apps.topix.im \
       --key-file /etc/cercis/tls/apps.key \
       --fullchain-file /etc/cercis/tls/apps.crt \
       --reloadcmd "systemctl reload caddy" # 或 nginx -s reload
     ```
5. **浏览器隔离特性**：
   - 每个应用与每个预览版本拥有独立 `Origin`，前端 Cookie（默认 `HostOnly` + `Secure` + `SameSite=Lax`，不设跨子域 `Domain`）与 `localStorage` 天然隔离，不会出现多应用会话或密码管理器互相覆盖的问题。

---

## 3. WASI 0.2 HTTP 运行时规范（`cercis-runtime`）

### 3.1 组件契约（零私货社区标准）
`cercis-runtime` 直接内嵌 Rust crates `wasmtime` + `wasmtime-wasi` + `wasmtime-wasi-http`，宿主实现标准 **`wasi:http/proxy@0.2.x`** world（向下兼容 `0.2.0` ~ `0.2.12`）：

- **导出要求**：组件导出 `wasi:http/incoming-handler@0.2.x`。
- **宿主注入环境变量**（每次实例化按目标 Revision 动态注入只读环境）：
  - `CERCIS_APP_SLUG=<slug>`
  - `CERCIS_REVISION=r<seq>`
  - `CERCIS_ENV=production`（主版本）或 `preview`（预览版本）
  - `CALCIT_HTTP_UPSTREAMS=unionid=http://127.0.0.1:7879`（直接适配 Calcit 官方 `calcit-lang/unionid.calcit`）
  - `UNIONID_HTTP_URL=http://127.0.0.1:7879`（通用多语言 WASI 组件读取）
  - `UNIONID_AUTH_TOKEN=<该 Revision 绑定的数据库专属 Bearer Token>`
  - 以及用户在控制台为该 App 配置的自定义加密环境变量（如第三方 API Key）。

### 3.2 AOT 预编译、资源限额与 Scale-to-0 回收
1. **上传即校验与 AOT 编译**：
   - 上传 `backend.wasm` 时，控制面校验 Component 合法性并调用 `wasmtime::Engine::precompile_component(&wasm_bytes)` 生成机器码缓存 `/data/cercis/cwasm/<engine_fingerprint>/<wasm_sha256>.cwasm`。
   - 预编译失败直接拒绝创建 Revision 并返回详细诊断；线上冷启动仅需 `Component::deserialize_file`（mmap 级加载，**冷启耗时 1~5 ms**）。
2. **多租户安全沙箱与限额**：
   - **文件系统与网络默认全关**：不挂载任何宿主机目录（无 `preopened_dir`），禁止原始 TCP/UDP Socket。
   - **受控出站 HTTP（防 SSRF）**：宿主拦截 `wasi:http/outgoing-handler` 请求：
     - 默认**仅放行**指向本机 `unionid` 数据面（`http://127.0.0.1:7879/v1/*`）的请求；
     - 访问公网 API 须在 App 配置的 `allowed_egress_hosts` 白名单中显式声明（默认拒绝访问 `127.0.0.0/8`、`10.0.0.0/8`、`169.254.169.254` 等内网与云元数据地址）。
   - **内存与 CPU 硬限额**：
     - `StoreLimitsBuilder::new().memory_size(64 * 1024 * 1024)`（单次请求线性内存默认上限 64 MiB，可按 App 调整）；
     - `Engine` 开启 `epoch_interruption(true)`，后台 10ms 递增 epoch，单次 HTTP 请求默认硬超时 `10s`（超时立即 trap 回收，防止死循环拖垮宿主机）。
3. **Scale-to-0 内存驻留策略**：
   - `CompiledComponentPool` 缓存最近活跃的 `wasmtime::component::Component` 句柄；每个 HTTP 请求创建极轻量的 `Store`（微秒级），请求结束即销毁 `Store` 线性内存。
   - 若某个 Revision 连续空闲超过 `idle_unload_secs`（默认 `180s`），后台任务从内存池卸载其 `Component` 句柄，实现 **0 活跃流量 = 0 内存占用**。

### 3.3 数据面路由规则（前端静态 vs WASI 后端）
针对到达 `https://<app>.apps.topix.im` 或 `https://r<seq>--<app>.apps.topix.im` 的请求：
1. 若 Revision 同时包含前端与 WASI 后端：
   - 默认 `/api/*`（可在 `cercis.toml` 自定义 `api_prefix`，如 `["/api/", "/webhooks/"]`）转发给 WASI 后端；
   - 其余 `GET`/`HEAD` 请求优先匹配前端静态产物文件（带强缓存 `Cache-Control: public, max-age=31536000, immutable` 用于指纹资源，`no-cache` 用于 `index.html`）；未命中具体文件且 `Accept: text/html` 时执行 SPA fallback 返回 `index.html`。
2. 若 Revision 仅包含 WASI 后端（纯 API / SSR 应用）：全部路径转发给 WASI 后端。
3. 若 Revision 仅包含前端（纯静态 SPA）：全部路径走静态托管。

---

## 4. 数据库生命周期与 CoW 分支策略（基于 `unionid v0.16.0`）

平台配置两个逻辑隔离的 `unionid` 实例（或分目录运行）：
1. **平台元数据库**：`platform_meta.redb`（仅 `cercis-server` 内部访问，不对外暴露）。
2. **租户多库服务**：`unionid server --db-dir /data/cercis/unionid-dbs --tokens-file /data/cercis/boot-tokens.txt --admin-token-env CERCIS_UNIONID_ADMIN_TOKEN --no-tcp --http-addr 127.0.0.1:7879 --idle-close-secs 300 --redb-cache-mb 4`。

### 四大核心场景状态机

```mermaid
sequenceDiagram
    participant Dev as 开发者 / CLI
    participant Cercis as cercis-server
    participant UID as unionid v0.16.0 (--db-dir)

    Note over Dev,UID: 1. 初始化应用 (cercis app create todo)
    Dev->>Cercis: POST /api/v1/apps {slug: "todo"}
    Cercis->>UID: POST /v1/admin/dbs/fork (由空模板库 _empty -> app_todo_prod)
    UID-->>Cercis: 201 {clone_mode: "reflink", token: "uid_fork_prod..."}
    Cercis-->>Dev: App 就绪 (prod_db = app_todo_prod)

    Note over Dev,UID: 2. 部署预览快照 (cercis deploy --preview)
    Dev->>Cercis: 上传 frontend + backend.wasm (+ 可选 migrations)
    Cercis->>UID: POST /v1/admin/dbs/fork {source: "app_todo_prod", target: "app_todo_r5"}
    UID-->>Cercis: 201 {clone_mode: "reflink", token: "uid_fork_r5..."}
    Cercis->>UID: (若有 migration) 对 app_todo_r5 执行迁移脚本验证
    Cercis-->>Dev: 预览就绪 https://r5--todo.apps.topix.im (写入完全隔离)

    Note over Dev,UID: 3. 提升为主版本 (cercis promote r5)
    Dev->>Cercis: POST /api/v1/apps/todo/promote {revision: 5}
    Cercis->>UID: (若有 migration) 先 fork app_todo_prod -> app_todo_bak_pre_r5 再对 prod 执行迁移
    Cercis->>Cercis: 原子切换 active_revision = r5 (绑定 app_todo_prod Token)
    Cercis-->>Dev: https://todo.apps.topix.im 已切换至 r5，生产数据无缝延续！
```

- **主版本数据延续原则**：`Promote` 默认**只切代码（前端 + WASI）并继续连接 `app_<slug>_prod`**，因此预览测试期间在 `r5` 里随便制造的脏测试数据不会污染线上，线上在预览期间新增的真实用户数据也不会丢失。
- **特殊需求（连同预览数据一起转正）**：提供显式参数 `--adopt-preview-db`（仅在初始化导数或种子数据构建场景显式开启，且需二次确认），此时会将原 `prod` 归档为备份并将预览分支库提升为新 `prod`。
- **预览过期自动 GC**：预览 Revision 默认 TTL `72 小时`（可配置或钉住 `pinned = true`）。到期后后台 GC 卸载 WASI 缓存并调用 `DELETE /v1/admin/dbs/app_<slug>_r<seq>`，立即吊销预览 Token 并释放磁盘块。

---

## 5. 平台元数据 Schema（UnionID 强类型建模）与核心 API

### 5.1 平台元数据库表设计（`platform_meta.redb`）

```text
type UserRole =
  | Admin
  | Member

type User =
  id int
  username text
  email text
  password_hash text
  role UserRole
  sso_provider Option<text>
  sso_subject Option<text>
  disabled bool
  created_at_ms int

type AppMemberRole =
  | Owner
  | Maintainer
  | Viewer

type App =
  id int
  slug text
  name text
  owner_id int
  active_revision_seq Option<int>
  prod_db_name text
  prod_db_token_enc text
  api_prefix text
  allowed_egress_json text
  require_approval bool
  created_at_ms int
  updated_at_ms int

type AppMember =
  id int
  app_id int
  user_id int
  role AppMemberRole
  created_at_ms int

type RevisionStatus =
  | Ready
  | Active
  | Archived
  | Expired
  | Failed

type RevisionDbMode =
  | SharedProd
  | ForkedPreview

type Revision =
  id int
  app_id int
  seq int
  status RevisionStatus
  summary text
  frontend_sha256 Option<text>
  wasm_sha256 Option<text>
  migration_source Option<text>
  db_mode RevisionDbMode
  db_name text
  db_token_enc text
  clone_mode text
  pinned bool
  expires_at_ms Option<int>
  created_by int
  created_at_ms int

type ApiToken =
  id int
  user_id int
  name text
  token_prefix text
  token_hmac text
  scoped_app_id Option<int>
  expires_at_ms Option<int>
  created_at_ms int

type ApprovalStatus =
  | Pending
  | Approved
  | Rejected

type ApprovalRequest =
  id int
  app_id int
  revision_seq int
  requester_id int
  reviewer_id Option<int>
  status ApprovalStatus
  comment text
  created_at_ms int
  decided_at_ms Option<int>

type AuditLog =
  id int
  actor_id int
  app_id Option<int>
  action text
  target text
  detail_json text
  created_at_ms int
```

> **密钥安全**：所有存储在 `platform_meta.redb` 中的租户数据库 Token 与自定义 Secret 均通过平台启动环境变量 `CERCIS_MASTER_KEY` 进行 **AES-256-GCM / ChaCha20-Poly1305** 加密存储，内存中仅在实例化 WASI 请求时解密，所有 API 响应与日志一律脱敏。

### 5.2 控制面 HTTP API 清单（`https://apps.<domain>/api/v1`）

- **认证、网页触发 CLI 授权与个人凭据**
  - `POST /api/v1/auth/register`（支持首用户自动成为 `Admin`；后续可配置开放注册或仅管理员创建）
  - `POST /api/v1/auth/login` / `POST /api/v1/auth/logout` / `GET /api/v1/auth/me`
  - `POST /api/v1/auth/cli-device/start`：CLI 发起网页登录授权会话，返回 `{ device_code, user_code, authorize_url, expires_at_ms }`
  - `GET /api/v1/auth/cli-device/{user_code}`：网页端查询待确认的 CLI 设备信息（主机名、标签、过期时间）
  - `POST /api/v1/auth/cli-device/approve`：已登录网页用户一键批准 `user_code`，自动签发专属 PAT
  - `POST /api/v1/auth/cli-device/poll`：CLI 轮询（配合可选本机 loopback 回调即时唤醒）换取签发的 `cercis_pat_...` 并写入 `~/.config/cercis/credentials.json`（`0600` 权限，多 profile 隔离）
  - `GET / POST / DELETE /api/v1/tokens`（管理 Personal Access Token）
- **应用与成员管理**
  - `GET / POST /api/v1/apps`
  - `GET / PATCH / DELETE /api/v1/apps/{slug}`
  - `GET / POST / DELETE /api/v1/apps/{slug}/members`（项目级 `Owner` / `Maintainer` / `Viewer` 权限）
  - `GET / PUT /api/v1/apps/{slug}/env`（应用环境变量与出站域名白名单）
- **快照版本（Revision）与发布流**
  - `POST /api/v1/apps/{slug}/revisions`（Multipart 或 JSON+Blob 上传：`frontend.tar.gz`、`backend.wasm`、`migration.unid`、`summary`、`preview_ttl_hours`）
  - `GET /api/v1/apps/{slug}/revisions` / `GET /api/v1/apps/{slug}/revisions/{seq}`
  - `POST /api/v1/apps/{slug}/revisions/{seq}/pin`（钉住重要预览版防止 GC）
  - `DELETE /api/v1/apps/{slug}/revisions/{seq}`（手动提前销毁预览版及 CoW 分支库）
  - `POST /api/v1/apps/{slug}/promote`（提升指定 `seq` 为主版本；若 `require_approval=true` 且调用者非 `Owner`/`Admin`，自动转为创建 `ApprovalRequest`）
  - `POST /api/v1/apps/{slug}/rollback`（一键切回上一个 `Archived` 主版本）
- **审批、审计与可观测日志**
  - `GET / POST /api/v1/approvals/{id}/approve` & `reject`
  - `GET /api/v1/apps/{slug}/logs`（采集 WASI stderr、trap 栈、请求耗时与状态码环形缓冲/持久化日志）
  - `GET /api/v1/audit-logs`

---

## 6. Calcit + Respo 全栈设计（控制台与官方样板）

### 6.1 `web/` 轻量控制台（聚焦网页授权 + 状态只读 + WebMCP 驱动）
- **交互减法原则**：既然高频提交与验证均在本地命令行（`cercis` CLI）完成，网页 UI **不堆砌繁琐的多步表单与配置弹窗**，界面保持极简清爽：
  1. **账号登录与 CLI 网页授权确认页（`#/cli-auth?code=XXXX-YYYY`）**：`cercis login` 自动拉起浏览器打开该页，展示请求机器名与短校验码，用户一键点击「确认授权」即可完成本地 CLI 登录。
  2. **只读为主的应用与快照时间线看板**：清晰展示各应用的 `Active` 主版本、活跃 `Preview` 分支链接、`reflink` 状态与最近运行日志/Trap 调用栈。
  3. **全量 `respo-webmcp`（`0.1.0`）工具暴露**：页面加载即注册完整结构化 WebMCP 工具（`cercis_list_apps`、`cercis_create_app`、`cercis_list_revisions`、`cercis_promote_revision`、`cercis_rollback_app`、`cercis_delete_revision`、`cercis_set_app_env`、`cercis_get_app_logs`、`cercis_approve_cli_device`），在浏览器内无需点击复杂按钮，直接通过 WebMCP Agent 即可执行任意低频运维操作。

### 6.2 `cercis` CLI 本地全闭环与自动验证（避免本地多 Token 混杂）
- **独立凭据仓**：`~/.config/cercis/credentials.json`（权限 `0600`）按 `--profile`（默认 `default`）管理 `{ server_url, token, username }`，**不依赖在 shell 里到处 export 环境变量**，彻底避免本地多个项目 Token 相互污染。
- **全功能子命令（全部支持 `--format json` 供本地 AI Agent 调用）**：
  - `cercis login [--server https://apps.topix.im] [--profile prod] [--no-browser]`：启动本地授权流并拉起浏览器网页确认。
  - `cercis whoami` / `cercis logout` / `cercis init <dir>`
  - `cercis app list | create | info | delete | env | member`
  - `cercis deploy [--dir .] [--preview | --promote] [--summary "..."]`：自动读取 `cercis.toml` 执行本地构建（Respo JS + Calcit WASI）、打包上传、触发 CoW 分支并返回预览 URL。
  - `cercis verify <slug> [--revision <seq>] [--expect-status 200] [--path /api/health]`：从本地直接对线上主版本或指定预览分支发起 HTTP 冒烟校验并拉取最新 WASI 运行日志，一步验证部署是否健康。
  - `cercis rev list | info | pin | delete`、`cercis promote <slug> <seq>`、`cercis rollback <slug>`、`cercis logs <slug>`。

### 6.2 官方全栈 Calcit 示例与 `cercis init` 模板（`examples/calcit-fullstack-notes`）
展示 Calcit 在这套架构下的最大优势——**单个 `calcit.cirru` 同时承载前端与 WASI 后端并共享强类型模型**：

```text
examples/calcit-fullstack-notes/
├── cercis.toml                # 应用声明: slug、api_prefix = "/api/"、构建命令
├── calcit.cirru               # 单一 Snapshot，含 :entries {:web ..., :http ...}
│                              #   - app.schema: 前后端共享的 Note defstruct / ApiReq / ApiResp defenum
│                              #   - app.web.* : Respo 前端 UI
│                              #   - app.wasi.*: WASI 0.2 HTTP 处理器 + unionid.calcit 0.4.0 查询
├── deps.cirru                 # respo.calcit + respo-ui.calcit + unionid.calcit + js-ffi
├── migrations/
│   └── 001_init.unid          # UnionID 声明式建表脚本
├── index.html
└── vite.config.mjs
```

开发者或 AI Agent 的完整试错闭环只需 3 条命令：
```bash
# 1. 本地一键编译 Respo 前端静态包 (dist/) + Calcit WASI 组件 (build/program.wasm) 并上传创建 CoW 预览版
cercis deploy --preview --summary "尝试给笔记加上标签筛选"
# => 输出: Preview ready at https://r6--notes.apps.topix.im (DB forked via XFS reflink in 4ms)

# 2. 浏览器打开预览链接实测（随便增删改数据，不影响生产库）

# 3. 满意后一键切为主版本（自动延续生产库数据）
cercis promote r6
# => 输出: https://notes.apps.topix.im is now serving r6
```

---

## 7. 仓库结构与预留扩展点（TODO 清单）

### 7.1 `worktools/cercis-apps` 目录结构

```text
cercis-apps/
├── AGENTS.md                  # 开发规范（含 Rust 门禁 + web/ 下 calcit.cirru CLI 编辑守卫）
├── .claude/                   # PreToolUse hook 保护 web/calcit.cirru 与 examples/*/calcit.cirru
├── Cargo.toml                 # Rust workspace
├── crates/
│   ├── cercis-core/           # 领域类型、RBAC、加密工具、cercis.toml 解析、错误码契约
│   ├── cercis-storage/        # BlobStore trait (LocalFs 实现) + UnionID v0.16.0 Admin/Query Client
│   ├── cercis-runtime/        # Wasmtime 0.2 HTTP Proxy 宿主、AOT .cwasm 缓存、SSRF 守卫、空闲卸载
│   ├── cercis-server/         # Axum 控制面 API + 泛域名数据面网关 + 过期 GC 任务
│   └── cercis-cli/            # `cercis` CLI (login / app / deploy / promote / rollback / logs)
├── web/                       # Respo + Calcit 平台管理控制台源码 (calcit.cirru + Vite)
├── examples/
│   └── calcit-fullstack-notes/# 单 calcit.cirru (Respo 前端 + Calcit WASI HTTP + UnionID) 官方样板
├── deploy/
│   ├── caddy/Caddyfile        # apps.<domain> + *.apps.<domain> 反代配置
│   ├── systemd/               # unionid-hub.service + cercis-apps.service
│   └── scripts/               # setup-xfs-reflink.sh + acme-dnspod.sh + backup-cron.sh
└── docs/
    ├── ARCHITECTURE.md        # 本文档正式入库版
    └── DEPLOY_TENCENT_CVM.md  # 腾讯云 CVM + DNSPod 部署手册
```

### 7.2 明确记录的后续扩展点（TODO Backlog）
以下条目将在仓库 `docs/ARCHITECTURE.md` 与对应 Trait 接口处明确标注 `TODO`，首期保持接口干净、不过度设计：
- `TODO(storage-cos-s3)`：在 `cercis-storage::BlobStore` 下新增 `CosS3BlobStore` 实现（对接腾讯云 COS / S3 对象存储与可选 CDN URL 重写）。
- `TODO(runtime-json-wasi-fallback)`：若未来遇到不便编译为 `wasi:http/proxy@0.2` 的极简批处理语言工具，再在 `cercis-runtime` 按需扩展 `wasi:cli/command` stdin/stdout JSON 适配器。
- `TODO(auth-oidc-sso)`：在 `/api/v1/auth/oidc/*` 接入标准企业 OIDC Authorization Code Flow，映射到 `User.sso_provider` / `sso_subject`。
- `TODO(hook-external-approval)`：在 `Promote` 流程触发外部企业 IM（企业微信/飞书）通知与 Webhook 审批回调。

---

## 8. 开发推进步骤（确认后立即执行）

1. **创建仓库与骨架**：在 `worktools` org 下创建 `cercis-apps` 仓库（附带 Calcit Viewer 链接、`AGENTS.md`、`.claude` hook、CI workflow 与 `docs/ARCHITECTURE.md`）。
2. **Milestone 1 — 存储与 WASI 0.2 运行时内核**：实现 `cercis-core`、`cercis-storage`（对接刚发版的 `unionid v0.16.0` CoW Admin API）与 `cercis-runtime`（直接加载验证 Calcit `wasi --world http` 编译出的 `.wasm` 组件 + AOT `.cwasm` + 出站白名单连接 `unionid`）。
3. **Milestone 2 — 控制面、泛域名网关与 CLI**：实现 `cercis-server`（用户认证、RBAC、Revision 部署/预览/Promote/Rollback/GC、泛域名 Host 路由）与 `cercis-cli`。
4. **Milestone 3 — Respo + Calcit 控制台与官方全栈示例**：完成 `web/`（Respo + Respo-UI + WebMCP 控制台）与 `examples/calcit-fullstack-notes` 双入口全栈样板，跑通完整端到端集成测试。
