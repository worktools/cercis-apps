<p align="center"><img src="./docs/assets/logo.svg" alt="Cercis Apps logo" width="120" /></p>

# Cercis Apps (`worktools/cercis-apps`)

> **状态**：`experimental` · 单机轻量全栈快照应用平台（Static Frontend + Standard `wasi:http/proxy@0.2` Backend + [`unionid`](https://github.com/worktools/unionid) `v0.16.0` Copy-on-Write Database Branching）

在线浏览 Calcit 源码（Calcit Viewer）：
- 平台管理控制台（`web/`）：<a href="https://viewer.calcit-lang.org/?repo=worktools/cercis-apps&path=web/calcit.cirru" target="_blank" rel="noopener noreferrer">Calcit Viewer (web)</a>
- 全栈笔记示例（`examples/calcit-fullstack-notes/`）：<a href="https://viewer.calcit-lang.org/?repo=worktools/cercis-apps&path=examples/calcit-fullstack-notes/calcit.cirru" target="_blank" rel="noopener noreferrer">Calcit Viewer (calcit-fullstack-notes)</a>
- 剪贴板示例（`examples/copyboard/`）：<a href="https://viewer.calcit-lang.org/?repo=worktools/cercis-apps&path=examples/copyboard/calcit.cirru" target="_blank" rel="noopener noreferrer">Calcit Viewer (copyboard)</a>

## 核心特性

1. **全栈原子快照版本（Full-Stack Revision）**：每次部署将前端静态资源包、标准 `wasi:http/proxy@0.2` 后端组件与数据库状态绑定为一个不可变 Revision（`r1`, `r2`, ...）。
2. **毫秒级 CoW 预览分支数据库**：基于 `unionid v0.16.0`（macOS APFS `clonefile` / Linux XFS `FICLONE`），每个预览版（`https://rev<seq>--<app>.apps.<domain>`）自动分叉出完全隔离的数据库副本与临时 Bearer Token，随意读写不影响线上。
3. **主版本数据延续与一键回滚**：`cercis promote r<seq>` 原子切换线上主版本（`https://<app>.apps.<domain>`）并默认延续生产库数据（带迁移前自动 CoW 备份点），支持一键 `cercis rollback`。
4. **全链路 Scale-to-0**：
   - **WASI 后端**：上传时由 Wasmtime AOT 预编译为 `.cwasm`，请求到达毫秒级冷启，空闲超时自动从内存卸载。
   - **数据库**：`unionid server --db-dir` 按需懒加载单文件 `.redb`，空闲自动关闭释放内存与文件锁。
5. **DNSPod 友好的单层泛域名路由**：配置 `cercis.<domain>`、`apps.<domain>` 与 `*.apps.<domain>` 三条 A 记录及单张证书，即可同时提供双控制台入口与无限应用/CoW 预览分支，与根域既有子域零冲突。
6. **多用户、项目级 RBAC、验证门禁与审批扩展点**：内置用户注册/登录（首用户自动成为 `Admin`）、应用成员角色（`Owner` / `Maintainer` / `Viewer`）、Personal Access Token、审计日志、有序增量 `_cercis_migrations` 账本、`--require-verified` 发布门禁与审批流。
7. **Respo + Calcit 原生体验**：管理控制台基于 `Respo` + `Respo-UI` + `Respo-WebMCP` 构建；项目清单优先使用 Cirru EDN（`cercis.cirru`）并兼容 `cercis.toml`；官方示例 `examples/calcit-fullstack-notes` 与 `examples/copyboard` 展示**单一 `calcit.cirru` 双入口（`:web` + `:http`）**共享前后端强类型数据模型。

## 文档索引（GitHub / Raw Markdown）

所有接入与运维文档均以纯 Markdown 维护在 `docs/` 下，人类与 AI Agent 均可直接阅读或拉取 Raw 地址：

| 文档 | GitHub 页面 | Raw Markdown（供 CLI / AI Agent 直读） |
| --- | --- | --- |
| **自托管与快速试用部署指南**（Docker Compose / k3s / Caddy） | [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) | `https://raw.githubusercontent.com/worktools/cercis-apps/main/docs/DEPLOYMENT.md` |
| **应用接入与 CLI 开发指南**（`cercis.cirru`、迁移、`tests/*.cirru`） | [docs/APP_ONBOARDING.md](docs/APP_ONBOARDING.md) | `https://raw.githubusercontent.com/worktools/cercis-apps/main/docs/APP_ONBOARDING.md` |
| **应用级独立鉴权指南**（`/_cercis/auth/*` 与 `_cercis_auth_*` 表） | [docs/APP_AUTH.md](docs/APP_AUTH.md) | `https://raw.githubusercontent.com/worktools/cercis-apps/main/docs/APP_AUTH.md` |
| **腾讯云 CVM / k3s + DNSPod 部署参考** | [docs/DEPLOY_TENCENT_CVM.md](docs/DEPLOY_TENCENT_CVM.md) | `https://raw.githubusercontent.com/worktools/cercis-apps/main/docs/DEPLOY_TENCENT_CVM.md` |
| **架构与技术规范** | [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | `https://raw.githubusercontent.com/worktools/cercis-apps/main/docs/ARCHITECTURE.md` |

## 5 分钟快速试用（Docker + CLI）

```bash
# 1. 启动本地服务端（详见 docs/DEPLOYMENT.md）
cp deploy/.env.example deploy/.env
# 将 deploy/.env 中的三个密钥替换为 openssl rand -hex 32 生成的随机值
docker compose -f deploy/docker-compose.yml --env-file deploy/.env up -d

# 2. 安装 CLI 并通过浏览器授权登录控制面
cargo install --git https://github.com/worktools/cercis-apps.git cercis-cli
cercis login --server-url http://localhost:7900

# 3. 部署隔离 CoW 预览分支并自动重放 tests/*.cirru 行为回归
cercis deploy --dir examples/calcit-fullstack-notes --create-if-missing --verify --summary "Initial snapshot"

# 4. 原子提升为主版本，并执行健康自检（或一键回滚 cercis rollback notes）
cercis promote notes 1
cercis doctor notes
```

## 限制

- 当前为单机轻量架构，存储基于本机 XFS（`reflink=1`）或 APFS 文件系统，跨机高可用需配合定时增量备份（`deploy/scripts/backup-cron.sh`）。
- 静态资源默认由本机内容寻址目录直出，如需 CDN 加速与应用内文件直传（`/_cercis/files/presign`）可按 [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) 配置全局腾讯云 COS 环境变量。
- WASI 后端组件首期要求符合标准 `wasi:http/proxy@0.2.x`，默认仅允许出站访问本机 `unionid` 实例及应用显式配置的外网域名白名单。
