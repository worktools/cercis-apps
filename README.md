# Cercis Apps (`worktools/cercis-apps`)

> **状态**：`experimental` · 单机轻量全栈快照应用平台（Static Frontend + Standard `wasi:http/proxy@0.2` Backend + [`unionid`](https://github.com/worktools/unionid) `v0.16.0` Copy-on-Write Database Branching）

在线浏览 Calcit 源码（Calcit Viewer）：
- 平台管理控制台（`web/`）：<a href="https://repo.calcit-lang.org/calcit-viewer/?repo=worktools/cercis-apps" target="_blank" rel="noopener noreferrer">Calcit Viewer (worktools/cercis-apps)</a>

## 核心特性

1. **全栈原子快照版本（Full-Stack Revision）**：每次部署将前端静态资源包、标准 `wasi:http/proxy@0.2` 后端组件与数据库状态绑定为一个不可变 Revision（`r1`, `r2`, ...）。
2. **毫秒级 CoW 预览分支数据库**：基于 `unionid v0.16.0`（macOS APFS `clonefile` / Linux XFS `FICLONE`），每个预览版（`https://r<seq>--<app>.apps.<domain>`）自动分叉出完全隔离的数据库副本与临时 Bearer Token，随意读写不影响线上。
3. **主版本数据延续与一键回滚**：`cercis promote r<seq>` 原子切换线上主版本（`https://<app>.apps.<domain>`）并默认延续生产库数据（带迁移前自动 CoW 备份点），支持一键 `cercis rollback`。
4. **全链路 Scale-to-0**：
   - **WASI 后端**：上传时由 Wasmtime AOT 预编译为 `.cwasm`，请求到达毫秒级冷启，空闲超时自动从内存卸载。
   - **数据库**：`unionid server --db-dir` 按需懒加载单文件 `.redb`，空闲自动关闭释放内存与文件锁。
5. **DNSPod 友好的单层泛域名路由**：配置 `cercis.<domain>`、`apps.<domain>` 与 `*.apps.<domain>` 三条 A 记录及单张证书，即可同时提供双控制台入口与无限应用/CoW 预览分支，与根域既有子域零冲突。
6. **多用户、项目级 RBAC、验证门禁与审批扩展点**：内置用户注册/登录（首用户自动成为 `Admin`）、应用成员角色（`Owner` / `Maintainer` / `Viewer`）、Personal Access Token、审计日志、有序增量 `_cercis_migrations` 账本、`--require-verified` 发布门禁与审批流。
7. **Respo + Calcit 原生体验**：管理控制台基于 `Respo` + `Respo-UI` + `Respo-WebMCP` 构建；项目清单优先使用 Cirru EDN（`cercis.cirru`）并兼容 `cercis.toml`；官方示例 `examples/calcit-fullstack-notes` 展示**单一 `calcit.cirru` 双入口（`:web` + `:http`）**共享前后端强类型数据模型。

## 架构与部署文档

- [详细架构与技术规范](docs/ARCHITECTURE.md)
- [腾讯云 CVM (XFS Reflink) + DNSPod 部署指南](docs/DEPLOY_TENCENT_CVM.md)

## 本地快速体验

```bash
# 1. 构建控制面服务端与 CLI
cargo build --workspace

# 2. 启动本地一体开发服务（自动拉起或连接本地 unionid --db-dir）
cargo run -p cercis-server -- \
  --listen 127.0.0.1:7900 \
  --base-domain apps.localhost \
  --data-dir ./.cercis-dev \
  --unionid-url http://127.0.0.1:7879 \
  --unionid-admin-token dev-admin-token

# 3. 使用 CLI 注册、创建应用、部署预览版并提升为主版本
cargo run -p cercis-cli -- --server http://apps.localhost:7900 register --username admin --email admin@example.com --password dev-password-123
cargo run -p cercis-cli -- --server http://apps.localhost:7900 app create notes --name "Notes App"
cargo run -p cercis-cli -- --server http://apps.localhost:7900 deploy --dir examples/calcit-fullstack-notes --preview --summary "Initial snapshot"
cargo run -p cercis-cli -- --server http://apps.localhost:7900 promote notes --revision 1
```

## 限制

- 当前为单机轻量架构，存储基于本机 XFS（`reflink=1`）或 APFS 文件系统，跨机高可用需配合定时增量备份（`deploy/scripts/backup-cron.sh`）。
- 前端静态产物首期由本机内容寻址目录直出，对象存储（腾讯云 COS / S3）扩展见 `cercis-storage::BlobStore` 的 `TODO(storage-cos-s3)`。
- WASI 后端组件首期要求符合标准 `wasi:http/proxy@0.2.x`，默认仅允许出站访问本机 `unionid` 实例及应用显式配置的外网域名白名单。
