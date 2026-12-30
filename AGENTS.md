# `cercis-apps` 开发与协作规范

## 模块定位与状态

- **状态**：`experimental`（单机轻量全栈快照应用平台 MVP，持续演进至生产可用）
- **职责**：
  - 托管全栈快照版本（Revision = 前端静态产物 + 标准 `wasi:http/proxy@0.2` 后端组件 + 独立 UnionID 数据库）。
  - 对接 [`worktools/unionid`](https://github.com/worktools/unionid)（`>= v0.16.0`）的 `--db-dir` 与 `--admin-token-env` 管理接口，提供毫秒级 Copy-on-Write（CoW reflink）预览分支数据库、Promote 主版本数据延续与全链路 Scale-to-0。
  - 提供单进程控制面 API、单层泛域名数据面网关（`apps.<domain>` + `*.apps.<domain>` / `r<seq>--<slug>.apps.<domain>`）、`cercis` CLI，以及基于 Respo + Calcit 的管理控制台（`web/`）与全栈示例（`examples/calcit-fullstack-notes/`）。
- **非职责**：
  - 不实现跨主机容器编排（K8s/wasmCloud 集群调度不在单机轻量版范围内）。
  - 不发明私有 WASI HTTP ABI（遵循社区标准 `wasi:http/proxy@0.2.x`）。

## 验证门禁

### Rust 工作区

```bash
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

所有集成测试必须使用独立临时目录与动态端口（`127.0.0.1:0`），不得依赖固定端口或污染宿主机全局路径。

### Calcit 控制台与全栈示例（`web/` 与 `examples/calcit-fullstack-notes/`）

- 修改任何 `calcit.cirru` 前，必须先运行 `calcit docs agents --contract`，并通过 `calcit query` / `calcit edit` / `calcit tree` 结构化命令修改，**禁止直接文本编辑或 patch `calcit.cirru`**（仓库内置 `.claude/` `PreToolUse` hook 拦截）。
- `:require` 语法列表不加前导 `[]`。
- 验证命令：
  ```bash
  (cd web && calcit calcit.cirru --entry web js --check-only)
  (cd examples/calcit-fullstack-notes && calcit calcit.cirru --entry web js --check-only && calcit calcit.cirru wasi --world http --entry http --emit-path build/)
  ```

## GitHub 协作规范

- Issue 与 PR 标题采用中英双语格式，PR 正文开头先说明用户可见变化，随后分别提供独立的 `## 中文说明` 与 `## English Description` 章节。
- 面向用户的仓库文档使用中文；源码注释与 doc comment 使用英文。
