# Cercis Apps 自托管与快速试用部署指南

本文面向首次接触 `cercis-apps` 的开发者与运维人员，提供从 **5 分钟本地 Docker 试用** 到 **公网单机生产部署（Docker Compose / k3s / systemd + Caddy 泛域名 HTTPS）** 的完整步骤。

> 若需要腾讯云 CVM + XFS Reflink + DNSPod 专题配置，可结合参考 [docs/DEPLOY_TENCENT_CVM.md](./DEPLOY_TENCENT_CVM.md)。

---

## 1. 环境要求与架构说明

`ghcr.io/worktools/cercis-apps:latest` 镜像已内置全部运行时组件（不含任何密钥）：

- `cercis-server`：控制面 API（`/api/v1/*`）、租户泛域名数据面、Wasmtime AOT WASI 调度器与定时任务引擎。
- `unionid`（`v0.16.0`）：按需懒加载、空闲自动释放内存的 CoW 数据库服务。
- Respo Web 管理控制台（`/opt/cercis/web/dist`）。

最低资源建议：1 vCPU / 512 MB 内存 / 10 GB 磁盘（空闲时 WASI 实例与数据库连接自动 Scale-to-0）。

---

## 2. 5 分钟本地快速试用（Docker Compose）

适合在 macOS / Linux 开发机上零配置体验完整流程：

```bash
git clone https://github.com/worktools/cercis-apps.git
cd cercis-apps

# 1. 生成本地 .env 并写入随机密钥
cp deploy/.env.example deploy/.env
python3 - <<'PY'
import secrets, pathlib
p = pathlib.Path("deploy/.env")
text = p.read_text()
text = text.replace("replace-with-64-hex-chars-master-key", secrets.token_hex(32))
text = text.replace("replace-with-64-hex-chars-admin-token", secrets.token_hex(32))
text = text.replace("replace-with-48-hex-chars-seed-token", secrets.token_hex(24))
p.write_text(text)
PY

# 2. 一键拉起 unionid + cercis-server
docker compose -f deploy/docker-compose.yml --env-file deploy/.env up -d

# 3. 验证健康状态
curl -s http://127.0.0.1:7900/api/v1/health
```

看到 `{"ok":true,...}` 后：

1. 浏览器打开 `http://localhost:7900`，注册**第一个账号**（系统会自动将其设为平台 `Admin`）。
2. 本地测试泛域名解析：现代浏览器（Chrome / Firefox / Safari）原生将 `*.localhost` 解析到 `127.0.0.1`，因此发布应用后可直接访问 `http://notes.apps.localhost:7900` 和预览分支 `http://rev1--notes.apps.localhost:7900`。

---

## 3. 安装 CLI 并发布第一个示例应用

仓库自带两个完整的 Calcit + Respo + UnionID 示例应用：

- `examples/calcit-fullstack-notes`：全栈待办/笔记应用（带增量迁移、独立鉴权与 CoW 行为测试）。
- `examples/copyboard`：跨设备云剪贴板（文本 / 截图粘贴 / 文件上传、置顶、搜索与按账号隔离）。

```bash
# 1. 安装 cercis CLI（需要 Rust 1.85+ 与 Calcit CLI）
cargo install --git https://github.com/worktools/cercis-apps.git cercis-cli

# 2. 通过浏览器授权登录本地控制面
cercis login --server-url http://localhost:7900

# 3. 部署示例应用并在隔离 CoW 分支上自动运行行为测试
cercis deploy --dir examples/calcit-fullstack-notes --create-if-missing --verify --summary "First snapshot"

# 4. 原子提升为主版本，并运行 7 项健康自检
cercis promote notes 1
cercis doctor notes
```

更多应用开发、迁移与 `tests/*.cirru` 用法见 [docs/APP_ONBOARDING.md](./APP_ONBOARDING.md)。

---

## 4. 公网单机生产部署

### 4.1 配置单层泛域名 DNS

假设你的根域名为 `example.com`，在 DNS 服务商添加 **3 条 A/AAAA 记录**指向服务器公网 IP：

| 主机记录 | 类型 | 目标 | 用途 |
| --- | --- | --- | --- |
| `cercis` | `A` | `<服务器公网 IP>` | 管理控制台与控制面 API（`https://cercis.example.com`） |
| `apps` | `A` | `<服务器公网 IP>` | 控制台等价入口（`https://apps.example.com`） |
| `*.apps` | `A` | `<服务器公网 IP>` | 所有线上应用（`notes.apps.example.com`）与预览分支（`rev2--notes.apps.example.com`） |

> 预览域名采用单层 `rev<seq>--<slug>.apps.<domain>` 格式，与既有子域名零冲突，且单张 `*.apps.example.com` 证书或 Caddy On-Demand TLS 即可覆盖无限应用与预览分支。

### 4.2（推荐）准备 XFS Reflink 数据卷

在 Linux 宿主机上，若数据目录位于 XFS（`reflink=1`）或 Btrfs 分区，UnionID 预览分支可实现 O(1) 零拷贝秒级分叉；在普通 `ext4` 上会自动回退为普通文件拷贝，功能完全一致。

若仅有一块 ext4 系统盘，可用脚本创建一个 20 GB 稀疏 loopback XFS 卷挂载至 `/data/cercis`：

```bash
sudo bash deploy/scripts/setup-xfs-reflink.sh /data/cercis-xfs.img /data/cercis 20G
```

### 4.3 启动服务端（任选一种方式）

#### 方式 A：Docker Compose（最简洁）

修改 `deploy/.env` 中的生产域名与数据目录：

```dotenv
CERCIS_DATA_DIR=/data/cercis
CERCIS_BASE_DOMAIN=apps.example.com
CERCIS_CONSOLE_HOSTS=cercis.example.com,apps.example.com
CERCIS_PUBLIC_SCHEME=https
```

启动服务（建议将端口仅绑定回环地址，由宿主机 Caddy 统一终结 TLS）：

```bash
docker compose -f deploy/docker-compose.yml --env-file deploy/.env up -d
```

#### 方式 B：Kubernetes / k3s

1. 复制 `deploy/k3s/cercis-apps.yaml` 并将 `apps.topix.im`、`cercis.topix.im` 替换为你的域名（若暂不使用 COS/CDN，可将 `cercis-global-config` 中 COS 变量留空）。
2. 创建命名空间与密钥并部署：

```bash
kubectl apply -f deploy/k3s/namespace.yaml
kubectl -n cercis-apps create secret generic cercis-secrets \
  --from-literal=CERCIS_MASTER_KEY="$(openssl rand -hex 32)" \
  --from-literal=CERCIS_UNIONID_ADMIN_TOKEN="$(openssl rand -hex 32)" \
  --from-literal=CERCIS_UNIONID_SEED_TOKEN="$(openssl rand -hex 24)"
kubectl apply -f deploy/k3s/cercis-apps.yaml
kubectl -n cercis-apps rollout status statefulset/cercis-apps
```

#### 方式 C：systemd 原生运行

适合不使用容器的宿主机，直接将编译好的 `cercis-server` 与 `unionid` 放入 `/usr/local/bin/`，参考 `deploy/systemd/unionid-hub.service` 与 `deploy/systemd/cercis-apps.service` 配置 `/etc/cercis/cercis.env` 后启用服务。

### 4.4 配置 Caddy 反向代理与自动 HTTPS

推荐使用 Caddy 的 On-Demand TLS，配合 `cercis-server` 内置的 `/api/v1/tls-ask` 白名单接口，仅对已注册的应用与有效预览域名自动签发 Let's Encrypt 证书（无需在服务器上存放 DNS API Token）：

```caddyfile
{
    on_demand_tls {
        ask http://127.0.0.1:7900/api/v1/tls-ask
    }
}

cercis.example.com, apps.example.com {
    encode zstd gzip
    reverse_proxy 127.0.0.1:7900 {
        header_up Host {host}
    }
}

https:// {
    tls {
        on_demand
    }
    @cercis_apps host *.apps.example.com
    handle @cercis_apps {
        encode zstd gzip
        reverse_proxy 127.0.0.1:7900 {
            header_up Host {host}
        }
    }
    handle {
        abort
    }
}
```

> 若使用 k3s 默认 NodePort（`30090`），将上述配置中的 `127.0.0.1:7900` 改为 `127.0.0.1:30090` 即可。

---

## 5. 可选配置：全局对象存储 / CDN 加速与文件上传

不配置对象存储时，`cercis-server` 会直接从本地内容寻址目录提供前端静态资源。若希望开启静态资源 CDN 加速以及应用内 `/_cercis/files/presign` 文件/截图直传（例如 `examples/copyboard`），配置以下环境变量并重启即可：

| 环境变量 | 说明 |
| --- | --- |
| `CERCIS_COS_BUCKET` | 腾讯云 COS 桶名（如 `my-bucket-1250000000`） |
| `CERCIS_COS_REGION` | 地域代码（如 `ap-shanghai`） |
| `CERCIS_COS_PREFIX` | 平台专用前缀，默认 `cercis/` |
| `CERCIS_COS_CDN_BASE_URL` | 对外访问域名（如 `https://cdn.example.com`） |
| `CERCIS_COS_SECRET_ID` | 子账号 SecretId（建议仅授予 `/cercis/*` 路径读写权限） |
| `CERCIS_COS_SECRET_KEY` | 子账号 SecretKey |

配置生效后可执行 `cercis cdn status` 确认 `ready: true`。

---

## 6. 定时备份与日常运维

- **Docker / systemd 宿主机**：将 `deploy/scripts/backup-cron.sh` 加入 crontab，每小时归档并按天保留最近 3 份：
  ```cron
  15 * * * * /opt/cercis-apps/deploy/scripts/backup-cron.sh /data/cercis /data/cercis-backups >> /var/log/cercis-backup.log 2>&1
  ```
- **k3s**：直接应用 `kubectl apply -f deploy/k3s/backup-cronjob.yaml`。
- **常用诊断命令**：
  - `cercis doctor <slug>`：一键检查版本、首页、CDN 资源、WASI 健康、独立鉴权、数据库表与近期错误。
  - `cercis logs <slug>` / `cercis errors <slug>`：查看请求耗时日志与结构化前端/后端报错。
  - `cercis prune <slug> --keep 5`：清理旧的未锁定预览分支及其 CoW 数据库文件。

---

## 7. 常见问题排查

1. **访问 `<app>.apps.example.com` 返回 404 或落到控制台页**：检查反向代理是否透传了 `Host` 请求头（`header_up Host {host}`），以及 `--base-domain` 是否与实际访问域名一致。
2. **`cercis deploy` 提示 `unionid` 连接失败**：确认 `unionid` 容器已启动且与 `cercis-server` 共享同一个 `/data/cercis` 卷及相同的 `CERCIS_UNIONID_ADMIN_TOKEN`。
3. **预览域名证书签发失败**：执行 `curl "http://127.0.0.1:7900/api/v1/tls-ask?domain=rev1--notes.apps.example.com"`，返回 `200` 说明域名白名单正常，否则检查应用 slug 与 revision 是否存在。
