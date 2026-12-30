# 腾讯云 CVM (XFS Reflink) + DNSPod 部署指南

本文说明如何在单台腾讯云 Linux 虚拟机（Ubuntu 24.04 / Linux 6.8+）上完成 `cercis-apps` + `unionid v0.16.0` + DNSPod 单层泛域名 HTTPS 的生产部署。

## 1. 准备 XFS Copy-on-Write (`reflink=1`) 数据卷

腾讯云 CVM 默认根分区通常为 `ext4`，而内核与 `xfsprogs` 已默认预装。若挂载了独立 CBS 云硬盘（如 `/dev/vdb`），可直接格式化为 XFS；若仅有一块系统盘，可使用 `deploy/scripts/setup-xfs-reflink.sh` 创建稀疏 loopback XFS 卷挂载至 `/data/cercis`：

```bash
sudo bash deploy/scripts/setup-xfs-reflink.sh /data/cercis-xfs.img /data/cercis 20G
```

验证 CoW reflink 是否生效：

```bash
unionid run --db /data/cercis/unionid-dbs/_empty.redb --query "type Ping = { id: int }"
unionid clone --source /data/cercis/unionid-dbs/_empty.redb --target /data/cercis/unionid-dbs/_probe.redb --require-reflink --format json
rm -f /data/cercis/unionid-dbs/_probe.redb
```

输出 `"mode":"reflink"` 即表示零拷贝分支已就绪。

## 2. 配置 DNSPod 单层泛域名与自动 TLS 证书

假设根域名为 `topix.im`：

1. 在 DNSPod 控制台添加 **3 条 A 记录**（与根域下既有的 `timegrass.topix.im`、`copyboard.topix.im` 等记录完全独立、互不干扰）：
   - 主机记录 `cercis` → `<CVM 公网 IP>`（控制台主入口 `https://cercis.topix.im`）
   - 主机记录 `apps` → `<CVM 公网 IP>`（控制台等价入口 `https://apps.topix.im`）
   - 主机记录 `*.apps` → `<CVM 公网 IP>`（应用主版本与 CoW 预览泛域名）
2. 使用 `acme.sh` 配合 DNSPod API Token 自动签发并续期包含 3 个 SAN（`cercis.topix.im`、`apps.topix.im`、`*.apps.topix.im`）的单张证书：

```bash
export DP_Id="<你的 DNSPod Token ID>"
export DP_Key="<你的 DNSPod Token Key>"
sudo -E bash deploy/scripts/acme-dnspod.sh apps.topix.im /etc/cercis/tls cercis.topix.im
```

所有主版本域名（`https://<app>.apps.topix.im`）与预览分支域名（`https://r<seq>--<app>.apps.topix.im`）均归属同一层 `*.apps.topix.im`，后续新增任意数量应用与预览快照均无需再调用 DNSPod API。

## 3. 启动方式（k3s 容器部署或 systemd）

### 方式 A：k3s + GHCR 镜像（推荐，适合与现有服务隔离共存）

GitHub Actions（`.github/workflows/docker.yml`）自动构建并发布 `ghcr.io/worktools/cercis-apps:latest`（内含 `cercis-server`、`unionid v0.16.0` 与 Respo Web 控制台，不含任何密钥）：

```bash
# 1. 创建隔离命名空间与随机密钥
kubectl apply -f deploy/k3s/namespace.yaml
kubectl -n cercis-apps create secret generic cercis-secrets \
  --from-literal=CERCIS_MASTER_KEY="$(openssl rand -hex 32)" \
  --from-literal=CERCIS_UNIONID_ADMIN_TOKEN="$(openssl rand -hex 32)" \
  --from-literal=CERCIS_UNIONID_SEED_TOKEN="$(openssl rand -hex 24)"

# 2. 部署 StatefulSet（含 initContainer 自动同步 boot-tokens.txt）与 NodePort 30090
kubectl apply -f deploy/k3s/cercis-apps.yaml
kubectl -n cercis-apps rollout status statefulset/cercis-apps
```

宿主机 Caddy 配置按需 HTTPS（无需在服务器存放 DNSPod API Token，通过 `/api/v1/tls-ask` 仅放行已存在的应用与预览域名）：

```caddyfile
# /etc/caddy/Caddyfile 顶部全局块
{
	on_demand_tls {
		ask http://127.0.0.1:30090/api/v1/tls-ask
	}
}

# /etc/caddy/conf.d/cercis-apps.caddy
cercis.topix.im, apps.topix.im {
	encode zstd gzip
	reverse_proxy 127.0.0.1:30090 {
		header_up Host {host}
	}
}

https:// {
	tls {
		on_demand
	}
	@cercis_apps host *.apps.topix.im
	handle @cercis_apps {
		encode zstd gzip
		reverse_proxy 127.0.0.1:30090 {
			header_up Host {host}
		}
	}
	handle {
		abort
	}
}
```

### 方式 B：systemd 直接运行

1. 配置 `/etc/cercis/cercis.env`：

```bash
CERCIS_MASTER_KEY="$(openssl rand -hex 32)"
CERCIS_UNIONID_ADMIN_TOKEN="$(openssl rand -hex 32)"
```

2. 创建引导 Token 文件 `/data/cercis/boot-tokens.txt`（供 `_empty` 种子库初始化）：

```text
_empty=boot_seed_token_replace_me
```

3. 安装并启动 systemd 服务：

```bash
sudo cp deploy/systemd/unionid-hub.service deploy/systemd/cercis-apps.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now unionid-hub cercis-apps
```

4. 加载 `deploy/caddy/Caddyfile`（或等价 Nginx 配置），将 `cercis.topix.im`、`apps.topix.im` 与 `*.apps.topix.im` 反向代理至 `127.0.0.1:7900`（透传 `Host` 头），`cercis-apps.service` 通过 `--console-hosts cercis.topix.im,apps.topix.im` 同时识别两个控制台域名。

## 4. 腾讯云 COS（`/cercis/`）前端资源 CDN 加速配置（本地声明式提交至 k3s）

推荐与集群其余密钥保持一致：**在本地维护 Git 忽略的 `cercis-config.cirru`（权限 `0600`），通过 `kubectl` 作为 K3s `Secret`（`cercis-config`）提交到集群**，不直接上服务器手改文件。

1. 在本地编写 `cercis-config.cirru`（例如 `~/services-ja/secrets/cercis-config.cirru`）：

```cirru
{}
  :cos $ {}
    :bucket |tiye-cn-1306748783
    :region |ap-shanghai
    :prefix |cercis/
    :subaccount "|100057088201(cercis)"
    :cdn-base-url |https://cos-sh.tiye.me
    :secret-id |<填入子账号 SecretId>
    :secret-key |<填入子账号 SecretKey>
    :presign-ttl-secs 900
```

2. 从本地同步到 k3s `cercis-apps` 命名空间（`StatefulSet/cercis-apps` 已通过 `--config-file /etc/cercis/config.cirru` 只读挂载 `Secret/cercis-config`）：

```bash
# 若使用 ~/services-ja 声明式运维目录，直接执行：
cd ~/services-ja && ./ctl sync-cercis

# 或直接使用 kubectl 提交本地配置文件：
kubectl -n cercis-apps create secret generic cercis-config \
  --from-file=config.cirru=./cercis-config.cirru \
  --dry-run=client -o yaml | kubectl apply -f -
kubectl -n cercis-apps rollout restart statefulset/cercis-apps
```

3. 同步完成后，在本地运行 `cercis cdn status` 即可确认 `ready: true` 与 `config_file: /etc/cercis/config.cirru`。

## 5. 定时备份（每小时运行，按天保留最近 3 份）

- **k3s 部署**：直接应用内置 `CronJob`（每小时 `:15` 将 `/data/cercis` 原子归档至宿主机 `/data/cercis-backups/daily/cercis-YYYYMMDD.tar.gz`，每天保留最新 1 份、最多保留 3 天）：

```bash
kubectl apply -f deploy/k3s/backup-cronjob.yaml
```

- **systemd 部署**：将 `deploy/scripts/backup-cron.sh` 加入 root / 运维账号 crontab：

```cron
15 * * * * /opt/cercis-apps/deploy/scripts/backup-cron.sh /data/cercis /data/cercis-backups >> /var/log/cercis-backup.log 2>&1
```

## 限制

- `*.apps.<domain>` 单层泛域名路由要求预览版本使用 `rev<seq>--<slug>.apps.<domain>`（保证 `--` 不落在 IDNA2008 保留的第 3–4 位），应用 `slug` 不可包含连续双连字符 `--`。
