# 应用级独立鉴权接入指南（`/_cercis/auth/*`）

Cercis Apps 为每个已发布应用提供**与平台管理后台彻底隔离**的内置终端用户鉴权能力，保持前后端分离：前端负责发起登录/注册并携带 `Bearer` Token，WASI 后端无需编写密码哈希或会话签发代码，直接读取网关注入的可信身份头即可。

- Raw Markdown 地址：`https://raw.githubusercontent.com/worktools/cercis-apps/main/docs/APP_AUTH.md`

## 1. 隔离边界与命名规范

| 维度 | 命名 / 路径 | 隔离保证 |
| --- | --- | --- |
| UnionID 内建表 | `_cercis_auth_users`（类型 `CercisAuthUser`）<br>`_cercis_auth_sessions`（类型 `CercisAuthSession`） | 存储在**该应用自己的 UnionID 库**内；与平台 `platform_meta.redb` 物理隔离，并随 CoW 预览分支自动隔离分叉 |
| 托管鉴权路径 | `/_cercis/auth/register`<br>`/_cercis/auth/login`<br>`/_cercis/auth/me`<br>`/_cercis/auth/logout`<br>`/_cercis/auth/qr/issue`<br>`/_cercis/auth/qr/claim`<br>`/_cercis/auth/ui` | 挂载在应用主域名（`<slug>.apps.topix.im`）与预览域名（`rev<seq>--<slug>.apps.topix.im`）同域下 |
| 会话 Token | `cercis_u_<random>` | 按应用 ID 域隔离 HMAC-SHA256；平台管理 Token（`cercis_pat_...`）及其他应用 Token 均无法通行 |
| 网关注入可信头 | `x-cercis-user-id`<br>`x-cercis-user-name`<br>`x-cercis-user-role` | 网关转发 `/api/*` 前先剥离客户端伪造的同名头，验签有效后注入真实身份 |

## 2. 开启与配置方式

### 方式 A：在 `cercis.cirru` 中声明（推荐）

```cirru
:auth $ {}
  :mode |cercis-users      ; none（默认公开/自建鉴权）| cercis-users（启用 /_cercis/auth/*）
  :allow-signup true       ; false 时仅首位注册用户（admin）有效，关闭后续自助注册
  :protect-api |required   ; optional（透传身份头，由后端决定）| required（/api/* 未登录直接 401）
```

### 方式 B：通过 CLI 或控制面 API 开启

```bash
# 创建应用时直接开启
cercis app create my-app --auth-mode cercis-users --protect-api required

# 对已有应用动态开启（控制面 PATCH）
curl -X PATCH https://cercis.topix.im/api/v1/apps/notes \
  -H "Authorization: Bearer <platform_pat>" \
  -H "Content-Type: application/json" \
  -d '{"auth_mode":"cercis_users","auth_allow_signup":true,"auth_protect_api":"required"}'
```

> 当 `protect_api = required` 时，`/api/health` 保持放行供健康探测使用，其余 `/api/*` 未携带有效 `cercis_u_` Bearer Token 时由网关直接返回 `HTTP 401`。

## 3. `/_cercis/auth/*` 接口契约

### 注册：`POST /_cercis/auth/register`

首位在该应用数据库注册的用户自动获得 `role: "admin"`，后续注册用户为 `role: "member"`。

```json
// Request
{
  "username": "alice",
  "email": "alice@example.com",
  "password": "at-least-8-chars-password"
}

// Response (HTTP 201)
{
  "ok": true,
  "app": "notes",
  "token": "cercis_u_...",
  "user": {
    "id": "u_1798616780123_1",
    "username": "alice",
    "email": "alice@example.com",
    "role": "admin"
  },
  "expires_at_ms": 1799826380123
}
```

### 登录：`POST /_cercis/auth/login`

```json
// Request（username 可填用户名或邮箱）
{
  "username": "alice",
  "password": "at-least-8-chars-password"
}

// Response (HTTP 200) — 同 register 返回结构
```

### 校验当前会话：`GET /_cercis/auth/me`

```bash
curl https://notes.apps.topix.im/_cercis/auth/me \
  -H "Authorization: Bearer cercis_u_..."
```

```json
// Response (HTTP 200)
{
  "ok": true,
  "app": "notes",
  "user": {
    "id": "u_1798616780123_1",
    "username": "alice",
    "role": "admin"
  },
  "expires_at_ms": 1799826380123
}
```

### 退出登录：`POST /_cercis/auth/logout`

```bash
curl -X POST https://notes.apps.topix.im/_cercis/auth/logout \
  -H "Authorization: Bearer cercis_u_..."
```

### 终端用户自助改密：`POST /_cercis/auth/change-password`

```json
// Request（带 Authorization: Bearer cercis_u_...）
{
  "current_password": "old-password-123",
  "new_password": "new-password-456"
}
```

### 私有应用终端用户命令行管理（关闭公开注册时同样可用）

```bash
cercis auth users notes
cercis auth create-user notes --username bob --password strong-pass --role member
cercis auth set-role notes bob --role admin
cercis auth reset-password notes bob --password new-strong-pass
cercis auth delete-user notes bob
```

### 托管终端用户附件直传：`POST /_cercis/files/presign`

复用全局 COS（`/cercis/<slug>/uploads/<user_id>/...`）与当前 `/_cercis/auth` 会话，前端无需后端签名代码即可直传最大 20 MiB 的图片或附件：

```json
// Request（开启鉴权的应用需带 Authorization: Bearer cercis_u_...）
{
  "filename": "screenshot.png",
  "content_type": "image/png",
  "size": 102400
}

// Response (HTTP 200) -> 前端直接 HTTP PUT 到 upload_url，业务库保存 cdn_url
{
  "ok": true,
  "object_key": "cercis/notes/uploads/u_.../1798...-screenshot.png",
  "upload_url": "https://tiye-cn-1306748783.cos.ap-shanghai.myqcloud.com/...",
  "cdn_url": "https://cos-sh.tiye.me/cercis/notes/uploads/u_.../1798...-screenshot.png",
  "method": "PUT"
}
```

### 开箱即用托管登录页与手机扫码免密接力：`GET /_cercis/auth/ui?next=/`

如果前端不想自己实现登录表单，直接跳转 `/_cercis/auth/ui?next=/`：
- 页面登录/注册成功后会自动将 Token 写入同域 `localStorage["cercis_app_token"]` 并跳回 `next` 路径；
- **跨设备二维码免密接力**：已在桌面浏览器登录的用户打开 `/_cercis/auth/ui`（或由业务前端调用 `POST /_cercis/auth/qr/issue` 携带当前 `Bearer cercis_u_...`）可生成 **90 秒有效、一次性使用** 的 SVG 登录二维码；手机相机直接扫码（或移动端 Chrome 通过页面内置 `BarcodeDetector` 按钮扫码）访问 `/_cercis/auth/qr/claim?ticket=...&next=/` 即可签发全新独立会话写入手机 `localStorage["cercis_app_token"]`，免去移动端输入长密码。

### 防暴力破解限流

`POST /_cercis/auth/login`（及平台 `/api/v1/auth/login`）内置按客户端 IP + 账号维度的滑动窗口限流：5 分钟内连续失败达 10 次将返回 `HTTP 429 Too Many Requests`（`E_RATE_LIMITED`），登录成功后自动清零计数。

## 4. 前端与 WASI 后端接入要点

- **前端（参考 `examples/calcit-fullstack-notes`）**：
  1. 启动时读取 `localStorage["cercis_app_token"]` 并调用 `GET /_cercis/auth/me`；
  2. 无有效会话时停留在登录/注册门禁页（或跳转 `/_cercis/auth/ui?next=/`），不渲染业务内容；
  3. 业务请求统一带 `Authorization: Bearer <token>`，收到 `401` 时清理本地 Token 回到登录门禁。
- **WASI 后端**：
  - 直接读取请求头 `x-cercis-user-id`、`x-cercis-user-name`、`x-cercis-user-role` 即可判断当前终端用户与角色，无需自建密码与会话校验。

## 限制

- 内置会话有效期固定为 14 天，过期后需重新调用 `/_cercis/auth/login`。
- 若应用希望对接第三方 OAuth 或自定义登录流，可将 `:mode` 设为 `none` 并自行在 WASI 后端处理（网关会原样透传非 `cercis_u_` 的 `Authorization` 头）。
