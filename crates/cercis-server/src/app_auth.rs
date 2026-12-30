//! Per-application end-user authentication hosted at `/_cercis/auth/*`.
//!
//! Includes Argon2id password registration/login, cross-device single-use QR code handoff
//! (`POST /_cercis/auth/qr/issue` -> server-rendered SVG QR + `GET /_cercis/auth/qr/claim`),
//! native Chrome Mobile `BarcodeDetector` scanner inside `/_cercis/auth/ui`, and sliding-window
//! brute-force rate limiting.

use axum::Json;
use axum::body::Bytes;
use axum::extract::Request;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use axum::response::{Html, IntoResponse, Response};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use cercis_core::{
    AppApiProtect, AppAuthMode, AppRecord, CercisError, RevisionRecord, generate_app_user_token,
    hash_password, now_ms, verify_password,
};
use cercis_storage::{CercisAppEndUser, CercisAppEndUserSession};
use qrcode::QrCode;
use qrcode::render::svg;
use serde::Deserialize;

use crate::{ServerState, error_response};

pub const CERCIS_AUTH_PATH_PREFIX: &str = "/_cercis/auth/";
pub const HEADER_CERCIS_USER_ID: &str = "x-cercis-user-id";
pub const HEADER_CERCIS_USER_NAME: &str = "x-cercis-user-name";
pub const HEADER_CERCIS_USER_ROLE: &str = "x-cercis-user-role";

const APP_SESSION_TTL_MS: i64 = 14 * 24 * 3_600_000; // 14 days
const QR_TICKET_TTL_MS: i64 = 90_000; // 90 seconds single-use handoff

/// Short-lived single-use cross-device QR login ticket scoped strictly to `(app_id, db_name)`.
#[derive(Debug, Clone)]
pub struct QrHandoffTicket {
    pub app_id: u64,
    pub db_name: String,
    pub user_id: String,
    pub username: String,
    pub role: String,
    pub expires_at_ms: i64,
}

/// Unconditionally strip client-supplied `x-cercis-user-*` headers so callers cannot spoof identity.
pub fn strip_spoofed_cercis_user_headers(headers: &mut HeaderMap) {
    headers.remove(HEADER_CERCIS_USER_ID);
    headers.remove(HEADER_CERCIS_USER_NAME);
    headers.remove(HEADER_CERCIS_USER_ROLE);
}

/// Extract a per-app end-user Bearer token (`cercis_u_...`) if present in `Authorization`.
pub fn extract_app_bearer_token(headers: &HeaderMap) -> Option<String> {
    let raw = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| {
            s.strip_prefix("Bearer ")
                .or_else(|| s.strip_prefix("bearer "))
        })?
        .trim();
    if raw.starts_with("cercis_u_") {
        Some(raw.to_owned())
    } else {
        None
    }
}

/// Verify optional/required `cercis_u_` Bearer token on `/api/*` and inject trusted
/// `x-cercis-user-{id,name,role}` headers for the WASI backend.
pub async fn verify_and_inject_app_user_headers(
    state: &ServerState,
    app: &AppRecord,
    rev: &RevisionRecord,
    db_token: &str,
    path: &str,
    headers: &mut HeaderMap,
) -> std::result::Result<(), Response> {
    strip_spoofed_cercis_user_headers(headers);

    if app.auth_mode != AppAuthMode::CercisUsers {
        return Ok(());
    }

    let req_prefix = format!("cercis-auth-verify-{}-r{}", app.slug, rev.seq);
    if let Some(raw_tok) = extract_app_bearer_token(headers) {
        let token_hmac = state.sealer.hash_app_user_token(app.id, &raw_tok);
        if let Ok(Some(sess)) = state
            .unionid
            .cercis_auth_lookup_session(db_token, &req_prefix, &token_hmac)
            .await
        {
            if let Ok(v) = HeaderValue::from_str(&sess.user_id) {
                headers.insert(HeaderName::from_static(HEADER_CERCIS_USER_ID), v);
            }
            if let Ok(v) = HeaderValue::from_str(&sess.username) {
                headers.insert(HeaderName::from_static(HEADER_CERCIS_USER_NAME), v);
            }
            if let Ok(v) = HeaderValue::from_str(&sess.role) {
                headers.insert(HeaderName::from_static(HEADER_CERCIS_USER_ROLE), v);
            }
            return Ok(());
        }
    }

    if app.auth_protect_api == AppApiProtect::Required && !path.ends_with("/health") {
        return Err(error_response(CercisError::unauthorized(
            "authentication required; sign in via /_cercis/auth/login or /_cercis/auth/ui",
        )));
    }

    Ok(())
}

#[derive(Deserialize)]
struct AppRegisterReq {
    username: String,
    #[serde(default)]
    email: String,
    password: String,
}

#[derive(Deserialize)]
struct AppLoginReq {
    username: String,
    password: String,
}

#[derive(Deserialize)]
struct AppChangePasswordReq {
    current_password: String,
    new_password: String,
}

/// Handle `/_cercis/auth/{register,login,me,logout,ui,qr/issue,qr/claim}` on a tenant host.
#[allow(clippy::too_many_arguments)]
pub async fn serve_cercis_app_auth(
    state: &ServerState,
    app: &AppRecord,
    rev: &RevisionRecord,
    is_production: bool,
    db_token: &str,
    raw_host: &str,
    method: &Method,
    path: &str,
    req: Request,
) -> Response {
    if app.auth_mode != AppAuthMode::CercisUsers {
        return error_response(CercisError::not_found(format!(
            "built-in /_cercis/auth/* is disabled for app '{}'; enable `auth_mode = cercis_users`",
            app.slug
        )));
    }

    let sub = path.strip_prefix(CERCIS_AUTH_PATH_PREFIX).unwrap_or("");
    let req_prefix = format!("cercis-auth-{}-r{}", app.slug, rev.seq);
    let headers = req.headers().clone();
    let query_str = req.uri().query().unwrap_or("").to_owned();
    let active_db_name = if is_production || rev.db_token_enc.is_empty() {
        app.prod_db_name.as_str()
    } else {
        rev.db_name.as_str()
    };

    match (method, sub) {
        (&Method::GET, "ui") => Html(render_hosted_auth_ui(
            &app.name,
            &app.slug,
            app.auth_allow_signup,
        ))
        .into_response(),
        (&Method::POST, "register") => {
            let body: Bytes = match axum::body::to_bytes(req.into_body(), 64 * 1024).await {
                Ok(b) => b,
                Err(e) => {
                    return error_response(CercisError::bad_request(format!("read body: {e}")));
                }
            };
            let payload: AppRegisterReq = match serde_json::from_slice(&body) {
                Ok(p) => p,
                Err(e) => {
                    return error_response(CercisError::bad_request(format!("invalid JSON: {e}")));
                }
            };
            let uname = payload.username.trim();
            if uname.len() < 2 || uname.len() > 64 {
                return error_response(CercisError::bad_request(
                    "username must be 2..=64 characters",
                ));
            }
            let existing_users = match state
                .unionid
                .cercis_auth_list_users(db_token, &req_prefix)
                .await
            {
                Ok(u) => u,
                Err(e) => return error_response(e),
            };
            if !existing_users.is_empty() && !app.auth_allow_signup {
                return error_response(CercisError::forbidden(
                    "end-user signup is disabled for this application",
                ));
            }
            if existing_users
                .iter()
                .any(|u| u.username.eq_ignore_ascii_case(uname))
            {
                return error_response(CercisError::conflict(format!(
                    "username '{uname}' already exists"
                )));
            }
            let password_hash = match hash_password(&payload.password) {
                Ok(h) => h,
                Err(e) => return error_response(e),
            };
            let role = if existing_users.is_empty() {
                "admin"
            } else {
                "member"
            };
            let now = now_ms();
            let user = CercisAppEndUser {
                id: format!("u_{}_{}", now, existing_users.len() + 1),
                username: uname.to_owned(),
                email: payload.email.trim().to_owned(),
                password_hash,
                role: role.to_owned(),
                created_at_ms: now,
            };
            if let Err(e) = state
                .unionid
                .cercis_auth_insert_user(db_token, &req_prefix, &user)
                .await
            {
                return error_response(e);
            }
            issue_session_response(
                state,
                app,
                db_token,
                &req_prefix,
                &user,
                StatusCode::CREATED,
            )
            .await
        }
        (&Method::POST, "login") => {
            let body: Bytes = match axum::body::to_bytes(req.into_body(), 64 * 1024).await {
                Ok(b) => b,
                Err(e) => {
                    return error_response(CercisError::bad_request(format!("read body: {e}")));
                }
            };
            let payload: AppLoginReq = match serde_json::from_slice(&body) {
                Ok(p) => p,
                Err(e) => {
                    return error_response(CercisError::bad_request(format!("invalid JSON: {e}")));
                }
            };
            let uname = payload.username.trim();
            let rate_scope = format!("app-login:{}", app.slug);
            let rate_key = format!(
                "{}:{}",
                client_ip_hint(&headers),
                uname.to_ascii_lowercase()
            );
            if let Err(rate_err) = state.rate_limiter.check_allowed(&rate_scope, &rate_key) {
                return error_response(rate_err);
            }

            let users = match state
                .unionid
                .cercis_auth_list_users(db_token, &req_prefix)
                .await
            {
                Ok(u) => u,
                Err(e) => return error_response(e),
            };
            let Some(user) = users.into_iter().find(|u| {
                u.username.eq_ignore_ascii_case(uname)
                    || (!u.email.is_empty() && u.email.eq_ignore_ascii_case(uname))
            }) else {
                state.rate_limiter.record_failure(&rate_scope, &rate_key);
                return error_response(CercisError::unauthorized("invalid username or password"));
            };
            if !verify_password(&payload.password, &user.password_hash) {
                state.rate_limiter.record_failure(&rate_scope, &rate_key);
                return error_response(CercisError::unauthorized("invalid username or password"));
            }
            state.rate_limiter.clear(&rate_scope, &rate_key);
            issue_session_response(state, app, db_token, &req_prefix, &user, StatusCode::OK).await
        }
        (&Method::GET, "me") => {
            let Some(raw_tok) = extract_app_bearer_token(&headers) else {
                return error_response(CercisError::unauthorized("missing cercis_u_ bearer token"));
            };
            let token_hmac = state.sealer.hash_app_user_token(app.id, &raw_tok);
            match state
                .unionid
                .cercis_auth_lookup_session(db_token, &req_prefix, &token_hmac)
                .await
            {
                Ok(Some(sess)) => Json(serde_json::json!({
                    "ok": true,
                    "app": app.slug,
                    "user": {
                        "id": sess.user_id,
                        "username": sess.username,
                        "role": sess.role,
                    },
                    "expires_at_ms": sess.expires_at_ms,
                }))
                .into_response(),
                Ok(None) => error_response(CercisError::unauthorized("invalid or expired session")),
                Err(e) => error_response(e),
            }
        }
        (&Method::POST, "logout") => {
            if let Some(raw_tok) = extract_app_bearer_token(&headers) {
                let token_hmac = state.sealer.hash_app_user_token(app.id, &raw_tok);
                let _ = state
                    .unionid
                    .cercis_auth_delete_session(db_token, &req_prefix, &token_hmac)
                    .await;
            }
            Json(serde_json::json!({ "ok": true })).into_response()
        }
        (&Method::POST, "change-password") => {
            let Some(raw_tok) = extract_app_bearer_token(&headers) else {
                return error_response(CercisError::unauthorized("missing cercis_u_ bearer token"));
            };
            let body = match axum::body::to_bytes(req.into_body(), 16 * 1024).await {
                Ok(b) => b,
                Err(e) => {
                    return error_response(CercisError::bad_request(format!("read body: {e}")));
                }
            };
            let payload: AppChangePasswordReq = match serde_json::from_slice(&body) {
                Ok(p) => p,
                Err(e) => {
                    return error_response(CercisError::bad_request(format!("invalid JSON: {e}")));
                }
            };
            if payload.new_password.len() < 8 {
                return error_response(CercisError::bad_request(
                    "new_password must be at least 8 characters",
                ));
            }
            let token_hmac = state.sealer.hash_app_user_token(app.id, &raw_tok);
            let sess = match state
                .unionid
                .cercis_auth_lookup_session(db_token, &req_prefix, &token_hmac)
                .await
            {
                Ok(Some(s)) => s,
                Ok(None) => {
                    return error_response(CercisError::unauthorized("invalid or expired session"));
                }
                Err(e) => return error_response(e),
            };
            let users = match state
                .unionid
                .cercis_auth_list_users(db_token, &req_prefix)
                .await
            {
                Ok(u) => u,
                Err(e) => return error_response(e),
            };
            let Some(user) = users.into_iter().find(|u| u.id == sess.user_id) else {
                return error_response(CercisError::not_found("user account not found"));
            };
            if !verify_password(&payload.current_password, &user.password_hash) {
                return error_response(CercisError::unauthorized("current password is incorrect"));
            }
            let new_phc = match hash_password(&payload.new_password) {
                Ok(p) => p,
                Err(e) => return error_response(e),
            };
            if let Err(e) = state
                .unionid
                .cercis_auth_update_user_password(db_token, &req_prefix, &user.id, &new_phc)
                .await
            {
                return error_response(e);
            }
            Json(serde_json::json!({
                "ok": true,
                "username": user.username,
            }))
            .into_response()
        }
        (&Method::POST, "qr/issue") => {
            let Some(raw_tok) = extract_app_bearer_token(&headers) else {
                return error_response(CercisError::unauthorized(
                    "sign in on desktop first to issue a mobile QR handoff code",
                ));
            };
            let token_hmac = state.sealer.hash_app_user_token(app.id, &raw_tok);
            let sess = match state
                .unionid
                .cercis_auth_lookup_session(db_token, &req_prefix, &token_hmac)
                .await
            {
                Ok(Some(s)) => s,
                Ok(None) => {
                    return error_response(CercisError::unauthorized("invalid or expired session"));
                }
                Err(e) => return error_response(e),
            };

            let mut rand_bytes = [0_u8; 24];
            if let Err(e) = getrandom::fill(&mut rand_bytes) {
                return error_response(CercisError::internal(format!("generate QR ticket: {e}")));
            }
            let ticket_code = format!("qr_{}", URL_SAFE_NO_PAD.encode(rand_bytes));
            let now = now_ms();
            let expires_at_ms = now + QR_TICKET_TTL_MS;
            {
                let mut map = state.qr_tickets.lock().expect("qr_tickets mutex");
                map.retain(|_, t| t.expires_at_ms > now);
                map.insert(
                    ticket_code.clone(),
                    QrHandoffTicket {
                        app_id: app.id,
                        db_name: active_db_name.to_owned(),
                        user_id: sess.user_id,
                        username: sess.username,
                        role: sess.role,
                        expires_at_ms,
                    },
                );
            }

            let scheme = if headers
                .get("x-forwarded-proto")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|p| p.eq_ignore_ascii_case("https"))
                || state.config.public_scheme == "https"
            {
                "https"
            } else {
                "http"
            };
            let claim_path = format!("/_cercis/auth/qr/claim?ticket={ticket_code}&next=/");
            let claim_url = format!("{scheme}://{raw_host}{claim_path}");
            let qr_svg = render_qr_svg(&claim_url).unwrap_or_default();

            (
                StatusCode::CREATED,
                Json(serde_json::json!({
                    "ok": true,
                    "ticket": ticket_code,
                    "claim_path": claim_path,
                    "claim_url": claim_url,
                    "qr_svg": qr_svg,
                    "expires_at_ms": expires_at_ms,
                })),
            )
                .into_response()
        }
        (&Method::GET, "qr/claim") => {
            let ticket_param = parse_query_param(&query_str, "ticket").unwrap_or_default();
            let next_param = parse_query_param(&query_str, "next")
                .filter(|s| s.starts_with('/'))
                .unwrap_or_else(|| "/".to_owned());
            if ticket_param.is_empty() {
                return error_response(CercisError::bad_request("missing ticket query parameter"));
            }
            let now = now_ms();
            let claimed = {
                let mut map = state.qr_tickets.lock().expect("qr_tickets mutex");
                map.retain(|_, t| t.expires_at_ms > now);
                match map.get(&ticket_param) {
                    Some(t) if t.app_id == app.id && t.db_name == active_db_name => {
                        map.remove(&ticket_param)
                    }
                    _ => None,
                }
            };
            let Some(ticket) = claimed else {
                return (
                    StatusCode::UNAUTHORIZED,
                    Html("<!doctype html><html><body style='font-family:system-ui;text-align:center;padding:48px'><h3>二维码已过期或已使用</h3><p>请在已登录设备上重新生成二维码。</p></body></html>"),
                )
                    .into_response();
            };

            let raw_token = match generate_app_user_token() {
                Ok(t) => t,
                Err(e) => return error_response(e),
            };
            let sess = CercisAppEndUserSession {
                token_hmac: state.sealer.hash_app_user_token(app.id, &raw_token),
                user_id: ticket.user_id,
                username: ticket.username.clone(),
                role: ticket.role,
                expires_at_ms: now + APP_SESSION_TTL_MS,
                created_at_ms: now,
            };
            if let Err(e) = state
                .unionid
                .cercis_auth_insert_session(db_token, &req_prefix, &sess)
                .await
            {
                return error_response(e);
            }

            if query_str.contains("format=json") {
                return Json(serde_json::json!({
                    "ok": true,
                    "token": raw_token,
                    "username": ticket.username,
                    "next": next_param,
                }))
                .into_response();
            }

            let tok_json = serde_json::to_string(&raw_token).unwrap_or_default();
            let next_json = serde_json::to_string(&next_param).unwrap_or_default();
            Html(format!(
                r#"<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>扫码登录成功</title></head>
<body style="font-family:system-ui,sans-serif;text-align:center;padding:48px;color:#0f172a">
  <h3>扫码登录成功</h3>
  <p>正在进入应用...</p>
  <script>
    localStorage.setItem("cercis_app_token", {tok_json});
    location.replace({next_json});
  </script>
</body></html>"#
            ))
            .into_response()
        }
        _ => error_response(CercisError::not_found(format!(
            "unknown /_cercis/auth endpoint '{path}'"
        ))),
    }
}

pub fn client_ip_hint(headers: &HeaderMap) -> String {
    headers
        .get("x-forwarded-for")
        .or_else(|| headers.get("x-real-ip"))
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(',').next())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("local")
        .to_owned()
}

fn parse_query_param(query: &str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == key
        {
            return Some(v.to_owned());
        }
    }
    None
}

fn render_qr_svg(url: &str) -> Option<String> {
    let code = QrCode::new(url.as_bytes()).ok()?;
    Some(
        code.render::<svg::Color<'_>>()
            .min_dimensions(200, 200)
            .dark_color(svg::Color("#0f172a"))
            .light_color(svg::Color("#ffffff"))
            .build(),
    )
}

async fn issue_session_response(
    state: &ServerState,
    app: &AppRecord,
    db_token: &str,
    req_prefix: &str,
    user: &CercisAppEndUser,
    code: StatusCode,
) -> Response {
    let raw_token = match generate_app_user_token() {
        Ok(t) => t,
        Err(e) => return error_response(e),
    };
    let now = now_ms();
    let sess = CercisAppEndUserSession {
        token_hmac: state.sealer.hash_app_user_token(app.id, &raw_token),
        user_id: user.id.clone(),
        username: user.username.clone(),
        role: user.role.clone(),
        expires_at_ms: now + APP_SESSION_TTL_MS,
        created_at_ms: now,
    };
    if let Err(e) = state
        .unionid
        .cercis_auth_insert_session(db_token, req_prefix, &sess)
        .await
    {
        return error_response(e);
    }
    (
        code,
        Json(serde_json::json!({
            "ok": true,
            "app": app.slug,
            "token": raw_token,
            "user": {
                "id": user.id,
                "username": user.username,
                "email": user.email,
                "role": user.role,
            },
            "expires_at_ms": sess.expires_at_ms,
        })),
    )
        .into_response()
}

fn render_hosted_auth_ui(app_name: &str, slug: &str, allow_signup: bool) -> String {
    let escaped_name = app_name
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    let signup_btn = if allow_signup {
        r#"<button type="button" id="toggle" class="sec">切换到注册</button>"#
    } else {
        ""
    };
    format!(
        r##"<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>{escaped_name} · Cercis App 登录</title>
  <style>
    body{{margin:0;font-family:-apple-system,BlinkMacSystemFont,system-ui,sans-serif;background:#f8fafc;color:#0f172a;display:flex;min-height:100vh;align-items:center;justify-content:center;padding:16px}}
    .card{{width:100%;max-width:390px;background:#fff;border:1px solid #e2e8f0;border-radius:14px;padding:24px;box-shadow:0 4px 20px rgba(15,23,42,.05)}}
    h2{{margin:0 0 6px;font-size:20px}} .sub{{margin:0 0 18px;color:#64748b;font-size:13px}}
    input{{width:100%;box-sizing:border-box;padding:10px 12px;margin:0 0 10px;border:1px solid #cbd5e1;border-radius:8px;font-size:14px}}
    button{{width:100%;padding:10px 14px;border:none;border-radius:8px;background:#2563eb;color:#fff;font-size:14px;font-weight:600;cursor:pointer;margin-top:6px}}
    button.sec{{background:#f1f5f9;color:#0f172a}}
    .err{{color:#b91c1c;font-size:13px;min-height:18px;margin:4px 0}}
    #qr-box{{text-align:center;margin-top:14px;display:none}}
    #qr-box svg{{max-width:210px;height:auto;border:1px solid #e2e8f0;border-radius:10px;padding:8px}}
    #scan-video{{width:100%;border-radius:10px;margin-top:10px;display:none}}
  </style>
</head>
<body>
  <div class="card">
    <h2>{escaped_name}</h2>
    <p class="sub">应用独立账号体系（<code>{slug}</code> · <code>/_cercis/auth</code>）</p>
    <div id="logged-in-panel" style="display:none">
      <p style="font-size:14px;margin:0 0 10px">当前已登录：<strong id="cur-user"></strong></p>
      <button type="button" id="gen-qr-btn">生成手机扫码登录二维码（90 秒有效）</button>
      <div id="qr-box"></div>
      <div style="margin-top:14px;padding-top:12px;border-top:1px solid #e2e8f0">
        <button type="button" id="toggle-pw-btn" class="sec">修改密码</button>
        <form id="pw-form" style="display:none;margin-top:10px">
          <input id="old-pw" type="password" placeholder="当前密码" autocomplete="current-password" required />
          <input id="new-pw" type="password" placeholder="新密码（至少 8 位）" autocomplete="new-password" required />
          <div class="err" id="pw-msg"></div>
          <button type="submit">确认修改密码</button>
        </form>
        <button type="button" id="logout-btn" class="sec" style="color:#b91c1c">退出登录</button>
      </div>
      <button type="button" class="sec" onclick="location.replace('/')">返回应用首页</button>
    </div>
    <form id="f">
      <input id="u" placeholder="用户名" autocomplete="username" required />
      <input id="e" placeholder="邮箱（可选）" autocomplete="email" style="display:none" />
      <input id="p" type="password" placeholder="密码（至少 8 位）" autocomplete="current-password" required />
      <div class="err" id="err"></div>
      <button type="submit" id="submit">登录</button>
      {signup_btn}
      <button type="button" id="scan-btn" class="sec" style="display:none">摄像头扫码免密登录</button>
      <video id="scan-video" playsinline muted></video>
    </form>
  </div>
  <script>
    const existingTok = localStorage.getItem("cercis_app_token");
    if (existingTok) {{
      fetch("/_cercis/auth/me", {{ headers: {{ Authorization: "Bearer " + existingTok }} }})
        .then(r => r.json())
        .then(d => {{
          if (d && d.ok && d.user) {{
            document.getElementById("logged-in-panel").style.display = "block";
            document.getElementById("f").style.display = "none";
            document.getElementById("cur-user").textContent = d.user.username + " (" + d.user.role + ")";
          }}
        }}).catch(() => {{}});
    }}
    document.getElementById("toggle-pw-btn").onclick = () => {{
      const pf = document.getElementById("pw-form");
      pf.style.display = pf.style.display === "none" ? "block" : "none";
      document.getElementById("pw-msg").textContent = "";
    }};
    document.getElementById("pw-form").onsubmit = async (ev) => {{
      ev.preventDefault();
      const msgEl = document.getElementById("pw-msg");
      msgEl.style.color = "#b91c1c";
      msgEl.textContent = "";
      const tok = localStorage.getItem("cercis_app_token");
      const resp = await fetch("/_cercis/auth/change-password", {{
        method: "POST",
        headers: {{ "content-type": "application/json", Authorization: "Bearer " + tok }},
        body: JSON.stringify({{
          current_password: document.getElementById("old-pw").value,
          new_password: document.getElementById("new-pw").value,
        }}),
      }});
      const d = await resp.json();
      if (!resp.ok || !d.ok) {{
        msgEl.textContent = (d.error && d.error.message) || "修改失败";
        return;
      }}
      msgEl.style.color = "#15803d";
      msgEl.textContent = "密码已更新";
      document.getElementById("old-pw").value = "";
      document.getElementById("new-pw").value = "";
    }};
    document.getElementById("logout-btn").onclick = async () => {{
      const tok = localStorage.getItem("cercis_app_token");
      if (tok) {{
        await fetch("/_cercis/auth/logout", {{
          method: "POST",
          headers: {{ Authorization: "Bearer " + tok }},
        }}).catch(() => {{}});
      }}
      localStorage.removeItem("cercis_app_token");
      location.reload();
    }};
    document.getElementById("gen-qr-btn").onclick = async () => {{
      const tok = localStorage.getItem("cercis_app_token");
      const resp = await fetch("/_cercis/auth/qr/issue", {{
        method: "POST",
        headers: {{ Authorization: "Bearer " + tok }},
      }});
      const d = await resp.json();
      const box = document.getElementById("qr-box");
      if (d.ok) {{
        box.style.display = "block";
        box.innerHTML = d.qr_svg + "<div style='font-size:12px;color:#64748b;margin-top:6px'>手机相机或浏览器直接扫码即可免密登录（单次有效）</div>";
      }}
    }};
    if ("BarcodeDetector" in window) {{
      const scanBtn = document.getElementById("scan-btn");
      const video = document.getElementById("scan-video");
      scanBtn.style.display = "block";
      scanBtn.onclick = async () => {{
        try {{
          const stream = await navigator.mediaDevices.getUserMedia({{ video: {{ facingMode: "environment" }} }});
          video.srcObject = stream;
          video.style.display = "block";
          await video.play();
          const detector = new BarcodeDetector({{ formats: ["qr_code"] }});
          const timer = setInterval(async () => {{
            const codes = await detector.detect(video);
            if (codes.length > 0 && codes[0].rawValue) {{
              clearInterval(timer);
              stream.getTracks().forEach(t => t.stop());
              location.href = codes[0].rawValue;
            }}
          }}, 250);
        }} catch (e) {{
          document.getElementById("err").textContent = "无法打开摄像头：" + e.message;
        }}
      }};
    }}
    let mode = "login";
    const toggle = document.getElementById("toggle");
    const emailEl = document.getElementById("e");
    const submitEl = document.getElementById("submit");
    const errEl = document.getElementById("err");
    if (toggle) toggle.onclick = () => {{
      mode = mode === "login" ? "register" : "login";
      emailEl.style.display = mode === "register" ? "block" : "none";
      submitEl.textContent = mode === "register" ? "注册并登录" : "登录";
      toggle.textContent = mode === "register" ? "返回登录" : "切换到注册";
      errEl.textContent = "";
    }};
    document.getElementById("f").onsubmit = async (ev) => {{
      ev.preventDefault();
      errEl.textContent = "";
      const body = {{ username: document.getElementById("u").value, password: document.getElementById("p").value }};
      if (mode === "register") body.email = emailEl.value;
      const resp = await fetch("/_cercis/auth/" + mode, {{
        method: "POST",
        headers: {{ "content-type": "application/json" }},
        body: JSON.stringify(body),
      }});
      const data = await resp.json();
      if (!resp.ok || !data.ok) {{
        errEl.textContent = (data.error && data.error.message) || "操作失败";
        return;
      }}
      localStorage.setItem("cercis_app_token", data.token);
      const next = new URLSearchParams(location.search).get("next") || "/";
      location.replace(next.startsWith("/") ? next : "/");
    }};
  </script>
</body>
</html>"##
    )
}
