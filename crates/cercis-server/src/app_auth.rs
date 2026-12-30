//! Per-application end-user authentication hosted at `/_cercis/auth/*`.
//!
//! End-user accounts and sessions live strictly inside each published application's own
//! UnionID database (`_cercis_auth_users` and `_cercis_auth_sessions`), completely isolated
//! from platform admin credentials (`platform_meta.redb`) and automatically CoW-branched
//! with every preview revision.

use axum::Json;
use axum::body::Bytes;
use axum::extract::Request;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use axum::response::{Html, IntoResponse, Response};
use cercis_core::{
    AppApiProtect, AppAuthMode, AppRecord, CercisError, RevisionRecord, generate_app_user_token,
    hash_password, now_ms, verify_password,
};
use cercis_storage::{CercisAppEndUser, CercisAppEndUserSession};
use serde::Deserialize;

use crate::{ServerState, error_response};

pub const CERCIS_AUTH_PATH_PREFIX: &str = "/_cercis/auth/";
pub const HEADER_CERCIS_USER_ID: &str = "x-cercis-user-id";
pub const HEADER_CERCIS_USER_NAME: &str = "x-cercis-user-name";
pub const HEADER_CERCIS_USER_ROLE: &str = "x-cercis-user-role";

const APP_SESSION_TTL_MS: i64 = 14 * 24 * 3_600_000; // 14 days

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

/// Handle `/_cercis/auth/{register,login,me,logout,ui}` on a tenant host.
pub async fn serve_cercis_app_auth(
    state: &ServerState,
    app: &AppRecord,
    rev: &RevisionRecord,
    db_token: &str,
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
                return error_response(CercisError::unauthorized("invalid username or password"));
            };
            if !verify_password(&payload.password, &user.password_hash) {
                return error_response(CercisError::unauthorized("invalid username or password"));
            }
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
        _ => error_response(CercisError::not_found(format!(
            "unknown /_cercis/auth endpoint '{path}'"
        ))),
    }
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
        r#"<button type="button" id="toggle" style="background:#f1f5f9;color:#0f172a">切换到注册</button>"#
    } else {
        ""
    };
    format!(
        r#"<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>{escaped_name} · Cercis App 登录</title>
  <style>
    body{{margin:0;font-family:-apple-system,BlinkMacSystemFont,system-ui,sans-serif;background:#f8fafc;color:#0f172a;display:flex;min-height:100vh;align-items:center;justify-content:center;padding:16px}}
    .card{{width:100%;max-width:380px;background:#fff;border:1px solid #e2e8f0;border-radius:14px;padding:24px;box-shadow:0 4px 20px rgba(15,23,42,.05)}}
    h2{{margin:0 0 6px;font-size:20px}} .sub{{margin:0 0 18px;color:#64748b;font-size:13px}}
    input{{width:100%;box-sizing:border-box;padding:10px 12px;margin:0 0 10px;border:1px solid #cbd5e1;border-radius:8px;font-size:14px}}
    button{{width:100%;padding:10px 14px;border:none;border-radius:8px;background:#2563eb;color:#fff;font-size:14px;font-weight:600;cursor:pointer;margin-top:4px}}
    .err{{color:#b91c1c;font-size:13px;min-height:20px;margin:6px 0}}
  </style>
</head>
<body>
  <form class="card" id="f">
    <h2 id="title">{escaped_name}</h2>
    <p class="sub">应用独立账号体系（<code>{slug}</code> · <code>/_cercis/auth</code>）</p>
    <input id="u" placeholder="用户名" autocomplete="username" required />
    <input id="e" placeholder="邮箱（可选）" autocomplete="email" style="display:none" />
    <input id="p" type="password" placeholder="密码（至少 8 位）" autocomplete="current-password" required />
    <div class="err" id="err"></div>
    <button type="submit" id="submit">登录</button>
    {signup_btn}
  </form>
  <script>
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
</html>"#
    )
}
