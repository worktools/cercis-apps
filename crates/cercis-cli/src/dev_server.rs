//! `cercis dev` — Zero-config local full-stack development gateway.
//!
//! Spawns a local `unionid` database with incremental `migrations/*.unid`, runs the exact same
//! `WasiHttpPool` (`wasi:http/proxy@0.2`) as production with automatic hot-reload whenever
//! `build/program.wasm` changes, mocks `/_cercis/auth/*` + `/_cercis/telemetry/error` +
//! `/_cercis/cron/*`, and proxies frontend requests to Vite (HMR) or static `dist/`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::TcpListener as StdTcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command as ProcessCommand, Stdio};
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{Request, State};
use axum::http::{HeaderValue, Method, StatusCode, Uri, header};
use axum::response::{Html, IntoResponse, Response};
use cercis_core::{CercisManifest, MigrationScript, now_ms, sha256_hex};
use cercis_runtime::{RuntimeConfig, WasiHttpInput, WasiHttpPool, WasiInvocationContext};

pub struct DevOptions {
    pub dir: PathBuf,
    pub port: u16,
    pub dev_user: String,
    pub dev_role: String,
    pub skip_frontend: bool,
    pub skip_build: bool,
    pub no_db: bool,
    pub env_pairs: Vec<String>,
}

struct DevState {
    slug: String,
    api_prefix: String,
    wasm_path: Option<PathBuf>,
    frontend_dir: PathBuf,
    vite_upstream: Option<String>,
    runtime: WasiHttpPool,
    db_token: String,
    allowed_egress: Vec<String>,
    extra_env: BTreeMap<String, String>,
    dev_user: String,
    dev_role: String,
    http_client: reqwest::Client,
}

struct ChildGuard(Option<Child>);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut c) = self.0.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

pub async fn run_dev_server(opts: DevOptions) -> Result<(), String> {
    let dir = opts.dir.canonicalize().unwrap_or_else(|_| opts.dir.clone());
    let manifest = CercisManifest::load_from_dir(&dir)
        .map_err(|e| e.to_string())?
        .map(|(_, m)| m);

    let slug = manifest
        .as_ref()
        .map(|m| m.app.slug.clone())
        .unwrap_or_else(|| {
            dir.file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "dev-app".into())
        });
    let api_prefix = manifest
        .as_ref()
        .map(|m| m.app.api_prefix.clone())
        .unwrap_or_else(|| "/api/".into());
    let wasm_path = manifest
        .as_ref()
        .and_then(|m| m.build.wasm_file.as_ref())
        .map(|p| dir.join(p));
    let frontend_dir = manifest
        .as_ref()
        .and_then(|m| m.build.frontend_dir.as_ref())
        .map(|p| dir.join(p))
        .unwrap_or_else(|| dir.join("dist"));
    let allowed_egress = manifest
        .as_ref()
        .map(|m| m.runtime.allowed_egress_origins.clone())
        .unwrap_or_default();

    let mut extra_env = BTreeMap::new();
    for pair in &opts.env_pairs {
        let (k, v) = pair
            .split_once('=')
            .ok_or_else(|| format!("invalid --env '{pair}', expected KEY=VALUE"))?;
        extra_env.insert(k.to_owned(), v.to_owned());
    }

    // 1. Optional initial WASI build if wasm_file does not exist yet.
    if !opts.skip_build
        && let Some(wp) = &wasm_path
        && !wp.is_file()
        && let Some(cmd) = manifest.as_ref().and_then(|m| m.build.wasm_cmd.as_ref())
    {
        eprintln!("[cercis dev] building initial WASI component: {cmd}");
        let st = ProcessCommand::new("sh")
            .arg("-c")
            .arg(cmd)
            .current_dir(&dir)
            .status()
            .map_err(|e| format!("run wasm_cmd: {e}"))?;
        if !st.success() {
            return Err(format!("initial wasm build failed ({st}): {cmd}"));
        }
    }

    // 2. Local UnionID DB + incremental migrations (stored in `.cercis-dev/`).
    let dev_token = "cercis_dev_local_token".to_owned();
    let dev_admin_token = "cercis_dev_admin_token".to_owned();
    let mut unionid_url = "http://127.0.0.1:7879".to_owned();
    let mut _unionid_guard = ChildGuard(None);

    let http_client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(15))
        .build()
        .map_err(|e| format!("build local HTTP client: {e}"))?;

    if !opts.no_db {
        if let Some(unid_bin) = find_local_unionid_binary() {
            let unid_port = allocate_free_port()?;
            let dev_root = dir.join(".cercis-dev");
            let data_dir = dev_root.join("unionid-data");
            fs::create_dir_all(&data_dir)
                .map_err(|e| format!("create '{}': {e}", data_dir.display()))?;
            let tokens_file = dev_root.join("tokens.env");
            fs::write(&tokens_file, format!("dev_db={dev_token}\n"))
                .map_err(|e| format!("write '{}': {e}", tokens_file.display()))?;

            let child = ProcessCommand::new(&unid_bin)
                .args([
                    "serve",
                    "--listen",
                    &format!("127.0.0.1:{unid_port}"),
                    "--data-dir",
                    data_dir.to_str().unwrap_or(".cercis-dev/unionid-data"),
                    "--admin-token",
                    &dev_admin_token,
                    "--tokens-file",
                    tokens_file.to_str().unwrap_or(".cercis-dev/tokens.env"),
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .map_err(|e| format!("spawn local unionid '{}': {e}", unid_bin.display()))?;
            _unionid_guard = ChildGuard(Some(child));
            unionid_url = format!("http://127.0.0.1:{unid_port}");

            wait_for_unionid_ready(&http_client, &unionid_url).await?;
            ensure_dev_db_and_migrations(
                &http_client,
                &unionid_url,
                &dev_admin_token,
                &dev_token,
                &dir,
                &dev_root,
                manifest.as_ref(),
            )
            .await?;
        } else {
            eprintln!(
                "[cercis dev] note: local `unionid` binary not found in PATH; running without embedded DB (install via `cargo install unionid` or pass --no-db)."
            );
        }
    }

    // 3. Frontend Vite dev server (if package.json exists and not skipped).
    let mut vite_upstream = None;
    let mut _vite_guard = ChildGuard(None);
    if !opts.skip_frontend && dir.join("package.json").is_file() {
        let vite_port = allocate_free_port()?;
        let child = ProcessCommand::new("npx")
            .args([
                "vite",
                "--host",
                "127.0.0.1",
                "--port",
                &vite_port.to_string(),
                "--strictPort",
            ])
            .current_dir(&dir)
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .spawn();
        match child {
            Ok(c) => {
                _vite_guard = ChildGuard(Some(c));
                vite_upstream = Some(format!("http://127.0.0.1:{vite_port}"));
            }
            Err(e) => {
                eprintln!(
                    "[cercis dev] warning: could not spawn `npx vite`: {e}; falling back to static '{}'",
                    frontend_dir.display()
                );
            }
        }
    }

    let runtime = WasiHttpPool::new(RuntimeConfig::with_defaults(
        dir.join(".cercis-dev/cwasm-cache"),
        unionid_url.clone(),
    ))
    .map_err(|e| format!("init WASI runtime: {e}"))?;

    let state = Arc::new(DevState {
        slug: slug.clone(),
        api_prefix: api_prefix.clone(),
        wasm_path: wasm_path.clone(),
        frontend_dir: frontend_dir.clone(),
        vite_upstream: vite_upstream.clone(),
        runtime,
        db_token: dev_token,
        allowed_egress,
        extra_env,
        dev_user: opts.dev_user.clone(),
        dev_role: opts.dev_role.clone(),
        http_client,
    });

    let app = Router::new().fallback(handle_dev_request).with_state(state);
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", opts.port))
        .await
        .map_err(|e| format!("bind 127.0.0.1:{}: {e}", opts.port))?;
    let actual_port = listener.local_addr().map_err(|e| e.to_string())?.port();

    eprintln!("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━");
    eprintln!("  Cercis Local Dev Server ({slug})");
    eprintln!("  App URL:   http://127.0.0.1:{actual_port}/");
    eprintln!(
        "  WASI API:  http://127.0.0.1:{actual_port}{api_prefix}* (auto-reloads on .wasm rebuild)"
    );
    if let Some(wp) = &wasm_path {
        eprintln!("  WASM file: {}", wp.display());
    }
    if let Some(vu) = &vite_upstream {
        eprintln!("  Frontend:  proxied to Vite HMR ({vu})");
    } else {
        eprintln!("  Frontend:  static '{}'", frontend_dir.display());
    }
    if !opts.no_db && _unionid_guard.0.is_some() {
        eprintln!("  UnionID:   {unionid_url} (data: .cercis-dev/unionid-data)");
    }
    eprintln!(
        "  Mock Auth: {} ({}) at /_cercis/auth/*",
        opts.dev_user, opts.dev_role
    );
    eprintln!("  Cron test: curl -X POST http://127.0.0.1:{actual_port}/_cercis/cron/<name>");
    eprintln!("  Press Ctrl+C to stop.");
    eprintln!("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━");

    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
            eprintln!("\n[cercis dev] shutting down...");
        })
        .await
        .map_err(|e| format!("dev server error: {e}"))?;

    Ok(())
}

async fn handle_dev_request(State(state): State<Arc<DevState>>, req: Request) -> Response {
    let method = req.method().clone();
    let uri: Uri = req.uri().clone();
    let path = uri.path().to_owned();

    // 1. Mock `/_cercis/auth/*` endpoints for seamless local development.
    if path.starts_with("/_cercis/auth/") {
        return handle_dev_auth(&state, &method, &path, &uri);
    }

    // 2. Built-in frontend error telemetry logger.
    if method == Method::POST && path == "/_cercis/telemetry/error" {
        if let Ok(bytes) = axum::body::to_bytes(req.into_body(), 16 * 1024).await {
            let msg = String::from_utf8_lossy(&bytes);
            eprintln!("[dev-telemetry] frontend error: {msg}");
        }
        return axum::Json(serde_json::json!({ "ok": true })).into_response();
    }

    // 3. Route `/api/*` and `/_cercis/cron/*` directly to the local WASI 0.2 HTTP component!
    let is_cron = path.starts_with("/_cercis/cron/");
    if is_cron || path.starts_with(&state.api_prefix) {
        return handle_dev_wasi(&state, req, is_cron).await;
    }

    // 4. Proxy frontend to Vite HMR or serve static `dist/`.
    if let Some(vite_base) = &state.vite_upstream {
        return proxy_to_vite(&state.http_client, vite_base, req).await;
    }
    serve_local_static(&state.frontend_dir, &path)
}

fn handle_dev_auth(state: &DevState, method: &Method, path: &str, uri: &Uri) -> Response {
    let dev_user_json = serde_json::json!({
        "id": "dev_user",
        "username": state.dev_user,
        "email": format!("{}@local.dev", state.dev_user),
        "role": state.dev_role,
    });
    match (method, path) {
        (&Method::GET, "/_cercis/auth/me") => axum::Json(serde_json::json!({
            "ok": true,
            "user": dev_user_json,
        }))
        .into_response(),
        (&Method::POST, "/_cercis/auth/login" | "/_cercis/auth/register") => {
            axum::Json(serde_json::json!({
                "ok": true,
                "token": "cercis_u_dev_local",
                "user": dev_user_json,
            }))
            .into_response()
        }
        (&Method::POST, "/_cercis/auth/logout" | "/_cercis/auth/change-password") => {
            axum::Json(serde_json::json!({ "ok": true })).into_response()
        }
        (&Method::GET, "/_cercis/auth/ui") => {
            let next = uri
                .query()
                .and_then(|q| {
                    q.split('&')
                        .find_map(|p| p.strip_prefix("next="))
                        .map(str::to_owned)
                })
                .unwrap_or_else(|| "/".into());
            let html = format!(
                r#"<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"/><title>Cercis Dev Auth</title>
<style>body{{font-family:system-ui;background:#f8fafc;display:flex;min-height:100vh;align-items:center;justify-content:center}}
.card{{background:#fff;border:1px solid #e2e8f0;border-radius:12px;padding:24px;max-width:360px;width:100%}}
button{{width:100%;padding:10px;border:none;border-radius:8px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}}</style></head>
<body><div class="card"><h3>Cercis 本地联调鉴权</h3>
<p style="font-size:13px;color:#475569">当前模拟用户：<strong>{}</strong> ({})</p>
<button onclick="localStorage.setItem('cercis_app_token','cercis_u_dev_local');location.replace('{}')">一键免密登录并返回应用</button>
</div></body></html>"#,
                state.dev_user, state.dev_role, next
            );
            Html(html).into_response()
        }
        _ => (
            StatusCode::NOT_FOUND,
            axum::Json(serde_json::json!({ "ok": false, "error": "unknown dev auth route" })),
        )
            .into_response(),
    }
}

async fn handle_dev_wasi(state: &DevState, req: Request, is_cron: bool) -> Response {
    let Some(wp) = &state.wasm_path else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            axum::Json(serde_json::json!({
                "ok": false,
                "error": "no :wasm-file configured in cercis.cirru",
            })),
        )
            .into_response();
    };
    let wasm_bytes = match fs::read(wp) {
        Ok(b) => b,
        Err(e) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                axum::Json(serde_json::json!({
                    "ok": false,
                    "error": format!("cannot read '{}': {e} (build your WASI component first)", wp.display()),
                })),
            )
                .into_response();
        }
    };
    let wasm_sha256 = sha256_hex(&wasm_bytes);
    let method = req.method().clone();
    let uri = req.uri().clone();
    let path = uri.path().to_owned();
    let mut headers = req.headers().clone();
    let req_id = format!("dev_{}", &sha256_hex(now_ms().to_string().as_bytes())[..10]);
    if let Ok(v) = HeaderValue::from_str(&req_id) {
        headers.insert("x-cercis-request-id", v);
    }
    if is_cron {
        let cron_name = path.trim_start_matches("/_cercis/cron/");
        if let Ok(v) = HeaderValue::from_str(cron_name) {
            headers.insert("x-cercis-cron-name", v);
        }
        headers.insert("x-cercis-user-id", HeaderValue::from_static("system"));
        headers.insert(
            "x-cercis-user-name",
            HeaderValue::from_static("cercis-cron"),
        );
        headers.insert("x-cercis-user-role", HeaderValue::from_static("system"));
    } else {
        headers.insert("x-cercis-user-id", HeaderValue::from_static("dev_user"));
        if let Ok(v) = HeaderValue::from_str(&state.dev_user) {
            headers.insert("x-cercis-user-name", v);
        }
        if let Ok(v) = HeaderValue::from_str(&state.dev_role) {
            headers.insert("x-cercis-user-role", v);
        }
    }

    let body_bytes: Bytes = match axum::body::to_bytes(req.into_body(), 16 * 1024 * 1024).await {
        Ok(b) => b,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                axum::Json(serde_json::json!({ "ok": false, "error": e.to_string() })),
            )
                .into_response();
        }
    };

    let invoke_res = state
        .runtime
        .invoke_http(
            WasiInvocationContext {
                app_slug: state.slug.clone(),
                revision_seq: 0,
                is_production: false,
                wasm_sha256,
                db_token: state.db_token.clone(),
                allowed_egress_origins: state.allowed_egress.clone(),
                extra_env: state.extra_env.clone(),
            },
            WasiHttpInput {
                method: method.clone(),
                uri,
                host_authority: "127.0.0.1".into(),
                is_https: false,
                headers,
                body: body_bytes,
            },
            move || Ok(wasm_bytes),
        )
        .await;

    match invoke_res {
        Ok(out) => {
            eprintln!(
                "[dev-wasi] {} {} -> {} ({}ms, req={})",
                method,
                path,
                out.status.as_u16(),
                out.duration_ms,
                req_id
            );
            if !out.stderr.trim().is_empty() {
                eprintln!("  stderr: {}", out.stderr.trim());
            }
            let mut builder = Response::builder().status(out.status);
            for (k, v) in &out.headers {
                builder = builder.header(k, v);
            }
            builder
                .header("x-cercis-request-id", &req_id)
                .header("x-cercis-dev", "true")
                .body(Body::from(out.body))
                .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
        }
        Err(err) => {
            eprintln!("[dev-wasi] ERROR {} {}: {}", method, path, err);
            (
                StatusCode::BAD_GATEWAY,
                axum::Json(serde_json::json!({
                    "ok": false,
                    "request_id": req_id,
                    "error": err.to_string(),
                })),
            )
                .into_response()
        }
    }
}

async fn proxy_to_vite(client: &reqwest::Client, vite_base: &str, req: Request) -> Response {
    let method = req.method().clone();
    let pq = req
        .uri()
        .path_and_query()
        .map(|p| p.as_str())
        .unwrap_or("/");
    let url = format!("{vite_base}{pq}");
    let body = axum::body::to_bytes(req.into_body(), 16 * 1024 * 1024)
        .await
        .unwrap_or_default();
    let req_m =
        reqwest::Method::from_bytes(method.as_str().as_bytes()).unwrap_or(reqwest::Method::GET);
    match client.request(req_m, &url).body(body).send().await {
        Ok(resp) => {
            let status = StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::OK);
            let mut builder = Response::builder().status(status);
            if let Some(ct) = resp.headers().get(reqwest::header::CONTENT_TYPE)
                && let Ok(v) = HeaderValue::from_bytes(ct.as_bytes())
            {
                builder = builder.header(header::CONTENT_TYPE, v);
            }
            let bytes = resp.bytes().await.unwrap_or_default();
            builder
                .body(Body::from(bytes))
                .unwrap_or_else(|_| StatusCode::BAD_GATEWAY.into_response())
        }
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Html(format!(
                "<h3>Vite dev server is starting...</h3><p>Refresh in a moment ({e})</p>"
            )),
        )
            .into_response(),
    }
}

fn serve_local_static(frontend_dir: &Path, path: &str) -> Response {
    let rel = path.trim_start_matches('/');
    let candidate = if rel.is_empty() {
        frontend_dir.join("index.html")
    } else {
        let p = frontend_dir.join(rel);
        if p.is_file() {
            p
        } else {
            frontend_dir.join("index.html")
        }
    };
    match fs::read(&candidate) {
        Ok(bytes) => {
            let ct = crate::guess_cli_content_type(&candidate);
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, ct)
                .body(Body::from(bytes))
                .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
        }
        Err(_) => (
            StatusCode::NOT_FOUND,
            Html("<h3>Frontend not built yet</h3><p>Run your frontend build or start Vite.</p>"),
        )
            .into_response(),
    }
}

fn allocate_free_port() -> Result<u16, String> {
    let listener =
        StdTcpListener::bind("127.0.0.1:0").map_err(|e| format!("allocate free port: {e}"))?;
    Ok(listener.local_addr().map_err(|e| e.to_string())?.port())
}

fn find_local_unionid_binary() -> Option<PathBuf> {
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let p = dir.join("unionid");
            if p.is_file() {
                return Some(p);
            }
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let p = PathBuf::from(home).join(".cargo/bin/unionid");
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

async fn wait_for_unionid_ready(client: &reqwest::Client, base_url: &str) -> Result<(), String> {
    for _ in 0..40 {
        if let Ok(resp) = client.get(format!("{base_url}/health")).send().await
            && resp.status().is_success()
        {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    Err(format!("timed out waiting for local unionid at {base_url}"))
}

async fn ensure_dev_db_and_migrations(
    client: &reqwest::Client,
    unionid_url: &str,
    admin_token: &str,
    dev_token: &str,
    project_dir: &Path,
    dev_root: &Path,
    manifest: Option<&CercisManifest>,
) -> Result<(), String> {
    // Ensure `dev_db` exists (ignore 409 already exists).
    let _ = client
        .post(format!("{unionid_url}/v1/admin/databases"))
        .bearer_auth(admin_token)
        .json(&serde_json::json!({
            "name": "dev_db",
            "token": dev_token,
        }))
        .send()
        .await;

    let mut scripts: Vec<MigrationScript> = Vec::new();
    if let Some(m_dir) = manifest
        .and_then(|m| m.build.migrations_dir.as_ref())
        .map(|p| project_dir.join(p))
        .filter(|p| p.is_dir())
    {
        scripts = crate::collect_ordered_migrations(&m_dir)?;
    } else if let Some(m_file) = manifest
        .and_then(|m| m.build.migration_file.as_ref())
        .map(|p| project_dir.join(p))
        .filter(|p| p.is_file())
        && let Ok(src) = fs::read_to_string(&m_file)
    {
        scripts.push(MigrationScript::from_source("migration.unid", src));
    }

    if scripts.is_empty() {
        return Ok(());
    }

    let applied_path = dev_root.join("applied_migrations.json");
    let mut applied: BTreeSet<String> = fs::read_to_string(&applied_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();

    for script in scripts {
        let key = format!("{}:{}", script.name, script.sha256);
        if applied.contains(&key) {
            continue;
        }
        let resp = client
            .post(format!("{unionid_url}/v1/query"))
            .bearer_auth(dev_token)
            .json(&serde_json::json!({ "query": script.source }))
            .send()
            .await
            .map_err(|e| format!("apply dev migration '{}': {e}", script.name))?;
        if !resp.status().is_success() {
            let txt = resp.text().await.unwrap_or_default();
            eprintln!(
                "[cercis dev] migration '{}' warning: {}",
                script.name,
                txt.chars().take(200).collect::<String>()
            );
        } else {
            eprintln!("[cercis dev] applied migration '{}'", script.name);
            applied.insert(key);
        }
    }
    let _ = fs::write(
        &applied_path,
        serde_json::to_string_pretty(&applied).unwrap_or_default(),
    );
    Ok(())
}
