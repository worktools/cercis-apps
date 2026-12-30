//! Single-process Control Plane API + Wildcard Subdomain Data-Plane Gateway
//! + Background CoW Preview GC for `cercis-apps`.

mod app_auth;
mod rate_limit;

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::{DefaultBodyLimit, Path as AxumPath, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use base64::{
    Engine as _, engine::general_purpose::STANDARD as BASE64_STD,
    engine::general_purpose::URL_SAFE_NO_PAD,
};
use cercis_core::{
    AppApiProtect, AppAuthMode, AppErrorLogEntry, AppMemberRole, AppRecord, AppRuntimeLogEntry,
    AppSchedule, ApprovalStatus, CercisError, CliDeviceAuthStatus, CliDeviceSessionRecord,
    CosCdnConfig, HostRoute, ManifestScheduleEntry, MigrationScript, Result, RevisionDbMode,
    RevisionRecord, RevisionStatus, SecretSealer, ServerFileConfig, UserRecord, UserRole,
    classify_host_with_consoles, generate_api_token, generate_cli_device_codes, hash_password,
    is_read_only_unid_query, now_ms, rewrite_html_cdn_assets, sanitize_relative_asset_path,
    sha256_hex, verify_password,
};
use cercis_runtime::{WasiHttpInput, WasiHttpPool, WasiInvocationContext};
use cercis_storage::{
    BlobStore, LocalFsBlobStore, PlatformMetaStore, UnionIdClient, guess_content_type,
};
use serde::{Deserialize, Serialize};

const SESSION_COOKIE_NAME: &str = "cercis_session";
const MAX_DEPLOY_BODY_BYTES: usize = 96 * 1024 * 1024;
const CLI_DEVICE_TTL_MS: i64 = 10 * 60 * 1000;

/// Configuration required to boot a [`ServerState`].
#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub base_domain: String,
    pub console_hosts: Vec<String>,
    pub public_scheme: String,
    pub public_port: Option<u16>,
    pub data_dir: PathBuf,
    pub config_file: Option<PathBuf>,
    pub web_dist_dir: Option<PathBuf>,
    pub master_secret: String,
    pub allow_open_registration: bool,
    pub unionid_url: String,
    pub unionid_admin_token: String,
    pub unionid_seed_db: String,
    pub unionid_seed_token: String,
    pub unionid_tokens_file: Option<PathBuf>,
    pub gc_interval: Duration,
}

pub struct ServerState {
    pub config: ServerConfig,
    pub sealer: SecretSealer,
    pub meta: PlatformMetaStore,
    pub blobs: Arc<LocalFsBlobStore>,
    pub unionid: UnionIdClient,
    pub runtime: WasiHttpPool,
    pub rate_limiter: rate_limit::LoginRateLimiter,
    pub qr_tickets: Mutex<BTreeMap<String, app_auth::QrHandoffTicket>>,
    pub cron_wakeup: Arc<tokio::sync::Notify>,
}

impl ServerState {
    pub fn new(config: ServerConfig) -> Result<Arc<Self>> {
        fs::create_dir_all(&config.data_dir).map_err(|e| {
            CercisError::internal(format!(
                "create data_dir '{}': {e}",
                config.data_dir.display()
            ))
        })?;
        let sealer = SecretSealer::from_master_secret(&config.master_secret)?;
        let meta = PlatformMetaStore::open(config.data_dir.join("meta/platform_meta.redb"))?;
        let blobs = Arc::new(LocalFsBlobStore::new(config.data_dir.join("blobs"))?);
        let unionid = UnionIdClient::new(
            &config.unionid_url,
            &config.unionid_admin_token,
            &config.unionid_seed_db,
            &config.unionid_seed_token,
        )?;
        let runtime = WasiHttpPool::new(cercis_runtime::RuntimeConfig::with_defaults(
            config.data_dir.join("cwasm"),
            &config.unionid_url,
        ))?;

        let state = Arc::new(Self {
            config,
            sealer,
            meta,
            blobs,
            unionid,
            runtime,
            rate_limiter: rate_limit::LoginRateLimiter::new(),
            qr_tickets: Mutex::new(BTreeMap::new()),
            cron_wakeup: Arc::new(tokio::sync::Notify::new()),
        });
        let _ = state.ensure_default_config_file();
        let _ = state.sync_unionid_tokens_file();
        Ok(state)
    }

    pub fn resolved_config_file_path(&self) -> PathBuf {
        self.config
            .config_file
            .clone()
            .unwrap_or_else(|| self.config.data_dir.join("config.cirru"))
    }

    /// Seed `<data_dir>/config.cirru` (mode 0600) with the `tiye-cn-1306748783` / `cercis/` template
    /// if no config file exists yet, so operators can fill in COS credentials directly on disk.
    pub fn ensure_default_config_file(&self) -> Result<()> {
        let path = self.resolved_config_file_path();
        if path.exists() {
            return Ok(());
        }
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| {
                CercisError::internal(format!("create config dir '{}': {e}", parent.display()))
            })?;
        }
        fs::write(&path, ServerFileConfig::default_cirru_template())
            .map_err(|e| CercisError::internal(format!("write '{}': {e}", path.display())))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }

    /// Dynamically load `config.cirru` (plus `CERCIS_COS_*` env overrides) so edits to `config.cirru`
    /// take effect immediately without restarting `cercis-server`.
    pub fn load_cos_config(&self) -> Result<CosCdnConfig> {
        let path = self.resolved_config_file_path();
        let mut cos = if path.is_file() {
            ServerFileConfig::from_file(&path)?.cos
        } else {
            CosCdnConfig::default()
        };
        cos.apply_env_overrides();
        Ok(cos)
    }

    /// Persist `_empty`, all active app `prod_db` tokens, and all non-expired preview DB tokens
    /// into `unionid_tokens_file` (when configured) so `unionid server --tokens-file` reloads
    /// every dynamically forked database token cleanly across Pod/process restarts.
    pub fn sync_unionid_tokens_file(&self) -> Result<usize> {
        let Some(path) = &self.config.unionid_tokens_file else {
            return Ok(0);
        };
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| {
                CercisError::internal(format!("create tokens dir '{}': {e}", parent.display()))
            })?;
        }
        let mut lines = Vec::new();
        lines.push(format!(
            "{}={}",
            self.config.unionid_seed_db, self.config.unionid_seed_token
        ));
        let apps = self.meta.list_all_apps()?;
        for app in apps {
            if let Ok(tok) = self.sealer.open(&app.prod_db_token_enc) {
                lines.push(format!("{}={tok}", app.prod_db_name));
            }
            if let Ok(revs) = self.meta.list_revisions(app.id) {
                for rev in revs {
                    if rev.db_mode == RevisionDbMode::ForkedPreview
                        && rev.status != RevisionStatus::Expired
                        && !rev.db_token_enc.is_empty()
                        && let Ok(tok) = self.sealer.open(&rev.db_token_enc)
                    {
                        lines.push(format!("{}={tok}", rev.db_name));
                    }
                }
            }
        }
        let count = lines.len();
        let body = format!("{}\n", lines.join("\n"));
        let tmp_path = path.with_extension("tmp");
        fs::write(&tmp_path, body)
            .map_err(|e| CercisError::internal(format!("write '{}': {e}", tmp_path.display())))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
        }
        fs::rename(&tmp_path, path).map_err(|e| {
            CercisError::internal(format!(
                "rename '{}' -> '{}': {e}",
                tmp_path.display(),
                path.display()
            ))
        })?;
        Ok(count)
    }

    pub fn format_host_url(&self, subdomain_prefix: Option<&str>) -> String {
        let host = match subdomain_prefix {
            Some(prefix) => format!("{prefix}.{}", self.config.base_domain),
            None => self
                .config
                .console_hosts
                .first()
                .cloned()
                .unwrap_or_else(|| self.config.base_domain.clone()),
        };
        match self.config.public_port {
            Some(port) if port != 80 && port != 443 => {
                format!("{}://{host}:{port}", self.config.public_scheme)
            }
            _ => format!("{}://{host}", self.config.public_scheme),
        }
    }

    /// Run one pass of expired preview revision GC + Wasmtime Scale-to-0 idle eviction.
    pub async fn run_gc_pass(&self) -> Result<usize> {
        let _ = self.runtime.evict_idle();
        let expired = self.meta.find_expired_revisions(now_ms())?;
        let mut cleaned = 0_usize;
        for mut rev in expired {
            if rev.db_mode == RevisionDbMode::ForkedPreview {
                let _ = self.unionid.delete_db(&rev.db_name).await;
            }
            rev.status = RevisionStatus::Expired;
            rev.db_token_enc.clear();
            self.meta.update_revision(&rev)?;
            cleaned += 1;
        }
        if cleaned > 0 {
            let (live_fe, live_wasm) = self.meta.live_blob_digests()?;
            let _ = self.blobs.gc_unreferenced(&live_fe, &live_wasm);
        }
        Ok(cleaned)
    }

    pub fn spawn_gc_worker(
        self: &Arc<Self>,
        shutdown: Arc<AtomicBool>,
    ) -> tokio::task::JoinHandle<()> {
        let state = Arc::clone(self);
        let tick = self.config.gc_interval.max(Duration::from_millis(200));
        tokio::spawn(async move {
            while !shutdown.load(Ordering::Acquire) {
                tokio::time::sleep(tick).await;
                if shutdown.load(Ordering::Acquire) {
                    break;
                }
                let _ = state.run_gc_pass().await;
            }
        })
    }

    /// Invoke a single scheduled WASI HTTP trigger against `rev` (bypassing external auth while
    /// injecting trusted `x-cercis-cron-name` and `x-cercis-user-role: system` headers).
    pub async fn run_schedule_once(
        &self,
        app: &AppRecord,
        rev: &RevisionRecord,
        sched: &AppSchedule,
        is_production: bool,
    ) -> Result<serde_json::Value> {
        let wasm_sha256 = rev.wasm_sha256.clone().ok_or_else(|| {
            CercisError::bad_request(format!(
                "revision r{} of '{}' has no WASI backend component",
                rev.seq, app.slug
            ))
        })?;
        let sealed_db_tok = if is_production || rev.db_token_enc.is_empty() {
            &app.prod_db_token_enc
        } else {
            &rev.db_token_enc
        };
        let db_token = self.sealer.open(sealed_db_tok)?;
        let mut extra_env = BTreeMap::new();
        for (k, sealed_v) in &app.env_vars_enc {
            if let Ok(v) = self.sealer.open(sealed_v) {
                extra_env.insert(k.clone(), v);
            }
        }
        let request_id = format!("cron_{}", &generate_short_request_id()[4..]);
        let method = Method::from_bytes(sched.method.as_bytes()).unwrap_or(Method::POST);
        let uri: Uri = sched
            .path
            .parse()
            .map_err(|e| CercisError::bad_request(format!("invalid schedule path: {e}")))?;
        let mut headers = HeaderMap::new();
        if let Ok(v) = HeaderValue::from_str(&request_id) {
            headers.insert("x-cercis-request-id", v);
        }
        if let Ok(v) = HeaderValue::from_str(&sched.name) {
            headers.insert("x-cercis-cron-name", v);
        }
        headers.insert("x-cercis-user-id", HeaderValue::from_static("system"));
        headers.insert(
            "x-cercis-user-name",
            HeaderValue::from_static("cercis-cron"),
        );
        headers.insert("x-cercis-user-role", HeaderValue::from_static("system"));

        let host_authority = if is_production {
            format!("{}.{}", app.slug, self.config.base_domain)
        } else {
            format!("rev{}--{}.{}", rev.seq, app.slug, self.config.base_domain)
        };
        let blobs = Arc::clone(&self.blobs);
        let wasm_digest_for_loader = wasm_sha256.clone();
        let invoke_res = self
            .runtime
            .invoke_http(
                WasiInvocationContext {
                    app_slug: app.slug.clone(),
                    revision_seq: rev.seq,
                    is_production,
                    wasm_sha256,
                    db_token,
                    allowed_egress_origins: app.allowed_egress_origins.clone(),
                    extra_env,
                },
                WasiHttpInput {
                    method: method.clone(),
                    uri,
                    host_authority,
                    is_https: self.config.public_scheme == "https",
                    headers,
                    body: Bytes::new(),
                },
                move || blobs.get_wasm(&wasm_digest_for_loader),
            )
            .await;

        match invoke_res {
            Ok(out) => {
                let status_u16 = out.status.as_u16();
                let body_preview: String = String::from_utf8_lossy(&out.body)
                    .chars()
                    .take(400)
                    .collect();
                let err_msg = if status_u16 >= 500 || !out.stderr.trim().is_empty() {
                    let msg = if !out.stderr.trim().is_empty() {
                        out.stderr.trim().chars().take(400).collect::<String>()
                    } else {
                        body_preview.clone()
                    };
                    self.meta.push_error_log(AppErrorLogEntry {
                        timestamp_ms: now_ms(),
                        request_id: Some(request_id.clone()),
                        app_slug: app.slug.clone(),
                        revision_seq: rev.seq,
                        source: "cron_wasi".to_owned(),
                        method: method.to_string(),
                        path: sched.path.clone(),
                        status: status_u16,
                        message: msg.clone(),
                    });
                    Some(msg)
                } else {
                    None
                };
                self.meta.push_runtime_log(
                    &app.slug,
                    AppRuntimeLogEntry {
                        timestamp_ms: now_ms(),
                        request_id: Some(request_id.clone()),
                        revision_seq: rev.seq,
                        method: method.to_string(),
                        path: sched.path.clone(),
                        status: status_u16,
                        duration_ms: out.duration_ms,
                        stderr: out.stderr.clone(),
                    },
                );
                if is_production {
                    let _ = self.meta.record_schedule_run(
                        app.id,
                        &sched.name,
                        Some(status_u16),
                        err_msg,
                    );
                }
                Ok(serde_json::json!({
                    "ok": (200..400).contains(&status_u16),
                    "app": app.slug,
                    "schedule": sched.name,
                    "path": sched.path,
                    "method": method.as_str(),
                    "revision_seq": rev.seq,
                    "is_production": is_production,
                    "request_id": request_id,
                    "status": status_u16,
                    "duration_ms": out.duration_ms,
                    "body_preview": body_preview,
                    "stderr": out.stderr,
                }))
            }
            Err(err) => {
                let code_u16 = if err.code == "E_TIMEOUT" { 504 } else { 502 };
                self.meta.push_error_log(AppErrorLogEntry {
                    timestamp_ms: now_ms(),
                    request_id: Some(request_id.clone()),
                    app_slug: app.slug.clone(),
                    revision_seq: rev.seq,
                    source: "cron_trap".to_owned(),
                    method: method.to_string(),
                    path: sched.path.clone(),
                    status: code_u16,
                    message: err.message.chars().take(400).collect(),
                });
                if is_production {
                    let _ = self.meta.record_schedule_run(
                        app.id,
                        &sched.name,
                        Some(code_u16),
                        Some(err.message.clone()),
                    );
                }
                Err(err)
            }
        }
    }

    /// Scan all apps and execute any enabled production schedules whose interval has elapsed.
    pub async fn run_due_schedules_pass(&self) -> Result<usize> {
        let now = now_ms();
        let apps = self.meta.list_all_apps()?;
        let mut ran = 0_usize;
        for app in apps {
            let Some(active_seq) = app.active_revision_seq else {
                continue;
            };
            let due: Vec<AppSchedule> = app
                .schedules
                .iter()
                .filter(|s| {
                    s.enabled
                        && s.last_run_at_ms
                            .is_none_or(|last| now - last >= (s.every_secs as i64) * 1000)
                })
                .cloned()
                .collect();
            if due.is_empty() {
                continue;
            }
            let Ok(Some(rev)) = self.meta.get_revision(app.id, active_seq) else {
                continue;
            };
            for sched in due {
                let _ = self.run_schedule_once(&app, &rev, &sched, true).await;
                ran += 1;
            }
        }
        Ok(ran)
    }

    /// Compute the shortest wait until the next enabled production schedule becomes due.
    /// Returns `None` when no app has any enabled schedule so the cron worker can park at 0% CPU.
    pub fn next_schedule_delay(&self) -> Option<Duration> {
        let now = now_ms();
        let Ok(apps) = self.meta.list_all_apps() else {
            return Some(Duration::from_secs(30));
        };
        let mut min_wait_ms: Option<i64> = None;
        for app in apps {
            if app.active_revision_seq.is_none() {
                continue;
            }
            for sched in &app.schedules {
                if !sched.enabled {
                    continue;
                }
                let interval_ms = (sched.every_secs.max(30) as i64) * 1000;
                let wait_ms = match sched.last_run_at_ms {
                    None => 0,
                    Some(last) => (last + interval_ms - now).max(0),
                };
                min_wait_ms = Some(match min_wait_ms {
                    Some(cur) => cur.min(wait_ms),
                    None => wait_ms,
                });
            }
        }
        min_wait_ms.map(|ms| {
            let clamped = ms.clamp(1_000, 300_000) as u64;
            Duration::from_millis(clamped)
        })
    }

    pub fn notify_schedules_changed(&self) {
        self.cron_wakeup.notify_one();
    }

    pub fn spawn_cron_worker(
        self: &Arc<Self>,
        shutdown: Arc<AtomicBool>,
    ) -> tokio::task::JoinHandle<()> {
        let state = Arc::clone(self);
        tokio::spawn(async move {
            while !shutdown.load(Ordering::Acquire) {
                let Some(delay) = state.next_schedule_delay() else {
                    // Zero enabled schedules -> park completely until schedules are configured.
                    state.cron_wakeup.notified().await;
                    continue;
                };
                tokio::select! {
                    _ = tokio::time::sleep(delay) => {
                        if shutdown.load(Ordering::Acquire) {
                            break;
                        }
                        let _ = state.run_due_schedules_pass().await;
                    }
                    _ = state.cron_wakeup.notified() => {}
                }
            }
        })
    }
}

/// Build the unified single-port HTTP router serving both `apps.<domain>` (control plane + console)
/// and `*.apps.<domain>` / `r<seq>--<slug>.apps.<domain>` (application revisions).
pub fn build_router(state: Arc<ServerState>) -> Router {
    Router::new()
        .route("/api/v1/health", get(api_health))
        .route("/api/v1/tls-ask", get(api_tls_ask))
        .route("/api/v1/auth/register", post(api_register))
        .route("/api/v1/auth/login", post(api_login))
        .route("/api/v1/auth/logout", post(api_logout))
        .route("/api/v1/auth/me", get(api_me))
        .route("/api/v1/auth/cli-device/start", post(api_cli_device_start))
        .route(
            "/api/v1/auth/cli-device/{user_code}",
            get(api_cli_device_info),
        )
        .route(
            "/api/v1/auth/cli-device/approve",
            post(api_cli_device_approve),
        )
        .route("/api/v1/auth/cli-device/poll", post(api_cli_device_poll))
        .route(
            "/api/v1/tokens",
            get(api_list_tokens).post(api_create_token),
        )
        .route("/api/v1/tokens/{id}", delete(api_delete_token))
        .route("/api/v1/apps", get(api_list_apps).post(api_create_app))
        .route(
            "/api/v1/apps/{slug}",
            get(api_get_app).patch(api_patch_app).delete(api_delete_app),
        )
        .route(
            "/api/v1/apps/{slug}/members",
            get(api_list_members).post(api_add_member),
        )
        .route(
            "/api/v1/apps/{slug}/env",
            get(api_get_app_env).put(api_put_app_env),
        )
        .route(
            "/api/v1/apps/{slug}/revisions",
            get(api_list_revisions).post(api_deploy_revision),
        )
        .route(
            "/api/v1/apps/{slug}/revisions/prune",
            post(api_prune_revisions),
        )
        .route(
            "/api/v1/apps/{slug}/revisions/{seq}",
            get(api_get_revision).delete(api_delete_revision),
        )
        .route(
            "/api/v1/apps/{slug}/revisions/{seq}/pin",
            post(api_pin_revision),
        )
        .route(
            "/api/v1/apps/{slug}/revisions/{seq}/verify",
            post(api_mark_revision_verified),
        )
        .route("/api/v1/apps/{slug}/promote", post(api_promote_app))
        .route("/api/v1/apps/{slug}/rollback", post(api_rollback_app))
        .route("/api/v1/apps/{slug}/logs", get(api_app_logs))
        .route("/api/v1/apps/{slug}/errors", get(api_app_errors))
        .route(
            "/api/v1/apps/{slug}/schedules",
            get(api_list_app_schedules).put(api_put_app_schedules),
        )
        .route(
            "/api/v1/apps/{slug}/schedules/{name}/run",
            post(api_run_app_schedule),
        )
        .route("/api/v1/apps/{slug}/db/tables", get(api_app_db_tables))
        .route("/api/v1/apps/{slug}/db/query", post(api_app_db_query))
        .route(
            "/api/v1/apps/{slug}/db/snapshots",
            get(api_list_app_db_snapshots).post(api_create_app_db_snapshot),
        )
        .route(
            "/api/v1/apps/{slug}/db/restore",
            post(api_restore_app_db_snapshot),
        )
        .route(
            "/api/v1/apps/{slug}/auth-users",
            get(api_app_auth_users).post(api_create_app_auth_user),
        )
        .route(
            "/api/v1/apps/{slug}/auth-users/{username}",
            axum::routing::patch(api_patch_app_auth_user).delete(api_delete_app_auth_user),
        )
        .route("/api/v1/cdn/status", get(api_cdn_status))
        .route("/api/v1/apps/{slug}/cdn/presign", post(api_app_cdn_presign))
        .route("/api/v1/apps/{slug}/cdn/confirm", post(api_app_cdn_confirm))
        .route("/api/v1/errors", get(api_global_errors))
        .route("/api/v1/approvals", get(api_list_approvals))
        .route("/api/v1/approvals/{id}/decide", post(api_decide_approval))
        .route("/api/v1/audit-logs", get(api_list_audit_logs))
        .fallback(control_plane_ui_fallback)
        .layer(DefaultBodyLimit::max(MAX_DEPLOY_BODY_BYTES))
        .with_state(Arc::clone(&state))
        .layer(middleware::from_fn_with_state(
            state,
            host_dispatch_middleware,
        ))
}

async fn control_plane_ui_fallback(
    State(state): State<Arc<ServerState>>,
    req: Request,
) -> Response {
    if req.uri().path().starts_with("/api/") {
        return error_response(CercisError::not_found(format!(
            "unknown control-plane endpoint '{}'",
            req.uri().path()
        )));
    }
    serve_console_ui(&state, req.uri().path()).await
}

async fn host_dispatch_middleware(
    State(state): State<Arc<ServerState>>,
    req: Request,
    next: Next,
) -> Response {
    let raw_host = req
        .headers()
        .get("x-cercis-host")
        .or_else(|| req.headers().get(header::HOST))
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();

    let host_only = raw_host
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.split_once(']').map(|(h, _)| h))
        .unwrap_or_else(|| {
            raw_host
                .trim()
                .split_once(':')
                .map_or(raw_host.trim(), |(h, _)| h)
        });
    if host_only.parse::<std::net::IpAddr>().is_ok() {
        return next.run(req).await;
    }

    let route = match classify_host_with_consoles(
        &raw_host,
        &state.config.base_domain,
        &state.config.console_hosts,
    ) {
        Ok(r) => r,
        Err(err) => return error_response(err),
    };

    match route {
        HostRoute::ControlPlane => next.run(req).await,
        HostRoute::ActiveApp { slug } => {
            serve_tenant_request(&state, &slug, None, &raw_host, req).await
        }
        HostRoute::RevisionPreview { slug, revision_seq } => {
            serve_tenant_request(&state, &slug, Some(revision_seq), &raw_host, req).await
        }
    }
}

fn error_response(err: CercisError) -> Response {
    let status = match err.code.as_str() {
        "E_BAD_REQUEST" => StatusCode::BAD_REQUEST,
        "E_UNAUTHORIZED" => StatusCode::UNAUTHORIZED,
        "E_FORBIDDEN" => StatusCode::FORBIDDEN,
        "E_NOT_FOUND" => StatusCode::NOT_FOUND,
        "E_CONFLICT" => StatusCode::CONFLICT,
        "E_GONE" => StatusCode::GONE,
        "E_RATE_LIMITED" => StatusCode::TOO_MANY_REQUESTS,
        "E_TIMEOUT" => StatusCode::GATEWAY_TIMEOUT,
        "E_COS_NOT_CONFIGURED" => StatusCode::SERVICE_UNAVAILABLE,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    };
    (
        status,
        Json(serde_json::json!({
            "ok": false,
            "error": err,
        })),
    )
        .into_response()
}

type ApiResult<T> = std::result::Result<T, CercisError>;

fn into_api_resp<T: Serialize>(res: ApiResult<T>, code: StatusCode) -> Response {
    match res {
        Ok(val) => (code, Json(val)).into_response(),
        Err(err) => error_response(err),
    }
}

fn authenticate_user(state: &ServerState, headers: &HeaderMap) -> Result<UserRecord> {
    if let Some(auth_val) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        && let Some(raw_tok) = auth_val
            .strip_prefix("Bearer ")
            .or_else(|| auth_val.strip_prefix("bearer "))
    {
        let trimmed = raw_tok.trim();
        let hmac = state.sealer.hash_api_token(trimmed);
        if let Some(user) = state.meta.resolve_api_token(&hmac)?
            && !user.disabled
        {
            return Ok(user);
        }
        if let Some(user) = state.meta.resolve_web_session(&hmac)?
            && !user.disabled
        {
            return Ok(user);
        }
    }

    if let Some(cookie_hdr) = headers.get(header::COOKIE).and_then(|v| v.to_str().ok()) {
        for part in cookie_hdr.split(';') {
            if let Some((k, v)) = part.trim().split_once('=')
                && k.trim() == SESSION_COOKIE_NAME
            {
                let hmac = state.sealer.hash_api_token(v.trim());
                if let Some(user) = state.meta.resolve_web_session(&hmac)?
                    && !user.disabled
                {
                    return Ok(user);
                }
            }
        }
    }

    Err(CercisError::unauthorized(
        "authentication required (run `cercis login` or sign in via web console)",
    ))
}

fn issue_web_session(state: &ServerState, user_id: u64) -> Result<(String, String)> {
    let mut raw = [0_u8; 32];
    getrandom::fill(&mut raw)
        .map_err(|e| CercisError::internal(format!("generate session secret: {e}")))?;
    let token = format!("cercis_sess_{}", URL_SAFE_NO_PAD.encode(raw));
    let hmac = state.sealer.hash_api_token(&token);
    state.meta.put_web_session(&hmac, user_id)?;
    let secure_flag = if state.config.public_scheme == "https" {
        "; Secure"
    } else {
        ""
    };
    let cookie = format!(
        "{SESSION_COOKIE_NAME}={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=2592000{secure_flag}"
    );
    Ok((token, cookie))
}

// --- Control Plane Handlers ---

fn serialize_user_view(user: &UserRecord) -> serde_json::Value {
    serde_json::json!({
        "id": user.id,
        "username": user.username,
        "email": user.email,
        "role": user.role,
        "disabled": user.disabled,
        "created_at_ms": user.created_at_ms,
    })
}

fn serialize_token_view(tok: &cercis_core::ApiTokenRecord) -> serde_json::Value {
    serde_json::json!({
        "id": tok.id,
        "user_id": tok.user_id,
        "name": tok.name,
        "token_prefix": tok.token_prefix,
        "expires_at_ms": tok.expires_at_ms,
        "created_at_ms": tok.created_at_ms,
    })
}

#[derive(Deserialize)]
struct TlsAskQuery {
    domain: Option<String>,
}

/// Caddy `on_demand_tls` ask endpoint: approves certificate issuance ONLY for configured
/// console hosts, existing active app subdomains, and existing non-expired preview revisions.
async fn api_tls_ask(
    State(state): State<Arc<ServerState>>,
    Query(query): Query<TlsAskQuery>,
) -> Response {
    let Some(domain) = query
        .domain
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let Ok(route) = classify_host_with_consoles(
        domain,
        &state.config.base_domain,
        &state.config.console_hosts,
    ) else {
        return StatusCode::FORBIDDEN.into_response();
    };
    let allowed = match route {
        HostRoute::ControlPlane => true,
        HostRoute::ActiveApp { slug } => state.meta.get_app_by_slug(&slug).ok().flatten().is_some(),
        HostRoute::RevisionPreview { slug, revision_seq } => state
            .meta
            .get_app_by_slug(&slug)
            .ok()
            .flatten()
            .and_then(|app| state.meta.get_revision(app.id, revision_seq).ok().flatten())
            .is_some_and(|rev| rev.status != RevisionStatus::Expired),
    };
    if allowed {
        (StatusCode::OK, "ok").into_response()
    } else {
        StatusCode::FORBIDDEN.into_response()
    }
}

async fn api_health(State(state): State<Arc<ServerState>>) -> Response {
    let res = (|| -> ApiResult<_> {
        let user_count = state.meta.user_count()?;
        Ok(serde_json::json!({
            "ok": true,
            "service": "cercis-apps",
            "version": env!("CARGO_PKG_VERSION"),
            "base_domain": state.config.base_domain,
            "console_hosts": state.config.console_hosts,
            "loaded_wasm_components": state.runtime.loaded_count(),
            "active_wasm_invocations": state.runtime.active_invocations(),
            "wasi_idle_unload_secs": state.runtime.idle_unload_secs(),
            "user_count": user_count,
            "bootstrap_needed": user_count == 0,
        }))
    })();
    into_api_resp(res, StatusCode::OK)
}

#[derive(Deserialize)]
struct RegisterReq {
    username: String,
    email: String,
    password: String,
}

async fn api_register(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    Json(req): Json<RegisterReq>,
) -> Response {
    let res = (|| -> ApiResult<_> {
        let existing_count = state.meta.user_count()?;
        if existing_count > 0 && !state.config.allow_open_registration {
            let caller = authenticate_user(&state, &headers)?;
            if caller.role != UserRole::Admin {
                return Err(CercisError::forbidden(
                    "self-registration is disabled; ask a platform Admin to create your account",
                ));
            }
        }
        let phc = hash_password(&req.password)?;
        let user = state.meta.create_user(&req.username, &req.email, phc)?;
        let (session_token, cookie) = issue_web_session(&state, user.id)?;
        state
            .meta
            .append_audit_log(user.id, None, "user.register", &user.username, "")?;
        Ok((user, session_token, cookie))
    })();

    match res {
        Ok((user, session_token, cookie)) => (
            StatusCode::CREATED,
            [(header::SET_COOKIE, cookie)],
            Json(serde_json::json!({
                "ok": true,
                "user": serialize_user_view(&user),
                "session_token": session_token,
            })),
        )
            .into_response(),
        Err(err) => error_response(err),
    }
}

#[derive(Deserialize)]
struct LoginReq {
    username: String,
    password: String,
}

async fn api_login(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    Json(req): Json<LoginReq>,
) -> Response {
    let rate_key = format!(
        "{}:{}",
        app_auth::client_ip_hint(&headers),
        req.username.trim().to_ascii_lowercase()
    );
    if let Err(rate_err) = state.rate_limiter.check_allowed("console-login", &rate_key) {
        return error_response(rate_err);
    }
    let res = (|| -> ApiResult<_> {
        let user = state
            .meta
            .get_user_by_username(&req.username)?
            .ok_or_else(|| CercisError::unauthorized("invalid username or password"))?;
        if user.disabled || !verify_password(&req.password, &user.password_hash) {
            return Err(CercisError::unauthorized("invalid username or password"));
        }
        let (session_token, cookie) = issue_web_session(&state, user.id)?;
        Ok((user, session_token, cookie))
    })();

    match res {
        Ok((user, session_token, cookie)) => {
            state.rate_limiter.clear("console-login", &rate_key);
            (
                StatusCode::OK,
                [(header::SET_COOKIE, cookie)],
                Json(serde_json::json!({
                    "ok": true,
                    "user": serialize_user_view(&user),
                    "session_token": session_token,
                })),
            )
                .into_response()
        }
        Err(err) => {
            if err.code == "E_UNAUTHORIZED" {
                state
                    .rate_limiter
                    .record_failure("console-login", &rate_key);
            }
            error_response(err)
        }
    }
}

async fn api_logout(State(state): State<Arc<ServerState>>, headers: HeaderMap) -> Response {
    if let Some(cookie_hdr) = headers.get(header::COOKIE).and_then(|v| v.to_str().ok()) {
        for part in cookie_hdr.split(';') {
            if let Some((k, v)) = part.trim().split_once('=')
                && k.trim() == SESSION_COOKIE_NAME
            {
                let hmac = state.sealer.hash_api_token(v.trim());
                let _ = state.meta.delete_web_session(&hmac);
            }
        }
    }
    let clear_cookie = format!("{SESSION_COOKIE_NAME}=; Path=/; HttpOnly; Max-Age=0");
    (
        StatusCode::OK,
        [(header::SET_COOKIE, clear_cookie)],
        Json(serde_json::json!({ "ok": true })),
    )
        .into_response()
}

async fn api_me(State(state): State<Arc<ServerState>>, headers: HeaderMap) -> Response {
    let bootstrap_needed = state.meta.user_count().unwrap_or(0) == 0;
    match authenticate_user(&state, &headers) {
        Ok(user) => Json(serde_json::json!({
            "ok": true,
            "authenticated": true,
            "bootstrap_needed": bootstrap_needed,
            "user": serialize_user_view(&user),
        }))
        .into_response(),
        Err(_) => Json(serde_json::json!({
            "ok": true,
            "authenticated": false,
            "bootstrap_needed": bootstrap_needed,
            "user": null,
        }))
        .into_response(),
    }
}

// --- Browser-Triggered CLI Device Authorization (`cercis login`) ---

#[derive(Deserialize)]
struct CliDeviceStartReq {
    #[serde(default)]
    client_label: String,
    #[serde(default)]
    callback_url: Option<String>,
}

async fn api_cli_device_start(
    State(state): State<Arc<ServerState>>,
    Json(req): Json<CliDeviceStartReq>,
) -> Response {
    let res = (|| -> ApiResult<_> {
        if let Some(cb) = &req.callback_url
            && !cb.starts_with("http://127.0.0.1:")
            && !cb.starts_with("http://localhost:")
        {
            return Err(CercisError::bad_request(
                "CLI callback_url must be a loopback http://127.0.0.1:<port> URL",
            ));
        }
        let (device_code, user_code) = generate_cli_device_codes()?;
        let label = if req.client_label.trim().is_empty() {
            "cercis-cli".to_owned()
        } else {
            req.client_label.trim().chars().take(64).collect()
        };
        let now = now_ms();
        let expires_at_ms = now + CLI_DEVICE_TTL_MS;
        let session = CliDeviceSessionRecord {
            device_code: device_code.clone(),
            user_code: user_code.clone(),
            client_label: label.clone(),
            callback_url: req.callback_url.clone(),
            status: CliDeviceAuthStatus::Pending,
            approved_user_id: None,
            approved_username: None,
            issued_token_enc: None,
            created_at_ms: now,
            expires_at_ms,
        };
        state.meta.save_cli_device_session(&session)?;
        let authorize_url = format!(
            "{}/#/cli-auth?code={user_code}",
            state.format_host_url(None)
        );
        Ok(serde_json::json!({
            "ok": true,
            "device_code": device_code,
            "user_code": user_code,
            "client_label": label,
            "authorize_url": authorize_url,
            "expires_at_ms": expires_at_ms,
        }))
    })();
    into_api_resp(res, StatusCode::CREATED)
}

async fn api_cli_device_info(
    State(state): State<Arc<ServerState>>,
    AxumPath(user_code): AxumPath<String>,
) -> Response {
    let res = (|| -> ApiResult<_> {
        let rec = state
            .meta
            .get_cli_device_by_user_code(&user_code)?
            .ok_or_else(|| CercisError::not_found("CLI authorization code not found"))?;
        let expired = rec.expires_at_ms <= now_ms();
        Ok(serde_json::json!({
            "ok": true,
            "user_code": rec.user_code,
            "client_label": rec.client_label,
            "status": if expired && rec.status == CliDeviceAuthStatus::Pending {
                CliDeviceAuthStatus::Expired
            } else {
                rec.status
            },
            "approved_username": rec.approved_username,
            "expires_at_ms": rec.expires_at_ms,
        }))
    })();
    into_api_resp(res, StatusCode::OK)
}

#[derive(Deserialize)]
struct CliDeviceApproveReq {
    user_code: String,
}

async fn api_cli_device_approve(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    Json(req): Json<CliDeviceApproveReq>,
) -> Response {
    let res = (|| -> ApiResult<_> {
        let user = authenticate_user(&state, &headers)?;
        let pending = state
            .meta
            .get_cli_device_by_user_code(&req.user_code)?
            .ok_or_else(|| CercisError::not_found("CLI authorization code not found"))?;
        let (raw_pat, prefix) = generate_api_token()?;
        let hmac = state.sealer.hash_api_token(&raw_pat);
        let token_name = format!("cli:{}", pending.client_label);
        state
            .meta
            .create_api_token(user.id, &token_name, prefix, hmac, None)?;
        let sealed_pat = state.sealer.seal(&raw_pat)?;
        let approved = state.meta.approve_cli_device_session(
            &req.user_code,
            user.id,
            &user.username,
            sealed_pat,
        )?;
        state.meta.append_audit_log(
            user.id,
            None,
            "cli.device_approve",
            &approved.user_code,
            &approved.client_label,
        )?;
        Ok(serde_json::json!({
            "ok": true,
            "user_code": approved.user_code,
            "client_label": approved.client_label,
            "approved_username": user.username,
            "callback_url": approved.callback_url,
        }))
    })();
    into_api_resp(res, StatusCode::OK)
}

#[derive(Deserialize)]
struct CliDevicePollReq {
    device_code: String,
}

async fn api_cli_device_poll(
    State(state): State<Arc<ServerState>>,
    Json(req): Json<CliDevicePollReq>,
) -> Response {
    let res = (|| -> ApiResult<_> {
        let rec = state
            .meta
            .consume_cli_device_session(&req.device_code)?
            .ok_or_else(|| CercisError::not_found("unknown device_code"))?;
        match rec.status {
            CliDeviceAuthStatus::Pending => Ok(serde_json::json!({
                "ok": true,
                "status": "pending",
            })),
            CliDeviceAuthStatus::Approved => {
                let sealed = rec
                    .issued_token_enc
                    .ok_or_else(|| CercisError::internal("missing sealed CLI token"))?;
                let raw_token = state.sealer.open(&sealed)?;
                Ok(serde_json::json!({
                    "ok": true,
                    "status": "approved",
                    "token": raw_token,
                    "username": rec.approved_username,
                }))
            }
            CliDeviceAuthStatus::Expired => Err(CercisError::bad_request("CLI login code expired")),
            CliDeviceAuthStatus::Consumed => Err(CercisError::conflict(
                "CLI login code was already exchanged",
            )),
        }
    })();
    into_api_resp(res, StatusCode::OK)
}

// --- Personal Access Tokens ---

async fn api_list_tokens(State(state): State<Arc<ServerState>>, headers: HeaderMap) -> Response {
    let res = (|| -> ApiResult<_> {
        let user = authenticate_user(&state, &headers)?;
        let tokens: Vec<_> = state
            .meta
            .list_api_tokens_for_user(user.id)?
            .iter()
            .map(serialize_token_view)
            .collect();
        Ok(serde_json::json!({ "ok": true, "tokens": tokens }))
    })();
    into_api_resp(res, StatusCode::OK)
}

#[derive(Deserialize)]
struct CreateTokenReq {
    name: String,
    #[serde(default)]
    ttl_days: Option<i64>,
}

async fn api_create_token(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    Json(req): Json<CreateTokenReq>,
) -> Response {
    let res = (|| -> ApiResult<_> {
        let user = authenticate_user(&state, &headers)?;
        let (raw_token, prefix) = generate_api_token()?;
        let hmac = state.sealer.hash_api_token(&raw_token);
        let expires_at_ms = req
            .ttl_days
            .filter(|d| *d > 0)
            .map(|days| now_ms() + days * 86_400_000);
        let record =
            state
                .meta
                .create_api_token(user.id, &req.name, prefix, hmac, expires_at_ms)?;
        state
            .meta
            .append_audit_log(user.id, None, "token.create", &record.name, "")?;
        Ok(serde_json::json!({
            "ok": true,
            "token": raw_token,
            "record": serialize_token_view(&record),
        }))
    })();
    into_api_resp(res, StatusCode::CREATED)
}

async fn api_delete_token(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<u64>,
) -> Response {
    let res = (|| -> ApiResult<_> {
        let user = authenticate_user(&state, &headers)?;
        let removed = state
            .meta
            .delete_api_token(user.id, id, user.role == UserRole::Admin)?;
        Ok(serde_json::json!({ "ok": true, "removed": removed }))
    })();
    into_api_resp(res, StatusCode::OK)
}

// --- Apps, Members & Env ---

fn serialize_app_view(state: &ServerState, app: &AppRecord) -> serde_json::Value {
    serde_json::json!({
        "id": app.id,
        "slug": app.slug,
        "name": app.name,
        "owner_id": app.owner_id,
        "active_revision_seq": app.active_revision_seq,
        "active_url": state.format_host_url(Some(&app.slug)),
        "prod_db_name": app.prod_db_name,
        "api_prefix": app.api_prefix,
        "allowed_egress_origins": app.allowed_egress_origins,
        "env_keys": app.env_vars_enc.keys().cloned().collect::<Vec<_>>(),
        "require_approval": app.require_approval,
        "require_verified": app.require_verified,
        "auth_mode": app.auth_mode,
        "auth_allow_signup": app.auth_allow_signup,
        "auth_protect_api": app.auth_protect_api,
        "schedules": app.schedules,
        "created_at_ms": app.created_at_ms,
        "updated_at_ms": app.updated_at_ms,
    })
}

fn serialize_revision_view(state: &ServerState, rev: &RevisionRecord) -> serde_json::Value {
    let preview_prefix = format!("rev{}--{}", rev.seq, rev.app_slug);
    serde_json::json!({
        "id": rev.id,
        "app_id": rev.app_id,
        "app_slug": rev.app_slug,
        "seq": rev.seq,
        "status": rev.status,
        "summary": rev.summary,
        "frontend_sha256": rev.frontend_sha256,
        "cdn_assets_count": rev.cdn_assets.len(),
        "wasm_sha256": rev.wasm_sha256,
        "has_migration": rev.migration_source.is_some() || !rev.migrations.is_empty(),
        "migration_count": rev.migrations.len(),
        "db_mode": rev.db_mode,
        "db_name": rev.db_name,
        "clone_mode": rev.clone_mode,
        "pinned": rev.pinned,
        "verified": rev.verified,
        "verified_at_ms": rev.verified_at_ms,
        "verify_summary": rev.verify_summary,
        "pre_promote_backup_db": rev.pre_promote_backup_db,
        "expires_at_ms": rev.expires_at_ms,
        "preview_url": state.format_host_url(Some(&preview_prefix)),
        "created_by": rev.created_by,
        "created_at_ms": rev.created_at_ms,
    })
}

async fn api_list_apps(State(state): State<Arc<ServerState>>, headers: HeaderMap) -> Response {
    let res = (|| -> ApiResult<_> {
        let user = authenticate_user(&state, &headers)?;
        let apps = state.meta.list_apps_for_user(&user)?;
        let views: Vec<_> = apps.iter().map(|a| serialize_app_view(&state, a)).collect();
        Ok(serde_json::json!({ "ok": true, "apps": views }))
    })();
    into_api_resp(res, StatusCode::OK)
}

#[derive(Deserialize)]
struct CreateAppReq {
    slug: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    api_prefix: Option<String>,
    #[serde(default)]
    require_approval: bool,
    #[serde(default)]
    require_verified: bool,
    #[serde(default)]
    auth_mode: AppAuthMode,
    #[serde(default = "default_true")]
    auth_allow_signup: bool,
    #[serde(default)]
    auth_protect_api: AppApiProtect,
}

async fn api_create_app(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    Json(req): Json<CreateAppReq>,
) -> Response {
    let user = match authenticate_user(&state, &headers) {
        Ok(u) => u,
        Err(e) => return error_response(e),
    };
    if let Err(e) = cercis_core::validate_app_slug(&req.slug) {
        return error_response(e);
    }
    if let Ok(Some(_)) = state.meta.get_app_by_slug(&req.slug) {
        return error_response(CercisError::conflict(format!(
            "app '{}' already exists",
            req.slug
        )));
    }

    let prod_db_name = format!("app_{}_prod", req.slug.replace('-', "_"));
    let forked = match state.unionid.fork_from_seed(&prod_db_name).await {
        Ok(f) => f,
        Err(e) => return error_response(e),
    };
    let sealed_tok = match state.sealer.seal(&forked.token) {
        Ok(s) => s,
        Err(e) => return error_response(e),
    };

    let created = state.meta.create_app(cercis_storage::NewAppInput {
        slug: &req.slug,
        name: &req.name,
        owner: &user,
        prod_db_name: prod_db_name.clone(),
        prod_db_token_enc: sealed_tok,
        api_prefix: req.api_prefix.unwrap_or_else(|| "/api/".to_owned()),
        require_approval: req.require_approval,
        require_verified: req.require_verified,
        auth_mode: req.auth_mode,
        auth_allow_signup: req.auth_allow_signup,
        auth_protect_api: req.auth_protect_api,
    });
    match created {
        Ok(app) => {
            let _ = state.sync_unionid_tokens_file();
            let _ = state.meta.append_audit_log(
                user.id,
                Some(&app.slug),
                "app.create",
                &app.slug,
                format!("prod_db={prod_db_name} clone_mode={}", forked.clone_mode),
            );
            (
                StatusCode::CREATED,
                Json(serde_json::json!({
                    "ok": true,
                    "app": serialize_app_view(&state, &app),
                    "db_clone_mode": forked.clone_mode,
                })),
            )
                .into_response()
        }
        Err(err) => {
            let _ = state.unionid.delete_db(&prod_db_name).await;
            error_response(err)
        }
    }
}

fn require_app_role(
    state: &ServerState,
    slug: &str,
    user: &UserRecord,
) -> Result<(AppRecord, AppMemberRole)> {
    let app = state
        .meta
        .get_app_by_slug(slug)?
        .ok_or_else(|| CercisError::not_found(format!("app '{slug}' not found")))?;
    let role = state
        .meta
        .get_member_role(app.id, user)?
        .ok_or_else(|| CercisError::forbidden(format!("no access to app '{slug}'")))?;
    Ok((app, role))
}

async fn api_get_app(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    AxumPath(slug): AxumPath<String>,
) -> Response {
    let res = (|| -> ApiResult<_> {
        let user = authenticate_user(&state, &headers)?;
        let (app, role) = require_app_role(&state, &slug, &user)?;
        let revisions: Vec<_> = state
            .meta
            .list_revisions(app.id)?
            .iter()
            .map(|r| serialize_revision_view(&state, r))
            .collect();
        Ok(serde_json::json!({
            "ok": true,
            "app": serialize_app_view(&state, &app),
            "my_role": role,
            "revisions": revisions,
        }))
    })();
    into_api_resp(res, StatusCode::OK)
}

#[derive(Deserialize)]
struct PatchAppReq {
    name: Option<String>,
    api_prefix: Option<String>,
    require_approval: Option<bool>,
    require_verified: Option<bool>,
    auth_mode: Option<AppAuthMode>,
    auth_allow_signup: Option<bool>,
    auth_protect_api: Option<AppApiProtect>,
}

async fn api_patch_app(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    AxumPath(slug): AxumPath<String>,
    Json(req): Json<PatchAppReq>,
) -> Response {
    let res = (|| -> ApiResult<_> {
        let user = authenticate_user(&state, &headers)?;
        let (mut app, role) = require_app_role(&state, &slug, &user)?;
        if !role.can_manage_members() {
            return Err(CercisError::forbidden(
                "only app Owner or Admin can update app settings",
            ));
        }
        if let Some(name) = req.name {
            app.name = name;
        }
        if let Some(prefix) = req.api_prefix {
            app.api_prefix = prefix;
        }
        if let Some(req_app) = req.require_approval {
            app.require_approval = req_app;
        }
        if let Some(req_ver) = req.require_verified {
            app.require_verified = req_ver;
        }
        if let Some(mode) = req.auth_mode {
            app.auth_mode = mode;
        }
        if let Some(allow_signup) = req.auth_allow_signup {
            app.auth_allow_signup = allow_signup;
        }
        if let Some(protect_api) = req.auth_protect_api {
            app.auth_protect_api = protect_api;
        }
        let updated = state.meta.update_app(app)?;
        Ok(serde_json::json!({
            "ok": true,
            "app": serialize_app_view(&state, &updated),
        }))
    })();
    into_api_resp(res, StatusCode::OK)
}

async fn api_delete_app(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    AxumPath(slug): AxumPath<String>,
) -> Response {
    let user = match authenticate_user(&state, &headers) {
        Ok(u) => u,
        Err(e) => return error_response(e),
    };
    let (app, role) = match require_app_role(&state, &slug, &user) {
        Ok(pair) => pair,
        Err(e) => return error_response(e),
    };
    if !role.can_manage_members() {
        return error_response(CercisError::forbidden(
            "only app Owner or Admin can delete an app",
        ));
    }

    let revs = match state.meta.delete_app_metadata(app.id) {
        Ok(r) => r,
        Err(e) => return error_response(e),
    };
    for rev in &revs {
        if rev.db_mode == RevisionDbMode::ForkedPreview {
            let _ = state.unionid.delete_db(&rev.db_name).await;
        }
    }
    let _ = state.unionid.delete_db(&app.prod_db_name).await;
    let _ = state
        .meta
        .append_audit_log(user.id, Some(&slug), "app.delete", &slug, "");
    Json(serde_json::json!({ "ok": true, "deleted": slug })).into_response()
}

async fn api_list_members(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    AxumPath(slug): AxumPath<String>,
) -> Response {
    let res = (|| -> ApiResult<_> {
        let user = authenticate_user(&state, &headers)?;
        let (app, _) = require_app_role(&state, &slug, &user)?;
        let members = state.meta.list_app_members(app.id)?;
        Ok(serde_json::json!({ "ok": true, "members": members }))
    })();
    into_api_resp(res, StatusCode::OK)
}

#[derive(Deserialize)]
struct AddMemberReq {
    username: String,
    role: AppMemberRole,
}

async fn api_add_member(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    AxumPath(slug): AxumPath<String>,
    Json(req): Json<AddMemberReq>,
) -> Response {
    let res = (|| -> ApiResult<_> {
        let user = authenticate_user(&state, &headers)?;
        let (app, role) = require_app_role(&state, &slug, &user)?;
        if !role.can_manage_members() {
            return Err(CercisError::forbidden(
                "only app Owner or Admin can manage members",
            ));
        }
        let target = state
            .meta
            .get_user_by_username(&req.username)?
            .ok_or_else(|| CercisError::not_found(format!("user '{}' not found", req.username)))?;
        let member = state.meta.upsert_app_member(app.id, &target, req.role)?;
        state.meta.append_audit_log(
            user.id,
            Some(&slug),
            "app.member_upsert",
            &target.username,
            format!("{:?}", req.role),
        )?;
        Ok(serde_json::json!({ "ok": true, "member": member }))
    })();
    into_api_resp(res, StatusCode::OK)
}

async fn api_get_app_env(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    AxumPath(slug): AxumPath<String>,
) -> Response {
    let res = (|| -> ApiResult<_> {
        let user = authenticate_user(&state, &headers)?;
        let (app, _) = require_app_role(&state, &slug, &user)?;
        Ok(serde_json::json!({
            "ok": true,
            "env_keys": app.env_vars_enc.keys().cloned().collect::<Vec<_>>(),
            "allowed_egress_origins": app.allowed_egress_origins,
        }))
    })();
    into_api_resp(res, StatusCode::OK)
}

#[derive(Deserialize)]
struct PutAppEnvReq {
    #[serde(default)]
    set: BTreeMap<String, String>,
    #[serde(default)]
    unset: Vec<String>,
    #[serde(default)]
    allowed_egress_origins: Option<Vec<String>>,
}

async fn api_put_app_env(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    AxumPath(slug): AxumPath<String>,
    Json(req): Json<PutAppEnvReq>,
) -> Response {
    let res = (|| -> ApiResult<_> {
        let user = authenticate_user(&state, &headers)?;
        let (mut app, role) = require_app_role(&state, &slug, &user)?;
        if !role.can_deploy() {
            return Err(CercisError::forbidden("Maintainer or Owner role required"));
        }
        for k in &req.unset {
            app.env_vars_enc.remove(k);
        }
        for (k, v) in &req.set {
            let key = k.trim();
            if key.is_empty() || key.starts_with("CERCIS_") || key.starts_with("UNIONID_") {
                return Err(CercisError::bad_request(format!(
                    "reserved or invalid env variable name '{key}'"
                )));
            }
            app.env_vars_enc
                .insert(key.to_owned(), state.sealer.seal(v)?);
        }
        if let Some(origins) = req.allowed_egress_origins {
            let mut normalized = Vec::with_capacity(origins.len());
            for o in origins {
                normalized.push(cercis_runtime::normalize_origin(&o)?);
            }
            app.allowed_egress_origins = normalized;
        }
        let updated = state.meta.update_app(app)?;
        state
            .meta
            .append_audit_log(user.id, Some(&slug), "app.env_update", &slug, "")?;
        Ok(serde_json::json!({
            "ok": true,
            "env_keys": updated.env_vars_enc.keys().cloned().collect::<Vec<_>>(),
            "allowed_egress_origins": updated.allowed_egress_origins,
        }))
    })();
    into_api_resp(res, StatusCode::OK)
}

// --- Snapshot Revisions, CoW Fork, Promote & Rollback ---

async fn api_list_revisions(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    AxumPath(slug): AxumPath<String>,
) -> Response {
    let res = (|| -> ApiResult<_> {
        let user = authenticate_user(&state, &headers)?;
        let (app, _) = require_app_role(&state, &slug, &user)?;
        let revs: Vec<_> = state
            .meta
            .list_revisions(app.id)?
            .iter()
            .map(|r| serialize_revision_view(&state, r))
            .collect();
        Ok(serde_json::json!({ "ok": true, "revisions": revs }))
    })();
    into_api_resp(res, StatusCode::OK)
}

async fn api_get_revision(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    AxumPath((slug, seq)): AxumPath<(String, u64)>,
) -> Response {
    let res = (|| -> ApiResult<_> {
        let user = authenticate_user(&state, &headers)?;
        let (app, _) = require_app_role(&state, &slug, &user)?;
        let rev = state
            .meta
            .get_revision(app.id, seq)?
            .ok_or_else(|| CercisError::not_found(format!("revision r{seq} not found")))?;
        Ok(serde_json::json!({
            "ok": true,
            "revision": serialize_revision_view(&state, &rev),
        }))
    })();
    into_api_resp(res, StatusCode::OK)
}

#[derive(Deserialize)]
pub struct DeployRevisionRequest {
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub frontend_tar_gz_b64: Option<String>,
    #[serde(default)]
    pub index_html: Option<String>,
    #[serde(default)]
    pub cdn_assets: BTreeMap<String, String>,
    #[serde(default)]
    pub wasm_b64: Option<String>,
    #[serde(default)]
    pub migration_source: Option<String>,
    #[serde(default)]
    pub migrations: Vec<MigrationScript>,
    #[serde(default = "default_true")]
    pub inherit_previous: bool,
    #[serde(default)]
    pub promote: bool,
    #[serde(default)]
    pub allow_destructive: bool,
    #[serde(default = "default_preview_ttl_hours")]
    pub ttl_hours: u64,
    /// Optional declarative schedule definitions synced from `cercis.cirru` (`:schedules`).
    #[serde(default)]
    pub schedules: Option<Vec<ManifestScheduleEntry>>,
}

fn default_true() -> bool {
    true
}

fn default_preview_ttl_hours() -> u64 {
    72
}

async fn api_deploy_revision(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    AxumPath(slug): AxumPath<String>,
    Json(req): Json<DeployRevisionRequest>,
) -> Response {
    let user = match authenticate_user(&state, &headers) {
        Ok(u) => u,
        Err(e) => return error_response(e),
    };
    let (app, role) = match require_app_role(&state, &slug, &user) {
        Ok(pair) => pair,
        Err(e) => return error_response(e),
    };
    if !role.can_deploy() {
        return error_response(CercisError::forbidden(
            "Maintainer or Owner role required to deploy revisions",
        ));
    }

    let previous_base = app
        .active_revision_seq
        .and_then(|seq| state.meta.get_revision(app.id, seq).ok().flatten())
        .or_else(|| state.meta.list_revisions(app.id).ok()?.into_iter().next());

    // 1. Ingest or inherit frontend bundle.
    let frontend_sha256 = if let Some(b64) = &req.frontend_tar_gz_b64 {
        let bytes = match BASE64_STD.decode(b64.trim()) {
            Ok(b) => b,
            Err(e) => {
                return error_response(CercisError::bad_request(format!(
                    "invalid frontend_tar_gz_b64: {e}"
                )));
            }
        };
        match state.blobs.put_frontend_tar_gz(&bytes) {
            Ok(d) => Some(d),
            Err(e) => return error_response(e),
        }
    } else if let Some(html) = &req.index_html {
        match state.blobs.put_single_html(html.as_bytes()) {
            Ok(d) => Some(d),
            Err(e) => return error_response(e),
        }
    } else if req.inherit_previous {
        previous_base
            .as_ref()
            .and_then(|r| r.frontend_sha256.clone())
    } else {
        None
    };

    // 1b. Validate or inherit COS/CDN offloaded frontend asset mapping (`rel_path` -> `cercis/<slug>/...`).
    let cos_prefix = state
        .load_cos_config()
        .map(|c| c.normalized_prefix())
        .unwrap_or_else(|_| cercis_core::DEFAULT_COS_PREFIX.to_owned());
    let allowed_app_prefix = format!("{cos_prefix}{}/", app.slug);
    let legacy_app_prefix = format!("{cos_prefix}apps/{}/", app.slug);
    let cdn_assets = if !req.cdn_assets.is_empty() {
        let mut clean_map = BTreeMap::new();
        for (rel_raw, key_raw) in &req.cdn_assets {
            let clean_rel = match sanitize_relative_asset_path(rel_raw) {
                Ok(p) => p,
                Err(e) => return error_response(e),
            };
            let clean_key = match sanitize_relative_asset_path(key_raw) {
                Ok(k) => k,
                Err(e) => return error_response(e),
            };
            if !clean_key.starts_with(&allowed_app_prefix)
                && !clean_key.starts_with(&legacy_app_prefix)
            {
                return error_response(CercisError::bad_request(format!(
                    "cdn_assets object key '{clean_key}' must reside under '{allowed_app_prefix}'"
                )));
            }
            clean_map.insert(clean_rel, clean_key);
        }
        clean_map
    } else if req.frontend_tar_gz_b64.is_none() && req.index_html.is_none() && req.inherit_previous
    {
        previous_base
            .as_ref()
            .map(|r| r.cdn_assets.clone())
            .unwrap_or_default()
    } else {
        BTreeMap::new()
    };

    // 2. Ingest, validate & AOT-precompile WASI 0.2 HTTP component (or inherit).
    let wasm_sha256 = if let Some(b64) = &req.wasm_b64 {
        let bytes = match BASE64_STD.decode(b64.trim()) {
            Ok(b) => b,
            Err(e) => {
                return error_response(CercisError::bad_request(format!("invalid wasm_b64: {e}")));
            }
        };
        let digest = match state.blobs.put_wasm(&bytes) {
            Ok(d) => d,
            Err(e) => return error_response(e),
        };
        if let Err(e) = state.runtime.precompile_and_validate(&digest, &bytes) {
            return error_response(e);
        }
        Some(digest)
    } else if req.inherit_previous {
        previous_base.as_ref().and_then(|r| r.wasm_sha256.clone())
    } else {
        None
    };

    if frontend_sha256.is_none() && cdn_assets.is_empty() && wasm_sha256.is_none() {
        return error_response(CercisError::bad_request(
            "revision must provide at least a frontend bundle or a WASI HTTP backend component",
        ));
    }

    let mut effective_migrations = req.migrations;
    let migration_clean = req
        .migration_source
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    if effective_migrations.is_empty()
        && let Some(legacy_src) = &migration_clean
    {
        effective_migrations.push(MigrationScript {
            name: "001_inline.unid".to_owned(),
            sha256: sha256_hex(legacy_src.as_bytes()),
            source: legacy_src.clone(),
        });
    }

    if !req.allow_destructive {
        let findings = cercis_core::detect_destructive_migrations(&effective_migrations);
        if !findings.is_empty() {
            let summary: Vec<String> = findings
                .iter()
                .map(|f| format!("{}:{} ({})", f.migration_name, f.line, f.reason))
                .collect();
            return error_response(CercisError::bad_request(format!(
                "destructive migration blocked: {}; pass `--allow-destructive` if intentional",
                summary.join("; ")
            )));
        }
    }

    let seq = match state.meta.allocate_revision_seq(app.id) {
        Ok(s) => s,
        Err(e) => return error_response(e),
    };

    // 3. Fork an isolated CoW preview database from `app.prod_db_name` via unionid v0.16.0.
    let preview_db_name = format!("app_{}_r{seq}", app.slug.replace('-', "_"));
    let forked = match state
        .unionid
        .fork_db(&app.prod_db_name, &preview_db_name, None, false)
        .await
    {
        Ok(f) => f,
        Err(e) => return error_response(e),
    };

    // 4. Validate ordered incremental migrations safely on the isolated CoW preview branch first!
    let mig_report = match state
        .unionid
        .apply_incremental_migrations(
            &forked.token,
            &format!("cercis-preview-mig-{}-{seq}", app.slug),
            &effective_migrations,
        )
        .await
    {
        Ok(report) => report,
        Err(err) => {
            let _ = state.unionid.delete_db(&preview_db_name).await;
            return error_response(err);
        }
    };

    let sealed_preview_tok = match state.sealer.seal(&forked.token) {
        Ok(s) => s,
        Err(e) => {
            let _ = state.unionid.delete_db(&preview_db_name).await;
            return error_response(e);
        }
    };

    let now = now_ms();
    let expires_at_ms = (req.ttl_hours > 0).then(|| now + (req.ttl_hours as i64) * 3_600_000);
    let has_migrations = !effective_migrations.is_empty();
    let rev = RevisionRecord {
        id: 0,
        app_id: app.id,
        app_slug: app.slug.clone(),
        seq,
        status: RevisionStatus::Ready,
        summary: if req.summary.trim().is_empty() {
            format!("Snapshot r{seq}")
        } else {
            req.summary.trim().to_owned()
        },
        frontend_sha256,
        cdn_assets,
        wasm_sha256,
        migration_source: migration_clean,
        migrations: effective_migrations,
        db_mode: RevisionDbMode::ForkedPreview,
        db_name: preview_db_name.clone(),
        db_token_enc: sealed_preview_tok,
        clone_mode: forked.clone_mode.clone(),
        pinned: false,
        verified: false,
        verified_at_ms: None,
        verify_summary: None,
        pre_promote_backup_db: None,
        migration_diff: has_migrations.then(|| mig_report.diff.clone()),
        expires_at_ms,
        created_by: user.id,
        created_at_ms: now,
    };

    let saved_rev = match state.meta.insert_revision(rev) {
        Ok(r) => r,
        Err(e) => {
            let _ = state.unionid.delete_db(&preview_db_name).await;
            return error_response(e);
        }
    };
    let _ = state.sync_unionid_tokens_file();

    if let Some(sched_entries) = &req.schedules {
        let mut parsed = Vec::with_capacity(sched_entries.len());
        for entry in sched_entries {
            match entry.to_app_schedule() {
                Ok(s) => parsed.push(s),
                Err(e) => return error_response(e),
            }
        }
        let _ = state.meta.update_app_schedules(app.id, parsed);
        state.notify_schedules_changed();
    }

    let _ = state.meta.append_audit_log(
        user.id,
        Some(&app.slug),
        "revision.deploy",
        &format!("r{seq}"),
        format!("db={preview_db_name} clone_mode={}", forked.clone_mode),
    );

    if req.promote {
        match execute_promote(
            &state,
            &user,
            &app,
            role,
            seq,
            "promote on deploy",
            true,
            req.allow_destructive,
        )
        .await
        {
            Ok(outcome) => return (StatusCode::CREATED, Json(outcome)).into_response(),
            Err(e) => return error_response(e),
        }
    }

    (
        StatusCode::CREATED,
        Json(serde_json::json!({
            "ok": true,
            "promoted": false,
            "migrations_applied": mig_report.applied,
            "migrations_skipped": mig_report.skipped,
            "migration_diff": mig_report.diff,
            "revision": serialize_revision_view(&state, &saved_rev),
        })),
    )
        .into_response()
}

#[derive(Deserialize)]
struct PinReq {
    pinned: bool,
}

async fn api_pin_revision(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    AxumPath((slug, seq)): AxumPath<(String, u64)>,
    Json(req): Json<PinReq>,
) -> Response {
    let res = (|| -> ApiResult<_> {
        let user = authenticate_user(&state, &headers)?;
        let (app, role) = require_app_role(&state, &slug, &user)?;
        if !role.can_deploy() {
            return Err(CercisError::forbidden("Maintainer or Owner role required"));
        }
        let mut rev = state
            .meta
            .get_revision(app.id, seq)?
            .ok_or_else(|| CercisError::not_found(format!("revision r{seq} not found")))?;
        rev.pinned = req.pinned;
        state.meta.update_revision(&rev)?;
        Ok(serde_json::json!({
            "ok": true,
            "revision": serialize_revision_view(&state, &rev),
        }))
    })();
    into_api_resp(res, StatusCode::OK)
}

async fn api_delete_revision(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    AxumPath((slug, seq)): AxumPath<(String, u64)>,
) -> Response {
    let user = match authenticate_user(&state, &headers) {
        Ok(u) => u,
        Err(e) => return error_response(e),
    };
    let (app, role) = match require_app_role(&state, &slug, &user) {
        Ok(p) => p,
        Err(e) => return error_response(e),
    };
    if !role.can_deploy() {
        return error_response(CercisError::forbidden("Maintainer or Owner role required"));
    }
    let mut rev = match state.meta.get_revision(app.id, seq) {
        Ok(Some(r)) => r,
        Ok(None) => {
            return error_response(CercisError::not_found(format!("revision r{seq} not found")));
        }
        Err(e) => return error_response(e),
    };
    if rev.status == RevisionStatus::Active || app.active_revision_seq == Some(seq) {
        return error_response(CercisError::conflict(
            "cannot delete the currently active production revision",
        ));
    }
    if rev.db_mode == RevisionDbMode::ForkedPreview && rev.status != RevisionStatus::Expired {
        let _ = state.unionid.delete_db(&rev.db_name).await;
    }
    rev.status = RevisionStatus::Expired;
    rev.db_token_enc.clear();
    if let Err(e) = state.meta.update_revision(&rev) {
        return error_response(e);
    }
    let _ = state.meta.append_audit_log(
        user.id,
        Some(&slug),
        "revision.delete",
        &format!("r{seq}"),
        "",
    );
    Json(serde_json::json!({ "ok": true, "deleted_seq": seq })).into_response()
}

#[derive(Deserialize)]
struct MarkVerifiedReq {
    #[serde(default = "default_true")]
    passed: bool,
    #[serde(default)]
    summary: String,
}

async fn api_mark_revision_verified(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    AxumPath((slug, seq)): AxumPath<(String, u64)>,
    Json(req): Json<MarkVerifiedReq>,
) -> Response {
    let res = (|| -> ApiResult<_> {
        let user = authenticate_user(&state, &headers)?;
        let (app, role) = require_app_role(&state, &slug, &user)?;
        if !role.can_deploy() {
            return Err(CercisError::forbidden("Maintainer or Owner role required"));
        }
        let mut rev = state
            .meta
            .get_revision(app.id, seq)?
            .ok_or_else(|| CercisError::not_found(format!("revision r{seq} not found")))?;
        rev.verified = req.passed;
        rev.verified_at_ms = Some(now_ms());
        rev.verify_summary = Some(req.summary.clone());
        state.meta.update_revision(&rev)?;
        state.meta.append_audit_log(
            user.id,
            Some(&slug),
            "revision.verify",
            &format!("r{seq}"),
            format!("passed={} {}", req.passed, req.summary),
        )?;
        Ok(serde_json::json!({
            "ok": true,
            "revision": serialize_revision_view(&state, &rev),
        }))
    })();
    into_api_resp(res, StatusCode::OK)
}

#[derive(Deserialize)]
struct PromoteReq {
    revision_seq: u64,
    #[serde(default)]
    comment: String,
    #[serde(default)]
    skip_verify: bool,
    #[serde(default)]
    allow_destructive: bool,
}

async fn api_promote_app(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    AxumPath(slug): AxumPath<String>,
    Json(req): Json<PromoteReq>,
) -> Response {
    let user = match authenticate_user(&state, &headers) {
        Ok(u) => u,
        Err(e) => return error_response(e),
    };
    let (app, role) = match require_app_role(&state, &slug, &user) {
        Ok(p) => p,
        Err(e) => return error_response(e),
    };
    if !role.can_deploy() {
        return error_response(CercisError::forbidden("Maintainer or Owner role required"));
    }
    match execute_promote(
        &state,
        &user,
        &app,
        role,
        req.revision_seq,
        &req.comment,
        req.skip_verify,
        req.allow_destructive,
    )
    .await
    {
        Ok(val) => Json(val).into_response(),
        Err(e) => error_response(e),
    }
}

#[allow(clippy::too_many_arguments)]
async fn execute_promote(
    state: &ServerState,
    actor: &UserRecord,
    app: &AppRecord,
    role: AppMemberRole,
    target_seq: u64,
    comment: &str,
    skip_verify: bool,
    allow_destructive: bool,
) -> Result<serde_json::Value> {
    let mut target_rev = state
        .meta
        .get_revision(app.id, target_seq)?
        .ok_or_else(|| CercisError::not_found(format!("revision r{target_seq} not found")))?;
    if target_rev.status == RevisionStatus::Expired {
        return Err(CercisError::bad_request(format!(
            "revision r{target_seq} has expired; deploy a new snapshot instead"
        )));
    }
    if app.require_verified && !target_rev.verified && !skip_verify {
        return Err(CercisError::conflict(format!(
            "revision r{target_seq} has not passed verification; run `cercis verify {} --revision {target_seq}` or pass `--skip-verify`",
            app.slug
        )));
    }
    if !allow_destructive
        && let Some(diff) = &target_rev.migration_diff
        && diff.has_destructive_changes()
    {
        return Err(CercisError::conflict(format!(
            "revision r{target_seq} caused destructive data changes on CoW preview ({}); pass `--allow-destructive` to confirm",
            diff.destructive_warnings.join("; ")
        )));
    }

    if app.require_approval && !role.can_promote_without_approval() {
        let approval = state
            .meta
            .create_approval_request(app.id, &app.slug, target_seq, actor.id, comment)?;
        state.meta.append_audit_log(
            actor.id,
            Some(&app.slug),
            "promote.request_approval",
            &format!("r{target_seq}"),
            comment,
        )?;
        return Ok(serde_json::json!({
            "ok": true,
            "promoted": false,
            "approval_required": true,
            "approval": approval,
        }));
    }

    apply_promote_now(state, actor.id, app.clone(), &mut target_rev).await
}

async fn apply_promote_now(
    state: &ServerState,
    actor_id: u64,
    mut app: AppRecord,
    target_rev: &mut RevisionRecord,
) -> Result<serde_json::Value> {
    // If the revision carries ordered migrations, take a CoW safety backup of prod_db
    // first and apply ONLY unapplied migrations incrementally via `_cercis_migrations` ledger.
    let mut applied_on_prod = Vec::new();
    let mut skipped_on_prod = Vec::new();
    let mut effective_migrations = target_rev.migrations.clone();
    if effective_migrations.is_empty()
        && let Some(script) = &target_rev.migration_source
    {
        effective_migrations.push(MigrationScript {
            name: "001_inline.unid".to_owned(),
            sha256: sha256_hex(script.as_bytes()),
            source: script.clone(),
        });
    }
    if !effective_migrations.is_empty() {
        let backup_name = format!(
            "app_{}_pre_r{}_{}",
            app.slug.replace('-', "_"),
            target_rev.seq,
            now_ms() % 100_000
        );
        let _ = state
            .unionid
            .fork_db(&app.prod_db_name, &backup_name, None, false)
            .await?;
        target_rev.pre_promote_backup_db = Some(backup_name);
        let prod_token = state.sealer.open(&app.prod_db_token_enc)?;
        let report = state
            .unionid
            .apply_incremental_migrations(
                &prod_token,
                &format!("cercis-prod-mig-{}-{}", app.slug, target_rev.seq),
                &effective_migrations,
            )
            .await?;
        applied_on_prod = report.applied;
        skipped_on_prod = report.skipped;
    }

    if let Some(prev_seq) = app.active_revision_seq
        && prev_seq != target_rev.seq
        && let Some(mut prev_rev) = state.meta.get_revision(app.id, prev_seq)?
    {
        prev_rev.status = RevisionStatus::Archived;
        state.meta.update_revision(&prev_rev)?;
    }

    target_rev.status = RevisionStatus::Active;
    state.meta.update_revision(target_rev)?;

    let previous_active = app.active_revision_seq;
    app.active_revision_seq = Some(target_rev.seq);
    let updated_app = state.meta.update_app(app)?;

    state.meta.append_audit_log(
        actor_id,
        Some(&updated_app.slug),
        "app.promote",
        &format!("r{}", target_rev.seq),
        format!("previous={previous_active:?}"),
    )?;

    Ok(serde_json::json!({
        "ok": true,
        "promoted": true,
        "previous_revision_seq": previous_active,
        "migrations_applied": applied_on_prod,
        "migrations_skipped": skipped_on_prod,
        "active_url": state.format_host_url(Some(&updated_app.slug)),
        "app": serialize_app_view(state, &updated_app),
        "revision": serialize_revision_view(state, target_rev),
    }))
}

async fn api_rollback_app(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    AxumPath(slug): AxumPath<String>,
) -> Response {
    let user = match authenticate_user(&state, &headers) {
        Ok(u) => u,
        Err(e) => return error_response(e),
    };
    let (app, role) = match require_app_role(&state, &slug, &user) {
        Ok(p) => p,
        Err(e) => return error_response(e),
    };
    if !role.can_deploy() {
        return error_response(CercisError::forbidden("Maintainer or Owner role required"));
    }

    let revs = match state.meta.list_revisions(app.id) {
        Ok(r) => r,
        Err(e) => return error_response(e),
    };
    let Some(mut candidate) = revs
        .into_iter()
        .find(|r| r.status == RevisionStatus::Archived && Some(r.seq) != app.active_revision_seq)
    else {
        return error_response(CercisError::bad_request(
            "no previous archived revision available for rollback",
        ));
    };

    // Do not re-run DDL migrations on rollback; restore code pointer onto prod_db.
    candidate.migration_source = None;
    candidate.migrations.clear();
    match apply_promote_now(&state, user.id, app, &mut candidate).await {
        Ok(val) => Json(val).into_response(),
        Err(e) => error_response(e),
    }
}

#[derive(Deserialize)]
struct LogsQuery {
    revision: Option<u64>,
    request_id: Option<String>,
    #[serde(default = "default_logs_limit")]
    limit: usize,
}

fn default_logs_limit() -> usize {
    50
}

async fn api_app_logs(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    AxumPath(slug): AxumPath<String>,
    Query(query): Query<LogsQuery>,
) -> Response {
    let res = (|| -> ApiResult<_> {
        let user = authenticate_user(&state, &headers)?;
        let _ = require_app_role(&state, &slug, &user)?;
        let logs = state.meta.list_runtime_logs(
            &slug,
            query.revision,
            query.request_id.as_deref(),
            query.limit,
        );
        Ok(serde_json::json!({ "ok": true, "logs": logs }))
    })();
    into_api_resp(res, StatusCode::OK)
}

async fn api_app_errors(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    AxumPath(slug): AxumPath<String>,
    Query(query): Query<LogsQuery>,
) -> Response {
    let res = (|| -> ApiResult<_> {
        let user = authenticate_user(&state, &headers)?;
        let _ = require_app_role(&state, &slug, &user)?;
        let errors =
            state
                .meta
                .list_error_logs(Some(&slug), query.request_id.as_deref(), query.limit);
        Ok(serde_json::json!({ "ok": true, "errors": errors }))
    })();
    into_api_resp(res, StatusCode::OK)
}

async fn api_global_errors(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    Query(query): Query<LogsQuery>,
) -> Response {
    let res = (|| -> ApiResult<_> {
        let user = authenticate_user(&state, &headers)?;
        let all = state
            .meta
            .list_error_logs(None, query.request_id.as_deref(), query.limit);
        let visible: Vec<_> = if user.role == UserRole::Admin {
            all
        } else {
            let my_slugs: std::collections::BTreeSet<String> = state
                .meta
                .list_apps_for_user(&user)?
                .into_iter()
                .map(|a| a.slug)
                .collect();
            all.into_iter()
                .filter(|e| my_slugs.contains(&e.app_slug))
                .collect()
        };
        Ok(serde_json::json!({ "ok": true, "errors": visible }))
    })();
    into_api_resp(res, StatusCode::OK)
}

// --- Tencent COS (`/cercis/<slug>/`) Presigned Upload & CDN Endpoints ---

#[derive(Deserialize)]
struct CdnStatusQuery {
    #[serde(default)]
    slug: Option<String>,
    #[serde(default)]
    scope: Option<String>,
}

async fn api_cdn_status(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    Query(query): Query<CdnStatusQuery>,
) -> Response {
    let res = (|| -> ApiResult<_> {
        let _ = authenticate_user(&state, &headers)?;
        let cos = state.load_cos_config()?;
        let upload_origin = cos
            .resolve_upload_origin_and_host()
            .ok()
            .map(|(origin, _)| origin);
        let cdn_base_url = cos.resolve_public_base_url().ok();
        let (app_prefix, app_cdn_base_url) = if let Some(slug) = query
            .slug
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let p = cos.app_object_prefix(slug, query.scope.as_deref())?;
            let u = cos.app_cdn_base_url(slug, query.scope.as_deref())?;
            (Some(p), Some(u))
        } else {
            (None, None)
        };
        Ok(serde_json::json!({
            "ok": true,
            "ready": cos.is_ready(),
            "enabled": cos.enabled,
            "bucket": cos.bucket,
            "region": cos.region,
            "prefix": cos.normalized_prefix(),
            "subaccount": cos.subaccount,
            "cdn_base_url": cdn_base_url,
            "upload_origin": upload_origin,
            "app_prefix": app_prefix,
            "app_cdn_base_url": app_cdn_base_url,
            "has_secret_id": !cos.secret_id.trim().is_empty(),
            "has_secret_key": !cos.secret_key.trim().is_empty(),
            "presign_ttl_secs": cos.presign_ttl_secs,
            "config_file": state.resolved_config_file_path(),
        }))
    })();
    into_api_resp(res, StatusCode::OK)
}

#[derive(Deserialize)]
struct CdnPresignFileInput {
    path: String,
    #[serde(default)]
    size: Option<u64>,
    #[serde(default)]
    sha256: Option<String>,
    #[serde(default)]
    content_type: Option<String>,
    #[serde(default)]
    cache_control: Option<String>,
}

#[derive(Deserialize)]
struct CdnPresignReq {
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    ttl_secs: Option<u64>,
    #[serde(default)]
    force: bool,
    files: Vec<CdnPresignFileInput>,
}

async fn api_app_cdn_presign(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    AxumPath(slug): AxumPath<String>,
    Json(req): Json<CdnPresignReq>,
) -> Response {
    let user = match authenticate_user(&state, &headers) {
        Ok(u) => u,
        Err(e) => return error_response(e),
    };
    let (app, role) = match require_app_role(&state, &slug, &user) {
        Ok(pair) => pair,
        Err(e) => return error_response(e),
    };
    if !role.can_deploy() {
        return error_response(CercisError::forbidden(
            "Maintainer or Owner role required to request CDN presigned upload URLs",
        ));
    }
    if req.files.is_empty() || req.files.len() > 2000 {
        return error_response(CercisError::bad_request(
            "files list must contain between 1 and 2000 entries",
        ));
    }
    let cos = match state.load_cos_config() {
        Ok(c) => c,
        Err(e) => return error_response(e),
    };
    if !cos.is_ready() {
        return error_response(CercisError::new(
            "E_COS_NOT_CONFIGURED",
            format!(
                "COS/CDN credentials are not configured yet; fill in `:secret-id` and `:secret-key` in '{}'",
                state.resolved_config_file_path().display()
            ),
        ));
    }

    let now = now_ms();
    let scope_clean_opt = match req
        .scope
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw_sc) => match sanitize_relative_asset_path(raw_sc) {
            Ok(s) => Some(s),
            Err(e) => return error_response(e),
        },
        None => None,
    };
    let app_prefix = match cos.app_object_prefix(&app.slug, scope_clean_opt.as_deref()) {
        Ok(p) => p,
        Err(e) => return error_response(e),
    };
    let app_cdn_base = match cos.app_cdn_base_url(&app.slug, scope_clean_opt.as_deref()) {
        Ok(u) => u,
        Err(e) => return error_response(e),
    };
    let public_base = match cos.resolve_public_base_url() {
        Ok(u) => u,
        Err(e) => return error_response(e),
    };

    let mut items = Vec::with_capacity(req.files.len());
    for f in &req.files {
        let rel_path = match sanitize_relative_asset_path(&f.path) {
            Ok(p) => p,
            Err(e) => return error_response(e),
        };
        let subpath = match &scope_clean_opt {
            Some(sc) => format!("{}/{sc}/{rel_path}", app.slug),
            None => format!("{}/{rel_path}", app.slug),
        };
        let ctype = f
            .content_type
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| guess_content_type(std::path::Path::new(&rel_path)).to_owned());
        let cache_ctrl = f
            .cache_control
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| {
                if rel_path.ends_with(".html") {
                    "no-cache".to_owned()
                } else {
                    "public, max-age=31536000, immutable".to_owned()
                }
            });
        let presigned =
            match cos.presign_put_object(&subpath, &ctype, &cache_ctrl, now, req.ttl_secs) {
                Ok(p) => p,
                Err(e) => return error_response(e),
            };
        let already_uploaded = !req.force
            && f.sha256
                .as_deref()
                .filter(|s| !s.is_empty())
                .is_some_and(|sha| {
                    state
                        .meta
                        .is_cdn_object_uploaded(&presigned.object_key, sha)
                        .unwrap_or(false)
                });
        items.push(serde_json::json!({
            "path": rel_path,
            "size": f.size,
            "sha256": f.sha256,
            "object_key": presigned.object_key,
            "upload_url": presigned.upload_url,
            "cdn_url": presigned.cdn_url,
            "method": "PUT",
            "headers": {
                "Content-Type": presigned.content_type,
                "Cache-Control": presigned.cache_control,
            },
            "already_uploaded": already_uploaded,
            "expires_at_ms": presigned.expires_at_ms,
        }));
    }

    let _ = state.meta.append_audit_log(
        user.id,
        Some(&app.slug),
        "cdn.presign",
        &app_prefix,
        format!("files={}", items.len()),
    );

    Json(serde_json::json!({
        "ok": true,
        "slug": app.slug,
        "scope": scope_clean_opt,
        "app_prefix": app_prefix,
        "app_cdn_base_url": app_cdn_base,
        "bucket": cos.bucket,
        "region": cos.region,
        "prefix": cos.normalized_prefix(),
        "cdn_base_url": public_base,
        "items": items,
    }))
    .into_response()
}

#[derive(Deserialize)]
struct CdnConfirmItem {
    object_key: String,
    sha256: String,
}

#[derive(Deserialize)]
struct CdnConfirmReq {
    uploads: Vec<CdnConfirmItem>,
}

async fn api_app_cdn_confirm(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    AxumPath(slug): AxumPath<String>,
    Json(req): Json<CdnConfirmReq>,
) -> Response {
    let user = match authenticate_user(&state, &headers) {
        Ok(u) => u,
        Err(e) => return error_response(e),
    };
    let (app, role) = match require_app_role(&state, &slug, &user) {
        Ok(pair) => pair,
        Err(e) => return error_response(e),
    };
    if !role.can_deploy() {
        return error_response(CercisError::forbidden("Maintainer or Owner role required"));
    }
    let cos_prefix = state
        .load_cos_config()
        .map(|c| c.normalized_prefix())
        .unwrap_or_else(|_| cercis_core::DEFAULT_COS_PREFIX.to_owned());
    let allowed_prefix = format!("{cos_prefix}{}/", app.slug);
    let legacy_prefix = format!("{cos_prefix}apps/{}/", app.slug);
    let mut pairs = Vec::with_capacity(req.uploads.len());
    for item in req.uploads {
        let clean_key = match sanitize_relative_asset_path(&item.object_key) {
            Ok(k) => k,
            Err(e) => return error_response(e),
        };
        if !clean_key.starts_with(&allowed_prefix) && !clean_key.starts_with(&legacy_prefix) {
            return error_response(CercisError::bad_request(format!(
                "object_key '{clean_key}' must start with '{allowed_prefix}'"
            )));
        }
        pairs.push((clean_key, item.sha256));
    }
    match state.meta.record_cdn_uploads(&pairs) {
        Ok(recorded) => Json(serde_json::json!({
            "ok": true,
            "recorded": recorded,
        }))
        .into_response(),
        Err(e) => error_response(e),
    }
}

#[derive(Deserialize)]
struct DbRevisionQuery {
    revision: Option<u64>,
}

fn resolve_app_db_target(
    state: &ServerState,
    app: &AppRecord,
    revision: Option<u64>,
) -> Result<(String, String)> {
    if let Some(seq) = revision {
        let rev = state
            .meta
            .get_revision(app.id, seq)?
            .ok_or_else(|| CercisError::not_found(format!("revision r{seq} not found")))?;
        if rev.status == RevisionStatus::Expired {
            return Err(CercisError::bad_request(format!(
                "revision r{seq} has expired and its CoW database was reclaimed"
            )));
        }
        let sealed = if rev.db_token_enc.is_empty() {
            &app.prod_db_token_enc
        } else {
            &rev.db_token_enc
        };
        Ok((rev.db_name, state.sealer.open(sealed)?))
    } else {
        Ok((
            app.prod_db_name.clone(),
            state.sealer.open(&app.prod_db_token_enc)?,
        ))
    }
}

async fn api_app_db_tables(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    AxumPath(slug): AxumPath<String>,
    Query(query): Query<DbRevisionQuery>,
) -> Response {
    let user = match authenticate_user(&state, &headers) {
        Ok(u) => u,
        Err(e) => return error_response(e),
    };
    let (app, _) = match require_app_role(&state, &slug, &user) {
        Ok(p) => p,
        Err(e) => return error_response(e),
    };
    let (db_name, db_token) = match resolve_app_db_target(&state, &app, query.revision) {
        Ok(pair) => pair,
        Err(e) => return error_response(e),
    };
    let counts = state
        .unionid
        .snapshot_table_counts(&db_token, &format!("cercis-db-tables-{slug}"))
        .await;
    let tables: Vec<_> = counts
        .into_iter()
        .map(|(name, rows)| serde_json::json!({ "name": name, "rows": rows }))
        .collect();
    Json(serde_json::json!({
        "ok": true,
        "slug": slug,
        "revision": query.revision,
        "db_name": db_name,
        "tables": tables,
    }))
    .into_response()
}

#[derive(Deserialize)]
struct AppDbQueryReq {
    query: String,
    revision: Option<u64>,
    #[serde(default)]
    allow_write: bool,
}

async fn api_app_db_query(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    AxumPath(slug): AxumPath<String>,
    Json(req): Json<AppDbQueryReq>,
) -> Response {
    let user = match authenticate_user(&state, &headers) {
        Ok(u) => u,
        Err(e) => return error_response(e),
    };
    let (app, role) = match require_app_role(&state, &slug, &user) {
        Ok(p) => p,
        Err(e) => return error_response(e),
    };
    if !req.allow_write && !is_read_only_unid_query(&req.query) {
        return error_response(CercisError::bad_request(
            "query contains write or DDL statements; pass `--write` (`allow_write: true`) to confirm",
        ));
    }
    if req.allow_write && !role.can_manage_members() {
        return error_response(CercisError::forbidden(
            "only app Owner or platform Admin can execute write queries via `cercis db query --write`",
        ));
    }
    let (db_name, db_token) = match resolve_app_db_target(&state, &app, req.revision) {
        Ok(pair) => pair,
        Err(e) => return error_response(e),
    };
    if req.allow_write {
        let _ = state.meta.append_audit_log(
            user.id,
            Some(&slug),
            "db.write_query",
            &db_name,
            req.query.chars().take(120).collect::<String>(),
        );
    }
    match state
        .unionid
        .execute_query(&db_token, &format!("cercis-db-q-{slug}"), &req.query)
        .await
    {
        Ok(val) => Json(serde_json::json!({
            "ok": true,
            "slug": slug,
            "revision": req.revision,
            "db_name": db_name,
            "read_only": !req.allow_write,
            "result": val,
        }))
        .into_response(),
        Err(e) => error_response(e),
    }
}

async fn api_app_auth_users(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    AxumPath(slug): AxumPath<String>,
    Query(query): Query<DbRevisionQuery>,
) -> Response {
    let user = match authenticate_user(&state, &headers) {
        Ok(u) => u,
        Err(e) => return error_response(e),
    };
    let (app, _) = match require_app_role(&state, &slug, &user) {
        Ok(p) => p,
        Err(e) => return error_response(e),
    };
    let (db_name, db_token) = match resolve_app_db_target(&state, &app, query.revision) {
        Ok(pair) => pair,
        Err(e) => return error_response(e),
    };
    match state
        .unionid
        .cercis_auth_list_users(&db_token, &format!("cercis-db-users-{slug}"))
        .await
    {
        Ok(users) => {
            let safe_users: Vec<_> = users
                .into_iter()
                .map(|u| {
                    serde_json::json!({
                        "id": u.id,
                        "username": u.username,
                        "email": u.email,
                        "role": u.role,
                        "created_at_ms": u.created_at_ms,
                    })
                })
                .collect();
            Json(serde_json::json!({
                "ok": true,
                "slug": slug,
                "revision": query.revision,
                "db_name": db_name,
                "users": safe_users,
            }))
            .into_response()
        }
        Err(e) => error_response(e),
    }
}

#[derive(Deserialize)]
struct CreateAppAuthUserReq {
    username: String,
    #[serde(default)]
    email: String,
    password: String,
    #[serde(default = "default_member_role_str")]
    role: String,
    revision: Option<u64>,
}

fn default_member_role_str() -> String {
    "member".to_owned()
}

async fn api_create_app_auth_user(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    AxumPath(slug): AxumPath<String>,
    Json(req): Json<CreateAppAuthUserReq>,
) -> Response {
    let caller = match authenticate_user(&state, &headers) {
        Ok(u) => u,
        Err(e) => return error_response(e),
    };
    let (app, role) = match require_app_role(&state, &slug, &caller) {
        Ok(p) => p,
        Err(e) => return error_response(e),
    };
    if !role.can_manage_members() {
        return error_response(CercisError::forbidden(
            "only app Owner or platform Admin can manage app end-users",
        ));
    }
    let uname = req.username.trim();
    if uname.len() < 2 || uname.len() > 64 {
        return error_response(CercisError::bad_request(
            "username must be 2..64 characters",
        ));
    }
    if req.password.len() < 8 {
        return error_response(CercisError::bad_request(
            "password must be at least 8 characters",
        ));
    }
    let target_role = match req.role.trim().to_ascii_lowercase().as_str() {
        "admin" => "admin".to_owned(),
        "member" | "" => "member".to_owned(),
        other => {
            return error_response(CercisError::bad_request(format!(
                "invalid app user role '{other}' (expected 'admin' or 'member')"
            )));
        }
    };
    let (db_name, db_token) = match resolve_app_db_target(&state, &app, req.revision) {
        Ok(pair) => pair,
        Err(e) => return error_response(e),
    };
    let req_prefix = format!("cercis-admin-auth-{slug}");
    let existing = match state
        .unionid
        .cercis_auth_list_users(&db_token, &req_prefix)
        .await
    {
        Ok(u) => u,
        Err(e) => return error_response(e),
    };
    if existing
        .iter()
        .any(|u| u.username.eq_ignore_ascii_case(uname))
    {
        return error_response(CercisError::conflict(format!(
            "app user '{uname}' already exists in {db_name}"
        )));
    }
    let phc = match hash_password(&req.password) {
        Ok(p) => p,
        Err(e) => return error_response(e),
    };
    let now = now_ms();
    let new_user = cercis_storage::CercisAppEndUser {
        id: format!("u_{now}_{}", existing.len() + 1),
        username: uname.to_owned(),
        email: req.email.trim().to_owned(),
        password_hash: phc,
        role: target_role,
        created_at_ms: now,
    };
    if let Err(e) = state
        .unionid
        .cercis_auth_insert_user(&db_token, &req_prefix, &new_user)
        .await
    {
        return error_response(e);
    }
    let _ = state.meta.append_audit_log(
        caller.id,
        Some(&slug),
        "app_auth.create_user",
        uname,
        format!("db={db_name} role={}", new_user.role),
    );
    (
        StatusCode::CREATED,
        Json(serde_json::json!({
            "ok": true,
            "slug": slug,
            "db_name": db_name,
            "user": {
                "id": new_user.id,
                "username": new_user.username,
                "email": new_user.email,
                "role": new_user.role,
                "created_at_ms": new_user.created_at_ms,
            },
        })),
    )
        .into_response()
}

#[derive(Deserialize)]
struct PatchAppAuthUserReq {
    password: Option<String>,
    role: Option<String>,
    revision: Option<u64>,
}

async fn api_patch_app_auth_user(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    AxumPath((slug, username)): AxumPath<(String, String)>,
    Json(req): Json<PatchAppAuthUserReq>,
) -> Response {
    let caller = match authenticate_user(&state, &headers) {
        Ok(u) => u,
        Err(e) => return error_response(e),
    };
    let (app, role) = match require_app_role(&state, &slug, &caller) {
        Ok(p) => p,
        Err(e) => return error_response(e),
    };
    if !role.can_manage_members() {
        return error_response(CercisError::forbidden(
            "only app Owner or platform Admin can manage app end-users",
        ));
    }
    let (db_name, db_token) = match resolve_app_db_target(&state, &app, req.revision) {
        Ok(pair) => pair,
        Err(e) => return error_response(e),
    };
    let req_prefix = format!("cercis-admin-auth-{slug}");
    let users = match state
        .unionid
        .cercis_auth_list_users(&db_token, &req_prefix)
        .await
    {
        Ok(u) => u,
        Err(e) => return error_response(e),
    };
    let Some(target) = users
        .into_iter()
        .find(|u| u.username.eq_ignore_ascii_case(&username))
    else {
        return error_response(CercisError::not_found(format!(
            "app user '{username}' not found in {db_name}"
        )));
    };
    if let Some(new_pass) = &req.password {
        if new_pass.len() < 8 {
            return error_response(CercisError::bad_request(
                "password must be at least 8 characters",
            ));
        }
        let phc = match hash_password(new_pass) {
            Ok(p) => p,
            Err(e) => return error_response(e),
        };
        if let Err(e) = state
            .unionid
            .cercis_auth_update_user_password(&db_token, &req_prefix, &target.id, &phc)
            .await
        {
            return error_response(e);
        }
    }
    let mut final_role = target.role.clone();
    if let Some(new_role_raw) = &req.role {
        let new_role = match new_role_raw.trim().to_ascii_lowercase().as_str() {
            "admin" => "admin".to_owned(),
            "member" => "member".to_owned(),
            other => {
                return error_response(CercisError::bad_request(format!(
                    "invalid app user role '{other}' (expected 'admin' or 'member')"
                )));
            }
        };
        if let Err(e) = state
            .unionid
            .cercis_auth_update_user_role(&db_token, &req_prefix, &target.id, &new_role)
            .await
        {
            return error_response(e);
        }
        final_role = new_role;
    }
    let _ = state.meta.append_audit_log(
        caller.id,
        Some(&slug),
        "app_auth.update_user",
        &target.username,
        format!("db={db_name} role={final_role}"),
    );
    Json(serde_json::json!({
        "ok": true,
        "slug": slug,
        "db_name": db_name,
        "username": target.username,
        "role": final_role,
        "password_updated": req.password.is_some(),
    }))
    .into_response()
}

async fn api_delete_app_auth_user(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    AxumPath((slug, username)): AxumPath<(String, String)>,
    Query(query): Query<DbRevisionQuery>,
) -> Response {
    let caller = match authenticate_user(&state, &headers) {
        Ok(u) => u,
        Err(e) => return error_response(e),
    };
    let (app, role) = match require_app_role(&state, &slug, &caller) {
        Ok(p) => p,
        Err(e) => return error_response(e),
    };
    if !role.can_manage_members() {
        return error_response(CercisError::forbidden(
            "only app Owner or platform Admin can delete app end-users",
        ));
    }
    let (db_name, db_token) = match resolve_app_db_target(&state, &app, query.revision) {
        Ok(pair) => pair,
        Err(e) => return error_response(e),
    };
    let req_prefix = format!("cercis-admin-auth-{slug}");
    let users = match state
        .unionid
        .cercis_auth_list_users(&db_token, &req_prefix)
        .await
    {
        Ok(u) => u,
        Err(e) => return error_response(e),
    };
    let Some(target) = users
        .into_iter()
        .find(|u| u.username.eq_ignore_ascii_case(&username))
    else {
        return error_response(CercisError::not_found(format!(
            "app user '{username}' not found in {db_name}"
        )));
    };
    if let Err(e) = state
        .unionid
        .cercis_auth_delete_user(&db_token, &req_prefix, &target.id)
        .await
    {
        return error_response(e);
    }
    let _ = state.meta.append_audit_log(
        caller.id,
        Some(&slug),
        "app_auth.delete_user",
        &target.username,
        format!("db={db_name}"),
    );
    Json(serde_json::json!({
        "ok": true,
        "slug": slug,
        "db_name": db_name,
        "deleted_username": target.username,
    }))
    .into_response()
}

// --- Per-App CoW Database Snapshots & Point-in-Time Restore ---

async fn api_list_app_db_snapshots(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    AxumPath(slug): AxumPath<String>,
) -> Response {
    let caller = match authenticate_user(&state, &headers) {
        Ok(u) => u,
        Err(e) => return error_response(e),
    };
    let (app, _) = match require_app_role(&state, &slug, &caller) {
        Ok(p) => p,
        Err(e) => return error_response(e),
    };
    let slug_u = app.slug.replace('-', "_");
    let snap_prefix = format!("app_{slug_u}_snap_");
    let pre_prefix = format!("app_{slug_u}_pre_");
    match state.unionid.list_dbs().await {
        Ok(list) => {
            let mut snaps: Vec<_> = list
                .dbs
                .into_iter()
                .filter(|d| d.name.starts_with(&snap_prefix) || d.name.starts_with(&pre_prefix))
                .map(|d| {
                    let kind = if d.name.starts_with(&pre_prefix) {
                        "pre_promote"
                    } else {
                        "manual"
                    };
                    serde_json::json!({
                        "name": d.name,
                        "kind": kind,
                        "bytes": d.bytes,
                        "open": d.open,
                    })
                })
                .collect();
            snaps.sort_by(|a, b| b["name"].as_str().cmp(&a["name"].as_str()));
            Json(serde_json::json!({
                "ok": true,
                "slug": app.slug,
                "prod_db_name": app.prod_db_name,
                "snapshots": snaps,
            }))
            .into_response()
        }
        Err(e) => error_response(e),
    }
}

#[derive(Deserialize)]
struct CreateDbSnapshotReq {
    #[serde(default)]
    label: Option<String>,
}

async fn api_create_app_db_snapshot(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    AxumPath(slug): AxumPath<String>,
    body: Option<Json<CreateDbSnapshotReq>>,
) -> Response {
    let caller = match authenticate_user(&state, &headers) {
        Ok(u) => u,
        Err(e) => return error_response(e),
    };
    let (app, role) = match require_app_role(&state, &slug, &caller) {
        Ok(p) => p,
        Err(e) => return error_response(e),
    };
    if !role.can_manage_members() {
        return error_response(CercisError::forbidden(
            "only app Owner or platform Admin can create database snapshots",
        ));
    }
    let slug_u = app.slug.replace('-', "_");
    let ts_sec = (now_ms() / 1000).max(0);
    let label_suffix = body
        .and_then(|Json(r)| r.label)
        .map(|l| {
            l.chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
                .take(24)
                .collect::<String>()
                .replace('-', "_")
        })
        .filter(|s| !s.is_empty())
        .map(|s| format!("_{s}"))
        .unwrap_or_default();
    let snap_name = format!("app_{slug_u}_snap_{ts_sec}{label_suffix}");
    match state
        .unionid
        .fork_db(&app.prod_db_name, &snap_name, None, false)
        .await
    {
        Ok(forked) => {
            let _ = state.meta.append_audit_log(
                caller.id,
                Some(&slug),
                "db.snapshot",
                &snap_name,
                format!("from={} mode={}", app.prod_db_name, forked.clone_mode),
            );
            (
                StatusCode::CREATED,
                Json(serde_json::json!({
                    "ok": true,
                    "slug": app.slug,
                    "snapshot_name": snap_name,
                    "source_db": app.prod_db_name,
                    "clone_mode": forked.clone_mode,
                    "bytes": forked.bytes,
                })),
            )
                .into_response()
        }
        Err(e) => error_response(e),
    }
}

#[derive(Deserialize)]
struct RestoreDbSnapshotReq {
    snapshot_name: String,
}

async fn api_restore_app_db_snapshot(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    AxumPath(slug): AxumPath<String>,
    Json(req): Json<RestoreDbSnapshotReq>,
) -> Response {
    let caller = match authenticate_user(&state, &headers) {
        Ok(u) => u,
        Err(e) => return error_response(e),
    };
    let (mut app, role) = match require_app_role(&state, &slug, &caller) {
        Ok(p) => p,
        Err(e) => return error_response(e),
    };
    if !role.can_manage_members() {
        return error_response(CercisError::forbidden(
            "only app Owner or platform Admin can restore a production database snapshot",
        ));
    }
    let slug_u = app.slug.replace('-', "_");
    let snap_prefix = format!("app_{slug_u}_snap_");
    let pre_prefix = format!("app_{slug_u}_pre_");
    let snap_name = req.snapshot_name.trim();
    if !snap_name.starts_with(&snap_prefix) && !snap_name.starts_with(&pre_prefix) {
        return error_response(CercisError::bad_request(format!(
            "snapshot '{snap_name}' does not belong to app '{}'",
            app.slug
        )));
    }
    let ts_sec = (now_ms() / 1000).max(0);
    // 1. Automatically take a safety CoW snapshot of current prod DB before swapping!
    let safety_snap = format!("app_{slug_u}_snap_{ts_sec}_pre_restore");
    let _ = state
        .unionid
        .fork_db(&app.prod_db_name, &safety_snap, None, false)
        .await;

    // 2. Zero-downtime CoW fork from the target snapshot into a fresh active prod DB!
    let new_prod_db = format!("app_{slug_u}_prod_{ts_sec}");
    let forked = match state
        .unionid
        .fork_db(snap_name, &new_prod_db, None, false)
        .await
    {
        Ok(f) => f,
        Err(e) => return error_response(e),
    };
    let sealed_tok = match state.sealer.seal(&forked.token) {
        Ok(s) => s,
        Err(e) => {
            let _ = state.unionid.delete_db(&new_prod_db).await;
            return error_response(e);
        }
    };
    let previous_prod = app.prod_db_name.clone();
    app.prod_db_name = new_prod_db.clone();
    app.prod_db_token_enc = sealed_tok;
    app.updated_at_ms = now_ms();
    if let Err(e) = state.meta.update_app(app) {
        let _ = state.unionid.delete_db(&new_prod_db).await;
        return error_response(e);
    }
    let _ = state.sync_unionid_tokens_file();
    let _ = state.meta.append_audit_log(
        caller.id,
        Some(&slug),
        "db.restore",
        snap_name,
        format!("new_prod={new_prod_db} safety_backup={safety_snap}"),
    );
    Json(serde_json::json!({
        "ok": true,
        "slug": slug,
        "restored_from": snap_name,
        "previous_prod_db": previous_prod,
        "safety_backup_snapshot": safety_snap,
        "active_prod_db": new_prod_db,
        "clone_mode": forked.clone_mode,
    }))
    .into_response()
}

// --- Revision Prune (Clean Up Old Unpinned Preview/Archived Revisions) ---

#[derive(Deserialize)]
struct PruneRevisionsReq {
    #[serde(default = "default_prune_keep")]
    keep: usize,
}

fn default_prune_keep() -> usize {
    3
}

async fn api_prune_revisions(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    AxumPath(slug): AxumPath<String>,
    body: Option<Json<PruneRevisionsReq>>,
) -> Response {
    let caller = match authenticate_user(&state, &headers) {
        Ok(u) => u,
        Err(e) => return error_response(e),
    };
    let (app, role) = match require_app_role(&state, &slug, &caller) {
        Ok(p) => p,
        Err(e) => return error_response(e),
    };
    if !role.can_deploy() {
        return error_response(CercisError::forbidden(
            "Maintainer or Owner role required to prune revisions",
        ));
    }
    let keep = body.map_or(3, |Json(r)| r.keep);
    let revs = match state.meta.list_revisions(app.id) {
        Ok(r) => r,
        Err(e) => return error_response(e),
    };
    let mut kept_non_active = 0_usize;
    let mut pruned_seqs = Vec::new();
    for rev in revs {
        if Some(rev.seq) == app.active_revision_seq || rev.pinned {
            continue;
        }
        if kept_non_active < keep {
            kept_non_active += 1;
            continue;
        }
        if rev.db_mode == RevisionDbMode::ForkedPreview {
            let _ = state.unionid.delete_db(&rev.db_name).await;
        }
        if state.meta.delete_revision(app.id, rev.seq).is_ok() {
            pruned_seqs.push(rev.seq);
        }
    }
    if !pruned_seqs.is_empty() {
        let _ = state.sync_unionid_tokens_file();
        if let Ok((live_fe, live_wasm)) = state.meta.live_blob_digests() {
            let _ = state.blobs.gc_unreferenced(&live_fe, &live_wasm);
        }
        let _ = state.meta.append_audit_log(
            caller.id,
            Some(&slug),
            "revision.prune",
            &slug,
            format!("keep={keep} pruned={pruned_seqs:?}"),
        );
    }
    Json(serde_json::json!({
        "ok": true,
        "slug": slug,
        "keep": keep,
        "pruned_count": pruned_seqs.len(),
        "pruned_revisions": pruned_seqs,
    }))
    .into_response()
}

async fn api_list_approvals(State(state): State<Arc<ServerState>>, headers: HeaderMap) -> Response {
    let res = (|| -> ApiResult<_> {
        let user = authenticate_user(&state, &headers)?;
        let all = state.meta.list_approvals(None)?;
        let filtered: Vec<_> = if user.role == UserRole::Admin {
            all
        } else {
            let my_apps: std::collections::BTreeSet<u64> = state
                .meta
                .list_apps_for_user(&user)?
                .into_iter()
                .map(|a| a.id)
                .collect();
            all.into_iter()
                .filter(|a| my_apps.contains(&a.app_id))
                .collect()
        };
        Ok(serde_json::json!({ "ok": true, "approvals": filtered }))
    })();
    into_api_resp(res, StatusCode::OK)
}

#[derive(Deserialize)]
struct DecideApprovalReq {
    approve: bool,
    #[serde(default)]
    comment: String,
}

async fn api_decide_approval(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<u64>,
    Json(req): Json<DecideApprovalReq>,
) -> Response {
    let user = match authenticate_user(&state, &headers) {
        Ok(u) => u,
        Err(e) => return error_response(e),
    };
    let mut approval = match state.meta.get_approval(id) {
        Ok(Some(a)) => a,
        Ok(None) => return error_response(CercisError::not_found("approval request not found")),
        Err(e) => return error_response(e),
    };
    if approval.status != ApprovalStatus::Pending {
        return error_response(CercisError::conflict("approval request already decided"));
    }
    let (app, role) = match require_app_role(&state, &approval.app_slug, &user) {
        Ok(p) => p,
        Err(e) => return error_response(e),
    };
    if !role.can_promote_without_approval() {
        return error_response(CercisError::forbidden(
            "only app Owner or platform Admin can approve promotions",
        ));
    }

    approval.reviewer_id = Some(user.id);
    approval.decided_at_ms = Some(now_ms());
    if !req.comment.is_empty() {
        approval.comment = req.comment;
    }

    if !req.approve {
        approval.status = ApprovalStatus::Rejected;
        if let Err(e) = state.meta.update_approval(&approval) {
            return error_response(e);
        }
        return Json(serde_json::json!({ "ok": true, "approval": approval })).into_response();
    }

    approval.status = ApprovalStatus::Approved;
    if let Err(e) = state.meta.update_approval(&approval) {
        return error_response(e);
    }
    let mut rev = match state.meta.get_revision(app.id, approval.revision_seq) {
        Ok(Some(r)) => r,
        Ok(None) => return error_response(CercisError::not_found("target revision missing")),
        Err(e) => return error_response(e),
    };
    match apply_promote_now(&state, user.id, app, &mut rev).await {
        Ok(val) => Json(val).into_response(),
        Err(e) => error_response(e),
    }
}

async fn api_list_audit_logs(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
) -> Response {
    let res = (|| -> ApiResult<_> {
        let user = authenticate_user(&state, &headers)?;
        let logs = state.meta.list_audit_logs(100)?;
        let visible: Vec<_> = if user.role == UserRole::Admin {
            logs
        } else {
            logs.into_iter().filter(|l| l.actor_id == user.id).collect()
        };
        Ok(serde_json::json!({ "ok": true, "audit_logs": visible }))
    })();
    into_api_resp(res, StatusCode::OK)
}

// --- Console Static UI Serving (`web/dist`) ---

async fn serve_console_ui(state: &ServerState, req_path: &str) -> Response {
    if let Some(dist_dir) = &state.config.web_dist_dir {
        let clean = req_path.trim_start_matches('/');
        if !clean.contains("..") {
            let target = if clean.is_empty() {
                dist_dir.join("index.html")
            } else {
                let candidate = dist_dir.join(clean);
                if candidate.is_file() {
                    candidate
                } else {
                    dist_dir.join("index.html")
                }
            };
            if target.is_file()
                && let Ok(bytes) = fs::read(&target)
            {
                let ctype = guess_content_type(&target);
                return ([(header::CONTENT_TYPE, ctype)], bytes).into_response();
            }
        }
    }
    Html(FALLBACK_CONSOLE_HTML).into_response()
}

const FALLBACK_CONSOLE_HTML: &str = r#"<!doctype html>
<html lang="zh-CN">
<head><meta charset="utf-8"><title>Cercis Apps Console</title></head>
<body style="font-family:system-ui,sans-serif;max-width:640px;margin:48px auto;padding:0 16px;color:#1e293b">
  <h2>Cercis Apps Control Plane</h2>
  <p>API 正常运行（<code>/api/v1/health</code>）。构建 <code>web/</code> Respo 控制台并传入 <code>--web-dist web/dist</code> 即可启用网页授权与 WebMCP 面板。</p>
</body>
</html>"#;

// --- Data-Plane Wildcard Tenant Gateway ---

async fn serve_tenant_request(
    state: &ServerState,
    slug: &str,
    preview_seq: Option<u64>,
    raw_host: &str,
    req: Request,
) -> Response {
    let wants_html = req
        .headers()
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|a| a.contains("text/html"))
        && !req.uri().path().starts_with("/api/")
        && !req.uri().path().starts_with("/_cercis/");
    let req_id_hint = req
        .headers()
        .get("x-cercis-request-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 64)
        .map(str::to_owned)
        .unwrap_or_else(generate_short_request_id);

    let app = match state.meta.get_app_by_slug(slug) {
        Ok(Some(app)) => app,
        Ok(None) => {
            return tenant_error_response(
                state,
                wants_html,
                slug,
                &req_id_hint,
                CercisError::not_found(format!("application '{slug}' does not exist")),
                "应用不存在",
            );
        }
        Err(e) => return error_response(e),
    };

    let is_production = preview_seq.is_none();
    let target_seq = match preview_seq.or(app.active_revision_seq) {
        Some(seq) => seq,
        None => {
            return tenant_error_response(
                state,
                wants_html,
                slug,
                &req_id_hint,
                CercisError::not_found(format!(
                    "application '{slug}' has no active production revision yet"
                )),
                "应用尚未发布正式主版本（请先通过 cercis promote 上线，或访问预览域名）",
            );
        }
    };

    let rev = match state.meta.get_revision(app.id, target_seq) {
        Ok(Some(r)) => r,
        Ok(None) => {
            return tenant_error_response(
                state,
                wants_html,
                slug,
                &req_id_hint,
                CercisError::not_found(format!(
                    "revision r{target_seq} of '{slug}' does not exist"
                )),
                "指定的预览版本不存在",
            );
        }
        Err(e) => return error_response(e),
    };

    if rev.status == RevisionStatus::Expired
        || (!is_production && rev.expires_at_ms.is_some_and(|exp| exp <= now_ms()))
    {
        return tenant_error_response(
            state,
            wants_html,
            slug,
            &req_id_hint,
            CercisError::new(
                "E_GONE",
                format!("preview revision r{target_seq} of '{slug}' has expired"),
            ),
            "该 CoW 预览分支已过期并自动回收（可重新部署或访问正式主域名）",
        );
    }

    let method = req.method().clone();
    let uri: Uri = req.uri().clone();
    let path = uri.path().to_owned();

    // Resolve active DB token for this host (prod DB for active domain, CoW fork for preview).
    let sealed_db_tok = if is_production || rev.db_token_enc.is_empty() {
        &app.prod_db_token_enc
    } else {
        &rev.db_token_enc
    };

    // Built-in per-app end-user auth endpoints (`/_cercis/auth/*`) backed by `_cercis_auth_users`
    // and `_cercis_auth_sessions` inside this app/revision's own UnionID database.
    if path.starts_with(app_auth::CERCIS_AUTH_PATH_PREFIX) {
        let db_token = match state.sealer.open(sealed_db_tok) {
            Ok(t) => t,
            Err(e) => return error_response(e),
        };
        return app_auth::serve_cercis_app_auth(
            state,
            &app,
            &rev,
            is_production,
            &db_token,
            raw_host,
            &method,
            &path,
            req,
        )
        .await;
    }

    // Generate or honor end-to-end trace request ID (`x-cercis-request-id`) for troubleshooting.
    let request_id = req
        .headers()
        .get("x-cercis-request-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 64)
        .map(str::to_owned)
        .unwrap_or_else(generate_short_request_id);

    // Block external HTTP access to `/_cercis/cron/*` (reserved for trusted platform scheduler).
    if path.starts_with("/_cercis/cron/") {
        return error_response(CercisError::forbidden(
            "/_cercis/cron/* is reserved for internal Cercis scheduled triggers; use `cercis cron run` to trigger manually",
        ));
    }

    // Built-in end-user attachment presign (`POST /_cercis/files/presign`) backed by global COS `/cercis/<slug>/uploads/<user_id>/...`.
    if method == Method::POST && path == "/_cercis/files/presign" {
        return handle_tenant_file_presign(state, &app, &rev, sealed_db_tok, req).await;
    }

    // Built-in frontend JS error telemetry collector (`POST /_cercis/telemetry/error`).
    if method == Method::POST && path == "/_cercis/telemetry/error" {
        if let Ok(bytes) = axum::body::to_bytes(req.into_body(), 16 * 1024).await
            && let Ok(doc) = serde_json::from_slice::<serde_json::Value>(&bytes)
        {
            let msg = doc
                .get("message")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("client error")
                .chars()
                .take(400)
                .collect::<String>();
            let client_path = doc
                .get("path")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("/")
                .to_owned();
            let client_req_id = doc
                .get("request_id")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
                .or_else(|| Some(request_id.clone()));
            state.meta.push_error_log(AppErrorLogEntry {
                timestamp_ms: now_ms(),
                request_id: client_req_id,
                app_slug: app.slug.clone(),
                revision_seq: rev.seq,
                source: "client_js".to_owned(),
                method: "CLIENT".to_owned(),
                path: client_path,
                status: 0,
                message: msg,
            });
        }
        return Json(serde_json::json!({ "ok": true, "request_id": request_id })).into_response();
    }

    let route_to_wasi = rev.wasm_sha256.is_some()
        && ((rev.frontend_sha256.is_none() && rev.cdn_assets.is_empty())
            || path.starts_with(&app.api_prefix));

    if route_to_wasi {
        let wasm_sha256 = rev.wasm_sha256.clone().expect("checked is_some");
        let db_token = match state.sealer.open(sealed_db_tok) {
            Ok(t) => t,
            Err(e) => return error_response(e),
        };

        let mut extra_env = BTreeMap::new();
        for (k, sealed_v) in &app.env_vars_enc {
            if let Ok(v) = state.sealer.open(sealed_v) {
                extra_env.insert(k.clone(), v);
            }
        }

        let mut headers = req.headers().clone();
        if let Ok(val) = HeaderValue::from_str(&request_id) {
            headers.insert("x-cercis-request-id", val);
        }
        if let Err(auth_resp) = app_auth::verify_and_inject_app_user_headers(
            state,
            &app,
            &rev,
            &db_token,
            &path,
            &mut headers,
        )
        .await
        {
            return auth_resp;
        }
        let is_https = headers
            .get("x-forwarded-proto")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|p| p.eq_ignore_ascii_case("https"))
            || state.config.public_scheme == "https";

        let body_bytes: Bytes = match axum::body::to_bytes(req.into_body(), 16 * 1024 * 1024).await
        {
            Ok(b) => b,
            Err(e) => {
                return error_response(CercisError::bad_request(format!(
                    "read incoming request body: {e}"
                )));
            }
        };

        let blobs = Arc::clone(&state.blobs);
        let wasm_digest_for_loader = wasm_sha256.clone();
        let invoke_res = state
            .runtime
            .invoke_http(
                WasiInvocationContext {
                    app_slug: app.slug.clone(),
                    revision_seq: rev.seq,
                    is_production,
                    wasm_sha256,
                    db_token,
                    allowed_egress_origins: app.allowed_egress_origins.clone(),
                    extra_env,
                },
                WasiHttpInput {
                    method: method.clone(),
                    uri: uri.clone(),
                    host_authority: raw_host.to_owned(),
                    is_https,
                    headers,
                    body: body_bytes,
                },
                move || blobs.get_wasm(&wasm_digest_for_loader),
            )
            .await;

        match invoke_res {
            Ok(out) => {
                let status_u16 = out.status.as_u16();
                if status_u16 >= 500 || !out.stderr.trim().is_empty() {
                    let msg = if !out.stderr.trim().is_empty() {
                        out.stderr.trim().chars().take(400).collect()
                    } else {
                        String::from_utf8_lossy(&out.body)
                            .chars()
                            .take(300)
                            .collect()
                    };
                    state.meta.push_error_log(AppErrorLogEntry {
                        timestamp_ms: now_ms(),
                        request_id: Some(request_id.clone()),
                        app_slug: app.slug.clone(),
                        revision_seq: rev.seq,
                        source: "wasi_5xx".to_owned(),
                        method: method.to_string(),
                        path: path.clone(),
                        status: status_u16,
                        message: msg,
                    });
                }
                state.meta.push_runtime_log(
                    &app.slug,
                    AppRuntimeLogEntry {
                        timestamp_ms: now_ms(),
                        request_id: Some(request_id.clone()),
                        revision_seq: rev.seq,
                        method: method.to_string(),
                        path,
                        status: status_u16,
                        duration_ms: out.duration_ms,
                        stderr: out.stderr,
                    },
                );
                let mut builder = Response::builder().status(out.status);
                for (name, val) in &out.headers {
                    builder = builder.header(name, val);
                }
                builder = builder
                    .header("x-cercis-app", &app.slug)
                    .header("x-cercis-revision", format!("r{}", rev.seq))
                    .header("x-cercis-request-id", &request_id)
                    .header("x-cercis-duration-ms", out.duration_ms.to_string());
                return builder
                    .body(Body::from(out.body))
                    .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
            }
            Err(err) => {
                let (http_code, err_source) = if err.code == "E_TIMEOUT" {
                    (StatusCode::GATEWAY_TIMEOUT, "wasi_timeout")
                } else {
                    (StatusCode::BAD_GATEWAY, "wasi_trap")
                };
                state.meta.push_error_log(AppErrorLogEntry {
                    timestamp_ms: now_ms(),
                    request_id: Some(request_id.clone()),
                    app_slug: app.slug.clone(),
                    revision_seq: rev.seq,
                    source: err_source.to_owned(),
                    method: method.to_string(),
                    path: path.clone(),
                    status: http_code.as_u16(),
                    message: err.message.chars().take(400).collect(),
                });
                state.meta.push_runtime_log(
                    &app.slug,
                    AppRuntimeLogEntry {
                        timestamp_ms: now_ms(),
                        request_id: Some(request_id.clone()),
                        revision_seq: rev.seq,
                        method: method.to_string(),
                        path,
                        status: http_code.as_u16(),
                        duration_ms: 0,
                        stderr: err.message.clone(),
                    },
                );
                return (
                    http_code,
                    [
                        ("x-cercis-app", app.slug.as_str()),
                        ("x-cercis-request-id", request_id.as_str()),
                    ],
                    Json(serde_json::json!({
                        "ok": false,
                        "request_id": request_id,
                        "error": err,
                    })),
                )
                    .into_response();
            }
        }
    }

    let cos_for_cdn = if rev.cdn_assets.is_empty() {
        None
    } else {
        state.load_cos_config().ok()
    };

    // Direct hit on an offloaded static asset -> redirect straight to the COS/CDN edge URL.
    if (method == Method::GET || method == Method::HEAD)
        && let Some(cos) = &cos_for_cdn
    {
        let rel_candidate = path.trim_start_matches('/');
        if !rel_candidate.is_empty()
            && let Some(object_key) = rev.cdn_assets.get(rel_candidate)
            && let Ok(cdn_url) = cos.public_url_for_key(object_key)
        {
            return Response::builder()
                .status(StatusCode::TEMPORARY_REDIRECT)
                .header(header::LOCATION, cdn_url)
                .header(header::CACHE_CONTROL, "public, max-age=300")
                .header("x-cercis-app", &app.slug)
                .header("x-cercis-revision", format!("r{}", rev.seq))
                .body(Body::empty())
                .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
        }
    }

    // Serve static frontend bundle with SPA fallback on HTML navigation requests.
    if let Some(fe_digest) = &rev.frontend_sha256 {
        if method != Method::GET && method != Method::HEAD {
            return StatusCode::METHOD_NOT_ALLOWED.into_response();
        }
        let accepts_html = req
            .headers()
            .get(header::ACCEPT)
            .and_then(|v| v.to_str().ok())
            .is_none_or(|a| a.contains("text/html") || a.contains("*/*"));
        let spa_fallback = accepts_html && !path.contains('.');
        match state
            .blobs
            .get_frontend_asset(fe_digest, &path, spa_fallback)
        {
            Ok(Some(asset)) => {
                let cache_ctrl = if asset.immutable_cache {
                    "public, max-age=31536000, immutable"
                } else {
                    "no-cache"
                };
                let final_bytes = if asset.content_type.starts_with("text/html")
                    && let Some(cos) = &cos_for_cdn
                    && let Ok(public_base) = cos.resolve_public_base_url()
                    && let Ok(html_str) = std::str::from_utf8(&asset.bytes)
                {
                    rewrite_html_cdn_assets(html_str, &public_base, &rev.cdn_assets).into_bytes()
                } else {
                    asset.bytes
                };
                let mut resp = Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, asset.content_type)
                    .header(header::CACHE_CONTROL, cache_ctrl)
                    .header("x-cercis-app", &app.slug)
                    .header("x-cercis-revision", format!("r{}", rev.seq));
                let body = if method == Method::HEAD {
                    Body::empty()
                } else {
                    Body::from(final_bytes)
                };
                let _ = &mut resp;
                return resp
                    .body(body)
                    .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());
            }
            Ok(None) => return StatusCode::NOT_FOUND.into_response(),
            Err(e) => return error_response(e),
        }
    }

    StatusCode::NOT_FOUND.into_response()
}

/// Helper to strip port when inspecting HTTP authority if needed.
pub fn parse_port_from_listen(addr: &str) -> Option<u16> {
    addr.rsplit_once(':')?.1.parse().ok()
}

fn generate_short_request_id() -> String {
    let mut b = [0_u8; 6];
    let _ = getrandom::fill(&mut b);
    let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!("req_{hex}")
}

fn tenant_error_response(
    state: &ServerState,
    wants_html: bool,
    slug: &str,
    request_id: &str,
    err: CercisError,
    zh_title: &str,
) -> Response {
    if !wants_html {
        return error_response(err);
    }
    let status = match err.code.as_str() {
        "E_GONE" => StatusCode::GONE,
        "E_NOT_FOUND" => StatusCode::NOT_FOUND,
        "E_TIMEOUT" => StatusCode::GATEWAY_TIMEOUT,
        _ => StatusCode::BAD_GATEWAY,
    };
    let console_url = state.format_host_url(None);
    let escaped_msg = err
        .message
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    let html = format!(
        r##"<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="theme-color" content="#F44E5C">
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='40 22 464 464'%3E%3Cdefs%3E%3Cmask id='m'%3E%3Crect width='600' height='600' fill='white'/%3E%3Cpath d='M452 192C368 158 266 164 214 202C170 234 138 332 134 396C130 452 172 474 252 466C322 458 386 436 438 398C378 408 312 414 256 408C212 404 204 384 214 342C226 286 250 238 284 218C324 196 390 194 452 192Z' fill='black' stroke='black' stroke-width='36'/%3E%3C/mask%3E%3C/defs%3E%3Cpath d='M346 72C272 58 178 72 136 108C100 138 76 226 68 286C62 326 86 348 144 344C198 340 246 324 292 296C242 300 188 304 148 298C118 294 114 278 120 244C130 188 152 138 182 118C216 96 282 84 346 72Z' fill='%23F44E5C' mask='url(%23m)'/%3E%3Cpath d='M452 192C368 158 266 164 214 202C170 234 138 332 134 396C130 452 172 474 252 466C322 458 386 436 438 398C378 408 312 414 256 408C212 404 204 384 214 342C226 286 250 238 284 218C324 196 390 194 452 192Z' fill='%237B8CFF'/%3E%3Cpath d='M442 28C458 76 458 76 506 92C458 108 458 108 442 156C426 108 426 108 378 92C426 76 426 76 442 28Z' fill='%23FACC15'/%3E%3C/svg%3E" type="image/svg+xml">
<title>{zh_title} · Cercis Apps</title>
<style>body{{margin:0;font-family:-apple-system,BlinkMacSystemFont,system-ui,sans-serif;background:radial-gradient(circle at 88% 8%,rgba(123,140,255,.12),transparent 36%),#f8fafd;color:#0f172a;display:flex;min-height:100vh;align-items:center;justify-content:center;padding:16px}}
.card{{max-width:480px;width:100%;background:#fff;border:1px solid #e4eaf3;border-radius:18px;padding:26px;box-shadow:0 8px 30px rgba(15,23,42,.06);position:relative;overflow:hidden}}
.card::before{{content:"";position:absolute;top:0;left:0;right:0;height:3px;background:linear-gradient(90deg,#f44e5c,#7b8cff)}}
.brand{{display:flex;align-items:center;gap:12px;margin-bottom:10px}}
h2{{margin:0;font-size:20px}} p{{margin:0 0 12px;color:#475569;font-size:14px;line-height:1.55}}
code{{background:#eef2ff;color:#4f46e5;padding:2px 6px;border-radius:6px;font-size:12px}}
.btn{{display:inline-block;padding:9px 15px;border-radius:10px;background:#f44e5c;color:#fff;text-decoration:none;font-size:13px;font-weight:600;margin-right:8px}}
.btn:hover{{background:#e13b4b}}
.sec{{background:#f1f5f9;color:#0f172a;border:none;cursor:pointer;padding:9px 13px;border-radius:10px;font-size:13px}}</style></head>
<body><div class="card">
  <div class="brand"><svg xmlns="http://www.w3.org/2000/svg" viewBox="44 28 456 456" width="32" height="32" aria-hidden="true"><defs><mask id="em" maskUnits="userSpaceOnUse" x="-60" y="-60" width="660" height="660"><rect x="-60" y="-60" width="660" height="660" fill="white"/><path d="M452 192C368 158 266 164 214 202C170 234 138 332 134 396C130 452 172 474 252 466C322 458 386 436 438 398C378 408 312 414 256 408C212 404 204 384 214 342C226 286 250 238 284 218C324 196 390 194 452 192Z" fill="black" stroke="black" stroke-width="34" stroke-linejoin="round" stroke-linecap="round"/></mask></defs><path d="M346 72C272 58 178 72 136 108C100 138 76 226 68 286C62 326 86 348 144 344C198 340 246 324 292 296C242 300 188 304 148 298C118 294 114 278 120 244C130 188 152 138 182 118C216 96 282 84 346 72Z" fill="#F44E5C" mask="url(#em)"/><path d="M452 192C368 158 266 164 214 202C170 234 138 332 134 396C130 452 172 474 252 466C322 458 386 436 438 398C378 408 312 414 256 408C212 404 204 384 214 342C226 286 250 238 284 218C324 196 390 194 452 192Z" fill="#7B8CFF"/><path d="M442 36C455 79 455 79 498 92C455 105 455 105 442 148C429 105 429 105 386 92C429 79 429 79 442 36Z" transform="rotate(12 442 92)" fill="#FACC15"/></svg><h2>{zh_title}</h2></div>
  <p>{escaped_msg}</p>
  <p>排障追踪 ID：<code id="rid">{request_id}</code></p>
  <p style="font-size:12px;color:#64748b">开发者排查命令：<code>cercis doctor {slug}</code> 或 <code>cercis logs {slug} --request-id {request_id}</code></p>
  <div style="margin-top:16px">
    <a class="btn" href="{console_url}">打开管理控制台</a>
    <button class="sec" onclick="navigator.clipboard&&navigator.clipboard.writeText('cercis logs {slug} --request-id {request_id}');this.textContent='已复制排查命令'">复制排查命令</button>
  </div>
</div></body></html>"##
    );
    (status, [("x-cercis-request-id", request_id)], Html(html)).into_response()
}

#[derive(Deserialize)]
struct TenantFilePresignReq {
    filename: String,
    #[serde(default)]
    content_type: Option<String>,
    #[serde(default)]
    size: Option<u64>,
}

const MAX_TENANT_FILE_BYTES: u64 = 20 * 1024 * 1024; // 20 MiB

/// Managed per-app end-user file upload presign (`POST /_cercis/files/presign`).
/// Reuses global COS/CDN (`/cercis/<slug>/uploads/<user_id>/...`) and `/_cercis/auth` sessions
/// so applications never need COS credentials or signing code in WASI.
async fn handle_tenant_file_presign(
    state: &ServerState,
    app: &AppRecord,
    rev: &RevisionRecord,
    sealed_db_tok: &str,
    req: Request,
) -> Response {
    let headers = req.headers().clone();
    let owner_bucket_seg = if app.auth_mode == AppAuthMode::CercisUsers {
        let Some(raw_tok) = app_auth::extract_app_bearer_token(&headers) else {
            return error_response(CercisError::unauthorized(
                "sign in via /_cercis/auth/login before uploading files",
            ));
        };
        let db_token = match state.sealer.open(sealed_db_tok) {
            Ok(t) => t,
            Err(e) => return error_response(e),
        };
        let token_hmac = state.sealer.hash_app_user_token(app.id, &raw_tok);
        let req_prefix = format!("cercis-files-{}-r{}", app.slug, rev.seq);
        match state
            .unionid
            .cercis_auth_lookup_session(&db_token, &req_prefix, &token_hmac)
            .await
        {
            Ok(Some(sess)) => sanitize_single_segment(&sess.user_id),
            Ok(None) => {
                return error_response(CercisError::unauthorized("invalid or expired session"));
            }
            Err(e) => return error_response(e),
        }
    } else {
        "public".to_owned()
    };

    let body = match axum::body::to_bytes(req.into_body(), 16 * 1024).await {
        Ok(b) => b,
        Err(e) => return error_response(CercisError::bad_request(format!("read body: {e}"))),
    };
    let payload: TenantFilePresignReq = match serde_json::from_slice(&body) {
        Ok(p) => p,
        Err(e) => return error_response(CercisError::bad_request(format!("invalid JSON: {e}"))),
    };
    if let Some(sz) = payload.size
        && sz > MAX_TENANT_FILE_BYTES
    {
        return error_response(CercisError::bad_request(format!(
            "file size {sz} exceeds limit of {MAX_TENANT_FILE_BYTES} bytes (20 MiB)"
        )));
    }
    let safe_name = sanitize_single_segment(&payload.filename);
    let cos = match state.load_cos_config() {
        Ok(c) => c,
        Err(e) => return error_response(e),
    };
    if !cos.is_ready() {
        return error_response(CercisError::new(
            "E_COS_NOT_CONFIGURED",
            "global COS/CDN is not configured on this Cercis server",
        ));
    }
    let mut rnd = [0_u8; 4];
    let _ = getrandom::fill(&mut rnd);
    let rnd_hex: String = rnd.iter().map(|b| format!("{b:02x}")).collect();
    let now = now_ms();
    let subpath = format!(
        "{}/uploads/{owner_bucket_seg}/{now}-{rnd_hex}-{safe_name}",
        app.slug
    );
    let ctype = payload
        .content_type
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| guess_content_type(std::path::Path::new(&safe_name)).to_owned());
    let cache_ctrl = "public, max-age=31536000, immutable";
    match cos.presign_put_object(&subpath, &ctype, cache_ctrl, now, Some(600)) {
        Ok(p) => Json(serde_json::json!({
            "ok": true,
            "object_key": p.object_key,
            "upload_url": p.upload_url,
            "cdn_url": p.cdn_url,
            "method": "PUT",
            "headers": {
                "Content-Type": p.content_type,
                "Cache-Control": p.cache_control,
            },
            "expires_at_ms": p.expires_at_ms,
        }))
        .into_response(),
        Err(e) => error_response(e),
    }
}

fn sanitize_single_segment(raw: &str) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .take(96)
        .collect();
    let trimmed = cleaned.trim_matches('.');
    if trimmed.is_empty() {
        "file".to_owned()
    } else {
        trimmed.to_owned()
    }
}

#[derive(Deserialize)]
struct PutSchedulesReq {
    schedules: Vec<ManifestScheduleEntry>,
}

#[derive(Deserialize)]
struct RunScheduleQuery {
    #[serde(default)]
    revision: Option<u64>,
}

async fn api_list_app_schedules(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    AxumPath(slug): AxumPath<String>,
) -> Response {
    let res = (|| -> ApiResult<_> {
        let user = authenticate_user(&state, &headers)?;
        let (app, _) = require_app_role(&state, &slug, &user)?;
        Ok(serde_json::json!({
            "ok": true,
            "slug": app.slug,
            "schedules": app.schedules,
        }))
    })();
    into_api_resp(res, StatusCode::OK)
}

async fn api_put_app_schedules(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    AxumPath(slug): AxumPath<String>,
    Json(req): Json<PutSchedulesReq>,
) -> Response {
    let res = (|| -> ApiResult<_> {
        let user = authenticate_user(&state, &headers)?;
        let (app, role) = require_app_role(&state, &slug, &user)?;
        if !role.can_deploy() {
            return Err(CercisError::forbidden(
                "Maintainer or Owner role required to update schedules",
            ));
        }
        let mut parsed = Vec::with_capacity(req.schedules.len());
        let mut seen = std::collections::BTreeSet::new();
        for entry in &req.schedules {
            let s = entry.to_app_schedule()?;
            if !seen.insert(s.name.clone()) {
                return Err(CercisError::bad_request(format!(
                    "duplicate schedule name '{}'",
                    s.name
                )));
            }
            parsed.push(s);
        }
        let updated = state.meta.update_app_schedules(app.id, parsed)?;
        state.notify_schedules_changed();
        let _ = state.meta.append_audit_log(
            user.id,
            Some(&app.slug),
            "app.schedules.update",
            &app.slug,
            format!("count={}", updated.schedules.len()),
        );
        Ok(serde_json::json!({
            "ok": true,
            "slug": updated.slug,
            "schedules": updated.schedules,
        }))
    })();
    into_api_resp(res, StatusCode::OK)
}

async fn api_run_app_schedule(
    State(state): State<Arc<ServerState>>,
    headers: HeaderMap,
    AxumPath((slug, name)): AxumPath<(String, String)>,
    Query(q): Query<RunScheduleQuery>,
) -> Response {
    let user = match authenticate_user(&state, &headers) {
        Ok(u) => u,
        Err(e) => return error_response(e),
    };
    let (app, role) = match require_app_role(&state, &slug, &user) {
        Ok(pair) => pair,
        Err(e) => return error_response(e),
    };
    if !role.can_deploy() {
        return error_response(CercisError::forbidden(
            "Maintainer or Owner role required to trigger schedules",
        ));
    }
    let Some(sched) = app.schedules.iter().find(|s| s.name == name).cloned() else {
        return error_response(CercisError::not_found(format!(
            "schedule '{name}' not found on app '{slug}'"
        )));
    };
    let is_production = q.revision.is_none();
    let target_seq = match q.revision.or(app.active_revision_seq) {
        Some(seq) => seq,
        None => {
            return error_response(CercisError::bad_request(format!(
                "app '{slug}' has no active production revision; pass ?revision=<seq> to test on a CoW preview"
            )));
        }
    };
    let rev = match state.meta.get_revision(app.id, target_seq) {
        Ok(Some(r)) => r,
        Ok(None) => {
            return error_response(CercisError::not_found(format!(
                "revision r{target_seq} of '{slug}' does not exist"
            )));
        }
        Err(e) => return error_response(e),
    };
    match state
        .run_schedule_once(&app, &rev, &sched, is_production)
        .await
    {
        Ok(report) => Json(report).into_response(),
        Err(e) => error_response(e),
    }
}

#[allow(dead_code)]
fn _assert_header_val(_: HeaderValue) {}
