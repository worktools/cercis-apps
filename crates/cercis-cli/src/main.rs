//! `cercis` — Local CLI for `cercis-apps` with browser-triggered device login,
//! isolated profile credentials (`~/.config/cercis/credentials.json`), full-stack
//! snapshot packaging & deployment, CoW preview verification, and `--format json`
//! output for local AI coding agents.

mod dev_server;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command as ProcessCommand, Stdio};
use std::time::{Duration, Instant};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STD};
use cercis_core::{
    AppApiProtect, AppAuthMode, AppMemberRole, BehaviorScenario, CercisManifest,
    ManifestAppSection, ManifestAuthSection, ManifestBuildSection, ManifestRuntimeSection,
    ManifestTestSection, MigrationScript, eval_behavior_assertion, format_cdn_build_guidance,
    inspect_html_cdn_paths, interpolate_json_value, interpolate_vars, json_partial_match,
    resolve_json_path, sha256_hex,
};
use clap::{CommandFactory, Parser, Subcommand, ValueEnum};
use clap_complete::Shell;
use flate2::Compression;
use flate2::write::GzEncoder;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[derive(Debug, Clone, Copy, ValueEnum, PartialEq, Eq)]
enum OutputFormat {
    Human,
    Json,
}

#[derive(Debug, Clone, Copy, ValueEnum, PartialEq, Eq)]
enum ManifestFormatArg {
    Cirru,
    Toml,
}

#[derive(Debug, Clone, Copy, ValueEnum, PartialEq, Eq)]
enum InitTemplateArg {
    /// Only write `cercis.cirru` (or `cercis.toml`) in an existing directory.
    Minimal,
    /// Self-contained static SPA pre-wired with `/_cercis/auth/ui` login + QR handoff + error telemetry.
    StaticSpa,
    /// Complete Calcit full-stack CRUD project (Respo + `wasi:http/proxy@0.2` + UnionID migrations + `tests/*.cirru`).
    CalcitFullstack,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum AppAuthModeArg {
    None,
    CercisUsers,
}

impl From<AppAuthModeArg> for AppAuthMode {
    fn from(value: AppAuthModeArg) -> Self {
        match value {
            AppAuthModeArg::None => Self::None,
            AppAuthModeArg::CercisUsers => Self::CercisUsers,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum AppApiProtectArg {
    Optional,
    Required,
}

impl From<AppApiProtectArg> for AppApiProtect {
    fn from(value: AppApiProtectArg) -> Self {
        match value {
            AppApiProtectArg::Optional => Self::Optional,
            AppApiProtectArg::Required => Self::Required,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum MemberRoleArg {
    Owner,
    Maintainer,
    Viewer,
}

impl From<MemberRoleArg> for AppMemberRole {
    fn from(value: MemberRoleArg) -> Self {
        match value {
            MemberRoleArg::Owner => Self::Owner,
            MemberRoleArg::Maintainer => Self::Maintainer,
            MemberRoleArg::Viewer => Self::Viewer,
        }
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "cercis",
    version,
    about = "CLI for Cercis Apps full-stack WASI + UnionID CoW snapshot platform"
)]
struct Cli {
    /// Named credential profile in ~/.config/cercis/credentials.json.
    #[arg(long, global = true, default_value = "default")]
    profile: String,
    /// Control-plane server URL (overrides saved profile URL).
    #[arg(long, global = true)]
    server: Option<String>,
    /// Explicit API token (overrides saved profile token without reading unrelated env vars).
    #[arg(long, global = true)]
    token: Option<String>,
    /// Override Path to credentials file (used in isolated tests).
    #[arg(long, global = true, hide = true)]
    credentials_file: Option<PathBuf>,
    #[arg(long, global = true, value_enum, default_value = "human")]
    format: OutputFormat,
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Trigger browser web authorization to sign in locally and store a profile token.
    Login {
        /// Server URL to authenticate against (e.g. https://apps.topix.im).
        #[arg(long)]
        server_url: Option<String>,
        /// Human label shown on the web confirmation card.
        #[arg(long)]
        label: Option<String>,
        /// Print the authorization URL instead of opening the system browser.
        #[arg(long)]
        no_browser: bool,
        /// Maximum seconds to wait for browser approval.
        #[arg(long, default_value_t = 300)]
        timeout_secs: u64,
    },
    /// Bootstrap or register an account directly and store a Personal Access Token locally.
    Register {
        #[arg(long)]
        username: String,
        #[arg(long)]
        email: String,
        #[arg(long)]
        password: String,
    },
    /// Show the currently authenticated user and active profile.
    Whoami,
    /// Remove the stored token for the selected profile.
    Logout,
    /// Initialize a project directory with `cercis.cirru` and optional full-stack / SPA starter template.
    Init {
        #[arg(default_value = ".")]
        dir: PathBuf,
        #[arg(long)]
        slug: Option<String>,
        /// Manifest file format (`cirru` writes `cercis.cirru`, `toml` writes `cercis.toml`).
        #[arg(long, value_enum, default_value = "cirru")]
        manifest_format: ManifestFormatArg,
        /// Optional starter project template (`minimal`, `static-spa`, or `calcit-fullstack`).
        #[arg(long, value_enum, default_value = "minimal")]
        template: InitTemplateArg,
    },
    /// Manage applications.
    App {
        #[command(subcommand)]
        command: AppCommand,
    },
    /// Manage application environment secrets and outbound egress allowlists.
    Env {
        #[command(subcommand)]
        command: EnvCommand,
    },
    /// Manage project-level RBAC members on an application.
    Member {
        #[command(subcommand)]
        command: MemberCommand,
    },
    /// Build, package, and deploy a full-stack snapshot revision (CoW preview by default).
    Deploy {
        #[arg(long, default_value = ".")]
        dir: PathBuf,
        /// Override app slug (required if cercis.toml is absent).
        #[arg(long)]
        slug: Option<String>,
        #[arg(long)]
        frontend_dir: Option<PathBuf>,
        #[arg(long)]
        wasm_file: Option<PathBuf>,
        #[arg(long)]
        migrations_dir: Option<PathBuf>,
        #[arg(long)]
        migration_file: Option<PathBuf>,
        #[arg(long, default_value = "")]
        summary: String,
        /// Immediately promote this revision to production after deploying.
        #[arg(long)]
        promote: bool,
        /// Automatically verify health & `tests/*.cirru` scenarios on the newly created CoW preview.
        #[arg(long)]
        verify: bool,
        /// Create the app automatically if it does not exist yet.
        #[arg(long)]
        create_if_missing: bool,
        /// Skip running `[build]` commands from cercis.toml.
        #[arg(long)]
        skip_build: bool,
        /// Skip running `[test].local_cmd` from cercis.toml before deploying.
        #[arg(long)]
        skip_test: bool,
        /// Explicitly allow destructive migration statements (`drop table`, unfiltered `delete`, etc.).
        #[arg(long)]
        allow_destructive: bool,
        /// Skip offloading static frontend assets to COS/CDN even when configured on the server.
        #[arg(long)]
        no_cdn: bool,
        /// Optional subdirectory under `/cercis/<slug>/` for static assets (defaults to `/cercis/<slug>/`).
        #[arg(long)]
        cdn_scope: Option<String>,
        /// Allow local relative asset paths in `dist/index.html` (relying on gateway rewrite instead of strict CDN URLs).
        #[arg(long)]
        allow_local_html_paths: bool,
        /// Preview TTL in hours before automatic CoW branch GC (0 = no expiry).
        #[arg(long, default_value_t = 72)]
        ttl_hours: u64,
    },
    /// Inspect, pin, or delete snapshot revisions.
    Rev {
        #[command(subcommand)]
        command: RevCommand,
    },
    /// Promote a tested snapshot revision to the active production domain.
    Promote {
        slug: String,
        revision: u64,
        #[arg(long, default_value = "")]
        comment: String,
        /// Bypass `require_verified` gate on the target application.
        #[arg(long)]
        skip_verify: bool,
        /// Explicitly confirm promoting a revision whose CoW migration reported destructive data loss.
        #[arg(long)]
        allow_destructive: bool,
    },
    /// Roll back an application to its previous archived production revision.
    Rollback { slug: String },
    /// Smoke-verify a live production app or a specific CoW preview revision and replay `tests/*.cirru` scenarios.
    Verify {
        slug: String,
        /// Project directory containing optional `cercis.cirru` / `cercis.toml` `[test]` defaults.
        #[arg(long, default_value = ".")]
        dir: PathBuf,
        /// Verify a specific preview revision (`rev<seq>--<slug>`) instead of active production.
        #[arg(long)]
        revision: Option<u64>,
        #[arg(long)]
        path: Option<String>,
        #[arg(long)]
        expect_status: Option<u16>,
        /// Optional local smoke-test command run against `CERCIS_TARGET_URL` & `CERCIS_VIRTUAL_HOST`.
        #[arg(long)]
        smoke_cmd: Option<String>,
        /// Directory containing declarative Cirru EDN behavior scenarios (`*.cirru`).
        #[arg(long)]
        scenarios_dir: Option<PathBuf>,
        /// Skip replaying `tests/*.cirru` behavior scenarios.
        #[arg(long)]
        skip_scenarios: bool,
        /// Allow mutating behavior scenarios (`POST`/`PUT`/`PATCH`/`DELETE`) to run against live production.
        #[arg(long)]
        allow_prod_mutations: bool,
    },
    /// Fetch recent WASI HTTP request and stderr/trap logs for an application.
    Logs {
        slug: String,
        #[arg(long)]
        revision: Option<u64>,
        #[arg(long)]
        request_id: Option<String>,
        #[arg(long, default_value_t = 30)]
        limit: usize,
    },
    /// Inspect aggregated WASI 5xx/trap/timeout and frontend JS errors (single app or across all apps).
    Errors {
        slug: Option<String>,
        #[arg(long)]
        request_id: Option<String>,
        #[arg(long, default_value_t = 30)]
        limit: usize,
    },
    /// Run a 7-point live health & troubleshooting diagnostic (domain, HTML/CDN assets, WASI, auth, DB, recent errors).
    Doctor {
        slug: String,
        /// Diagnose a specific preview revision (`rev<seq>--<slug>`) instead of active production.
        #[arg(long)]
        revision: Option<u64>,
    },
    /// Send a traced HTTP request (`x-cercis-request-id`) and automatically display matching WASI stderr/error logs.
    Trace {
        slug: String,
        #[arg(default_value = "/api/health")]
        path: String,
        #[arg(long, default_value = "GET")]
        method: String,
        #[arg(long)]
        revision: Option<u64>,
        /// Optional JSON or text request body.
        #[arg(long)]
        data: Option<String>,
        /// Additional request headers in `Key: Value` format (repeatable).
        #[arg(long = "header")]
        headers: Vec<String>,
        /// Optional per-app end-user Bearer token (`cercis_u_...`).
        #[arg(long)]
        app_token: Option<String>,
    },
    /// Print built-in compact developer & AI Agent contracts (offline: CLI, manifest, UnionID, auth, CDN).
    Docs {
        /// Compact full contract for AI Agents (default when no topic flag is passed).
        #[arg(long)]
        contract: bool,
        /// UnionID DDL & pipeline query quick reference.
        #[arg(long)]
        unid: bool,
        /// Per-app `/_cercis/auth/*` & `/_cercis/files/presign` contract.
        #[arg(long)]
        auth: bool,
        /// Global `/cercis/<slug>/` COS/CDN & HTML path rules.
        #[arg(long)]
        cdn: bool,
    },
    /// Manage per-app `/_cercis/auth/*` end-user accounts (works even when public signup is disabled).
    Auth {
        #[command(subcommand)]
        command: AppAuthAdminCommand,
    },
    /// Inspect, query, snapshot, restore, or export an application's UnionID database.
    Db {
        #[command(subcommand)]
        command: DbCommand,
    },
    /// Request authorized COS/CDN upload URLs (`/cercis/...`) from the server and push frontend assets.
    Cdn {
        #[command(subcommand)]
        command: CdnCommand,
    },
    /// List or decide promote approval requests.
    Approvals {
        #[command(subcommand)]
        command: ApprovalCommand,
    },
    /// Open the production app, a specific preview revision, or the Cercis console in your browser.
    Open {
        /// Optional app slug (auto-detected from cercis.cirru / cercis.toml; opens console if omitted).
        slug: Option<String>,
        /// Open a specific preview revision (`rev<seq>--<slug>`).
        #[arg(long)]
        revision: Option<u64>,
        /// Project directory used to infer slug when omitted.
        #[arg(long, default_value = ".")]
        dir: PathBuf,
        /// Print the resolved URL without launching the system browser.
        #[arg(long)]
        no_browser: bool,
    },
    /// Generate shell completion scripts (`zsh`, `bash`, `fish`, etc.).
    Completions {
        #[arg(value_enum)]
        shell: Shell,
    },
    /// Inspect and safely upgrade project starter templates (3-way hash check; never overwrites user edits).
    Template {
        #[command(subcommand)]
        command: TemplateCommand,
    },
    /// Manage and manually trigger scheduled WASI HTTP tasks (`:schedules` in cercis.cirru).
    Cron {
        #[command(subcommand)]
        command: CronCommand,
    },
    /// Start a local full-stack dev gateway (local UnionID + hot-reloading WASI 0.2 + mock auth + Vite HMR proxy).
    Dev {
        #[arg(long, default_value = ".")]
        dir: PathBuf,
        /// Local HTTP port to listen on.
        #[arg(long, default_value_t = 8788)]
        port: u16,
        /// Mock username injected as `x-cercis-user-name` and `/_cercis/auth/me`.
        #[arg(long, default_value = "dev")]
        dev_user: String,
        /// Mock role injected as `x-cercis-user-role`.
        #[arg(long, default_value = "admin")]
        dev_role: String,
        /// Do not spawn `npx vite`; serve static `dist/` directly.
        #[arg(long)]
        skip_frontend: bool,
        /// Do not run `:wasm-cmd` automatically when `:wasm-file` is missing.
        #[arg(long)]
        skip_build: bool,
        /// Run without spawning local `unionid`.
        #[arg(long)]
        no_db: bool,
        /// Extra environment variables passed to WASI (`KEY=VALUE`, repeatable).
        #[arg(long = "env")]
        env_pairs: Vec<String>,
    },
}

#[derive(Debug, Subcommand)]
enum AppCommand {
    List,
    Create {
        slug: String,
        #[arg(long, default_value = "")]
        name: String,
        #[arg(long, default_value = "/api/")]
        api_prefix: String,
        #[arg(long)]
        require_approval: bool,
        #[arg(long)]
        require_verified: bool,
        #[arg(long, value_enum, default_value = "none")]
        auth_mode: AppAuthModeArg,
        #[arg(long, value_enum, default_value = "optional")]
        protect_api: AppApiProtectArg,
        #[arg(long)]
        disable_signup: bool,
    },
    Info {
        slug: String,
    },
    Delete {
        slug: String,
    },
}

#[derive(Debug, Subcommand)]
enum EnvCommand {
    List {
        slug: String,
    },
    Set {
        slug: String,
        /// KEY=VALUE pairs.
        pairs: Vec<String>,
        /// Replace allowed outbound HTTP origins (repeatable).
        #[arg(long)]
        allow_egress: Vec<String>,
    },
    Unset {
        slug: String,
        keys: Vec<String>,
    },
}

#[derive(Debug, Subcommand)]
enum MemberCommand {
    List {
        slug: String,
    },
    Add {
        slug: String,
        username: String,
        #[arg(long, value_enum, default_value = "maintainer")]
        role: MemberRoleArg,
    },
}

#[derive(Debug, Subcommand)]
enum RevCommand {
    List {
        slug: String,
    },
    Info {
        slug: String,
        seq: u64,
    },
    Pin {
        slug: String,
        seq: u64,
        #[arg(long)]
        unpin: bool,
    },
    Delete {
        slug: String,
        seq: u64,
    },
    /// Clean up old unpinned non-active preview/archived revisions and reclaim their CoW databases.
    Prune {
        slug: String,
        /// Number of newest non-active revisions to keep alongside active & pinned revisions.
        #[arg(long, default_value_t = 3)]
        keep: usize,
    },
}

#[derive(Debug, Subcommand)]
enum AppAuthAdminCommand {
    /// List end-users registered in `_cercis_auth_users` for an app.
    Users {
        slug: String,
        #[arg(long)]
        revision: Option<u64>,
    },
    /// Create an end-user account directly (works even when `allow_signup: false`).
    CreateUser {
        slug: String,
        #[arg(long)]
        username: String,
        #[arg(long)]
        password: String,
        #[arg(long, default_value = "")]
        email: String,
        #[arg(long, default_value = "member")]
        role: String,
        #[arg(long)]
        revision: Option<u64>,
    },
    /// Reset an end-user's password.
    ResetPassword {
        slug: String,
        username: String,
        #[arg(long)]
        password: String,
        #[arg(long)]
        revision: Option<u64>,
    },
    /// Update an end-user's role (`member` or `admin`).
    SetRole {
        slug: String,
        username: String,
        #[arg(long)]
        role: String,
        #[arg(long)]
        revision: Option<u64>,
    },
    /// Delete an end-user account and revoke all their active sessions.
    DeleteUser {
        slug: String,
        username: String,
        #[arg(long)]
        revision: Option<u64>,
    },
}

#[derive(Debug, Subcommand)]
enum DbCommand {
    /// List user tables and row counts in an app's production or CoW preview database.
    Tables {
        slug: String,
        #[arg(long)]
        revision: Option<u64>,
    },
    /// Run a UnionID query against an app's database (read-only by default; pass `--write` for mutations).
    Query {
        slug: String,
        query: String,
        #[arg(long)]
        revision: Option<u64>,
        /// Explicitly permit write or DDL statements (`Owner` / `Admin` only, audited).
        #[arg(long)]
        write: bool,
    },
    /// List end-users registered via `/_cercis/auth/*` (`_cercis_auth_users`) for an application.
    Users {
        slug: String,
        #[arg(long)]
        revision: Option<u64>,
    },
    /// List per-app CoW database snapshots (both manual and pre-promote backups).
    Snapshots { slug: String },
    /// Create an instant XFS CoW (`reflink`) snapshot of an application's production database.
    SnapshotCreate {
        slug: String,
        #[arg(long)]
        label: Option<String>,
    },
    /// Atomically restore an app's production database from a CoW snapshot (takes a safety backup first).
    Restore { slug: String, snapshot_name: String },
    /// Export all rows of a table as JSON (read-only).
    Export {
        slug: String,
        table: String,
        #[arg(long)]
        revision: Option<u64>,
    },
}

#[derive(Debug, Subcommand)]
enum CdnCommand {
    /// Show global server COS/CDN (`/cercis/`) status and optional per-app CDN path.
    Status {
        /// Optional application slug to also display `/cercis/<slug>/` base URL.
        #[arg(long)]
        slug: Option<String>,
    },
    /// Print per-application CDN base URL (`https://<cdn>/cercis/<slug>/`) and Vite / HTML build guidance.
    #[command(visible_alias = "info")]
    Guide {
        /// Application slug (inferred from `cercis.cirru` in `--dir` when omitted).
        slug: Option<String>,
        #[arg(long, default_value = ".")]
        dir: PathBuf,
        #[arg(long)]
        scope: Option<String>,
    },
    /// Validate local built `dist/*.html` asset URLs against the app's `/cercis/<slug>/` CDN path before uploading.
    Check {
        /// Application slug (inferred from `cercis.cirru` in `--dir` when omitted).
        slug: Option<String>,
        #[arg(long, default_value = ".")]
        dir: PathBuf,
        #[arg(long)]
        frontend_dir: Option<PathBuf>,
        #[arg(long)]
        scope: Option<String>,
        #[arg(long)]
        allow_local_html_paths: bool,
    },
    /// Request authorized presigned `PUT` URL(s) from the server for a local file or directory under `/cercis/<slug>/`.
    Presign {
        slug: String,
        path: PathBuf,
        /// Optional subpath under `cercis/<slug>/`.
        #[arg(long)]
        scope: Option<String>,
        #[arg(long)]
        ttl_secs: Option<u64>,
        #[arg(long)]
        force: bool,
    },
    /// Push a local file directly via HTTP `PUT` to an authorized presigned upload URL.
    Put {
        upload_url: String,
        file: PathBuf,
        #[arg(long)]
        content_type: Option<String>,
        #[arg(long)]
        cache_control: Option<String>,
    },
    /// Validate HTML references, request authorized URLs, and push static assets to `/cercis/<slug>/` on COS/CDN.
    Push {
        slug: String,
        path: PathBuf,
        /// Optional subpath under `cercis/<slug>/`.
        #[arg(long)]
        scope: Option<String>,
        #[arg(long)]
        ttl_secs: Option<u64>,
        #[arg(long)]
        force: bool,
        #[arg(long)]
        skip_html_check: bool,
        #[arg(long)]
        allow_local_html_paths: bool,
    },
}

#[derive(Debug, Subcommand)]
enum ApprovalCommand {
    List,
    Approve {
        id: u64,
        #[arg(long, default_value = "")]
        comment: String,
    },
    Reject {
        id: u64,
        #[arg(long, default_value = "")]
        comment: String,
    },
}

#[derive(Debug, Subcommand)]
enum TemplateCommand {
    /// List available starter templates and the latest embedded template version.
    List,
    /// Inspect a project directory against the latest template version (3-way status + hygiene checks).
    Status {
        #[arg(long, default_value = ".")]
        dir: PathBuf,
    },
    /// Safely upgrade unchanged or missing template boilerplate files (dry-run by default; never overwrites user edits).
    Upgrade {
        #[arg(long, default_value = ".")]
        dir: PathBuf,
        /// Write safe updates and update `.cercis-template.cirru` to the latest template version.
        #[arg(long)]
        apply: bool,
    },
}

#[derive(Debug, Subcommand)]
enum CronCommand {
    /// List configured schedules and their last run status for an application.
    List { slug: String },
    /// Sync `:schedules` from `cercis.cirru` / `cercis.toml` to the server without redeploying code.
    Sync {
        slug: Option<String>,
        #[arg(long, default_value = ".")]
        dir: PathBuf,
    },
    /// Manually trigger a scheduled WASI task immediately (against production or a CoW preview `--revision`).
    Run {
        slug: String,
        name: String,
        #[arg(long)]
        revision: Option<u64>,
    },
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct CredentialsFile {
    #[serde(default)]
    profiles: BTreeMap<String, ProfileEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ProfileEntry {
    server_url: String,
    token: String,
    username: Option<String>,
}

fn default_credentials_path() -> Result<PathBuf, String> {
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME")
        && !xdg.trim().is_empty()
    {
        return Ok(PathBuf::from(xdg).join("cercis/credentials.json"));
    }
    let home = std::env::var("HOME").map_err(|_| {
        "cannot determine HOME directory for ~/.config/cercis/credentials.json".to_owned()
    })?;
    Ok(PathBuf::from(home).join(".config/cercis/credentials.json"))
}

fn load_credentials(path: &Path) -> Result<CredentialsFile, String> {
    if !path.is_file() {
        return Ok(CredentialsFile::default());
    }
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("read credentials '{}': {e}", path.display()))?;
    serde_json::from_str(&raw).map_err(|e| format!("parse credentials '{}': {e}", path.display()))
}

fn save_credentials(path: &Path, creds: &CredentialsFile) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("create config dir '{}': {e}", parent.display()))?;
    }
    let json = serde_json::to_string_pretty(creds).map_err(|e| e.to_string())?;
    fs::write(path, &json).map_err(|e| format!("write credentials '{}': {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

struct ResolvedAuth {
    server_url: String,
    token: Option<String>,
    http: reqwest::Client,
}

impl ResolvedAuth {
    fn from_cli(cli: &Cli, creds_path: &Path, require_token: bool) -> Result<Self, String> {
        let creds = load_credentials(creds_path)?;
        let saved = creds.profiles.get(&cli.profile);
        let server_url = cli
            .server
            .clone()
            .or_else(|| saved.map(|p| p.server_url.clone()))
            .unwrap_or_else(|| "http://127.0.0.1:7900".to_owned())
            .trim_end_matches('/')
            .to_owned();
        let token = cli.token.clone().or_else(|| saved.map(|p| p.token.clone()));
        if require_token && token.is_none() {
            return Err(format!(
                "not logged in for profile '{}' (run `cercis login --server {server_url}` first)",
                cli.profile
            ));
        }
        let mut builder = reqwest::Client::builder().timeout(Duration::from_secs(60));
        if server_url.contains("127.0.0.1") || server_url.contains("localhost") {
            builder = builder.no_proxy();
        }
        let http = builder
            .build()
            .map_err(|e| format!("build HTTP client: {e}"))?;
        Ok(Self {
            server_url,
            token,
            http,
        })
    }

    async fn api_json(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<serde_json::Value>,
    ) -> Result<serde_json::Value, String> {
        let url = format!("{}{path}", self.server_url);
        let mut req = self.http.request(method, &url);
        if let Some(tok) = &self.token {
            req = req.bearer_auth(tok);
        }
        if let Some(payload) = body {
            req = req.json(&payload);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| format!("request to {url} failed: {e}"))?;
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        let parsed: serde_json::Value = serde_json::from_str(&text).unwrap_or_else(|_| {
            serde_json::json!({
                "ok": status.is_success(),
                "raw": text,
            })
        });
        if !status.is_success()
            || parsed.get("ok").and_then(serde_json::Value::as_bool) == Some(false)
        {
            let msg = parsed
                .pointer("/error/message")
                .and_then(serde_json::Value::as_str)
                .unwrap_or(&text);
            return Err(format!("API error ({status}): {msg}"));
        }
        Ok(parsed)
    }
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let format = cli.format;
    if let Err(err) = run(cli).await {
        if format == OutputFormat::Json {
            println!(
                "{}",
                serde_json::json!({
                    "ok": false,
                    "error": err,
                })
            );
        } else {
            eprintln!("error: {err}");
        }
        std::process::exit(1);
    }
}

async fn run(cli: Cli) -> Result<(), String> {
    let creds_path = match &cli.credentials_file {
        Some(p) => p.clone(),
        None => default_credentials_path()?,
    };
    let format = cli.format;

    match &cli.command {
        Commands::Login {
            server_url,
            label,
            no_browser,
            timeout_secs,
        } => {
            let mut creds = load_credentials(&creds_path)?;
            let target_server = server_url
                .clone()
                .or_else(|| cli.server.clone())
                .or_else(|| {
                    creds
                        .profiles
                        .get(&cli.profile)
                        .map(|p| p.server_url.clone())
                })
                .unwrap_or_else(|| "http://127.0.0.1:7900".to_owned())
                .trim_end_matches('/')
                .to_owned();

            // Ephemeral local loopback callback listener to wake up immediately on local browser approval.
            let callback_listener = TcpListener::bind("127.0.0.1:0").await.ok();
            let callback_url = callback_listener
                .as_ref()
                .and_then(|l| l.local_addr().ok())
                .map(|addr| format!("http://127.0.0.1:{}/callback", addr.port()));

            let (wake_tx, mut wake_rx) = tokio::sync::mpsc::channel::<()>(1);
            if let Some(listener) = callback_listener {
                tokio::spawn(async move {
                    if let Ok((mut socket, _)) = listener.accept().await {
                        let mut buf = [0_u8; 1024];
                        let _ = socket.read(&mut buf).await;
                        let html = "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nConnection: close\r\n\r\n<!doctype html><html><body style='font-family:system-ui;text-align:center;padding:48px'><h2>Cercis CLI 已完成授权</h2><p>可以关闭此标签页返回终端。</p></body></html>";
                        let _ = socket.write_all(html.as_bytes()).await;
                        let _ = wake_tx.send(()).await;
                    }
                });
            }

            let client_label = label.clone().unwrap_or_else(detect_machine_label);
            let mut builder = reqwest::Client::builder().timeout(Duration::from_secs(20));
            if target_server.contains("127.0.0.1") || target_server.contains("localhost") {
                builder = builder.no_proxy();
            }
            let http = builder.build().map_err(|e| e.to_string())?;

            let start_resp: serde_json::Value = http
                .post(format!("{target_server}/api/v1/auth/cli-device/start"))
                .json(&serde_json::json!({
                    "client_label": client_label,
                    "callback_url": callback_url,
                }))
                .send()
                .await
                .map_err(|e| format!("connect to {target_server}: {e}"))?
                .json()
                .await
                .map_err(|e| format!("decode device start response: {e}"))?;

            if start_resp.get("ok").and_then(serde_json::Value::as_bool) != Some(true) {
                return Err(format!("start CLI login failed: {start_resp}"));
            }

            let device_code = start_resp["device_code"]
                .as_str()
                .ok_or("missing device_code")?
                .to_owned();
            let user_code = start_resp["user_code"]
                .as_str()
                .ok_or("missing user_code")?
                .to_owned();
            let authorize_url = start_resp["authorize_url"]
                .as_str()
                .ok_or("missing authorize_url")?
                .to_owned();

            if format == OutputFormat::Human {
                eprintln!("请在浏览器确认 Cercis CLI 授权：");
                eprintln!("  校验码 (Code): {user_code}");
                eprintln!("  授权链接 (URL): {authorize_url}");
            }
            if !*no_browser {
                try_open_browser(&authorize_url);
            }

            let deadline = Instant::now() + Duration::from_secs(*timeout_secs);
            loop {
                if Instant::now() >= deadline {
                    return Err("timed out waiting for browser authorization".into());
                }
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_millis(1200)) => {}
                    _ = wake_rx.recv() => {}
                }

                let poll_resp: serde_json::Value = http
                    .post(format!("{target_server}/api/v1/auth/cli-device/poll"))
                    .json(&serde_json::json!({ "device_code": device_code }))
                    .send()
                    .await
                    .map_err(|e| format!("poll device status: {e}"))?
                    .json()
                    .await
                    .map_err(|e| format!("decode poll response: {e}"))?;

                if poll_resp.get("ok").and_then(serde_json::Value::as_bool) != Some(true) {
                    let msg = poll_resp
                        .pointer("/error/message")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("CLI login rejected or expired");
                    return Err(msg.to_owned());
                }

                if poll_resp.get("status").and_then(serde_json::Value::as_str) == Some("approved") {
                    let token = poll_resp["token"]
                        .as_str()
                        .ok_or("missing approved token")?
                        .to_owned();
                    let username = poll_resp["username"].as_str().map(str::to_owned);
                    creds.profiles.insert(
                        cli.profile.clone(),
                        ProfileEntry {
                            server_url: target_server.clone(),
                            token,
                            username: username.clone(),
                        },
                    );
                    save_credentials(&creds_path, &creds)?;
                    print_output(
                        format,
                        &serde_json::json!({
                            "ok": true,
                            "profile": cli.profile,
                            "server_url": target_server,
                            "username": username,
                            "credentials_file": creds_path,
                        }),
                        &format!(
                            "logged in as '{}' on {} (profile '{}')",
                            username.as_deref().unwrap_or("user"),
                            target_server,
                            cli.profile
                        ),
                    );
                    return Ok(());
                }
            }
        }

        Commands::Register {
            username,
            email,
            password,
        } => {
            let auth = ResolvedAuth::from_cli(&cli, &creds_path, false)?;
            let reg = auth
                .api_json(
                    reqwest::Method::POST,
                    "/api/v1/auth/register",
                    Some(serde_json::json!({
                        "username": username,
                        "email": email,
                        "password": password,
                    })),
                )
                .await?;
            let sess_tok = reg["session_token"]
                .as_str()
                .ok_or("missing session_token")?
                .to_owned();
            // Exchange session for a durable PAT stored in ~/.config/cercis/credentials.json.
            let temp_auth = ResolvedAuth {
                server_url: auth.server_url.clone(),
                token: Some(sess_tok),
                http: auth.http.clone(),
            };
            let pat_resp = temp_auth
                .api_json(
                    reqwest::Method::POST,
                    "/api/v1/tokens",
                    Some(serde_json::json!({
                        "name": format!("cli:{}", detect_machine_label()),
                    })),
                )
                .await?;
            let pat = pat_resp["token"]
                .as_str()
                .ok_or("missing PAT token")?
                .to_owned();

            let mut creds = load_credentials(&creds_path)?;
            creds.profiles.insert(
                cli.profile.clone(),
                ProfileEntry {
                    server_url: auth.server_url.clone(),
                    token: pat,
                    username: Some(username.clone()),
                },
            );
            save_credentials(&creds_path, &creds)?;
            print_output(
                format,
                &serde_json::json!({
                    "ok": true,
                    "profile": cli.profile,
                    "server_url": auth.server_url,
                    "user": reg["user"],
                }),
                &format!(
                    "registered '{}' and saved token to profile '{}'",
                    username, cli.profile
                ),
            );
        }

        Commands::Whoami => {
            let auth = ResolvedAuth::from_cli(&cli, &creds_path, true)?;
            let me = auth
                .api_json(reqwest::Method::GET, "/api/v1/auth/me", None)
                .await?;
            let uname = me
                .pointer("/user/username")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("<unauthenticated>");
            let role = me
                .pointer("/user/role")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("-");
            print_output(
                format,
                &serde_json::json!({
                    "ok": true,
                    "profile": cli.profile,
                    "server_url": auth.server_url,
                    "me": me,
                }),
                &format!(
                    "profile: {}\nserver:  {}\nuser:    {uname} ({role})",
                    cli.profile, auth.server_url
                ),
            );
        }

        Commands::Logout => {
            let mut creds = load_credentials(&creds_path)?;
            let removed = creds.profiles.remove(&cli.profile).is_some();
            save_credentials(&creds_path, &creds)?;
            print_output(
                format,
                &serde_json::json!({
                    "ok": true,
                    "profile": cli.profile,
                    "removed": removed,
                }),
                &format!("logged out profile '{}'", cli.profile),
            );
        }

        Commands::Init {
            dir,
            slug,
            manifest_format,
            template,
        } => {
            fs::create_dir_all(dir).map_err(|e| format!("create '{}': {e}", dir.display()))?;
            let inferred_slug = slug.clone().unwrap_or_else(|| {
                dir.canonicalize()
                    .ok()
                    .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
                    .unwrap_or_else(|| "my-app".into())
                    .to_ascii_lowercase()
            });
            cercis_core::validate_app_slug(&inferred_slug).map_err(|e| e.to_string())?;
            let cirru_path = dir.join("cercis.cirru");
            let toml_path = dir.join("cercis.toml");
            if cirru_path.exists() || toml_path.exists() {
                return Err(format!(
                    "manifest already exists in '{}' (cercis.cirru or cercis.toml)",
                    dir.display()
                ));
            }
            let manifest_obj = build_template_manifest(&inferred_slug, *template);
            let (manifest_path, content) = match manifest_format {
                ManifestFormatArg::Cirru => (
                    cirru_path,
                    manifest_obj.to_cirru_edn().map_err(|e| e.to_string())?,
                ),
                ManifestFormatArg::Toml => (
                    toml_path,
                    toml::to_string_pretty(&manifest_obj)
                        .unwrap_or_else(|_| format!("[app]\nslug = \"{inferred_slug}\"\n")),
                ),
            };
            fs::write(&manifest_path, content)
                .map_err(|e| format!("write '{}': {e}", manifest_path.display()))?;
            let extra_files = scaffold_init_template(dir, &inferred_slug, *template)?;
            let tpl_name = template.as_str();
            print_output(
                format,
                &serde_json::json!({
                    "ok": true,
                    "manifest": manifest_path,
                    "slug": inferred_slug,
                    "template": tpl_name,
                    "template_version": TEMPLATE_VERSION,
                    "files_created": extra_files,
                }),
                &format!(
                    "initialized {} (template: {tpl_name} v{TEMPLATE_VERSION}, {} starter files)",
                    manifest_path.display(),
                    extra_files.len() + 1
                ),
            );
        }

        Commands::App { command } => {
            let auth = ResolvedAuth::from_cli(&cli, &creds_path, true)?;
            match command {
                AppCommand::List => {
                    let res = auth
                        .api_json(reqwest::Method::GET, "/api/v1/apps", None)
                        .await?;
                    let mut lines = Vec::new();
                    if let Some(apps) = res["apps"].as_array() {
                        for app in apps {
                            let slug = app["slug"].as_str().unwrap_or("-");
                            let active = app["active_revision_seq"]
                                .as_u64()
                                .map_or_else(|| "none".into(), |s| format!("r{s}"));
                            let url = app["active_url"].as_str().unwrap_or("-");
                            lines.push(format!("{slug:<20} active={active:<6} {url}"));
                        }
                    }
                    let summary = if lines.is_empty() {
                        "no applications found".to_owned()
                    } else {
                        lines.join("\n")
                    };
                    print_output(format, &res, &summary);
                }
                AppCommand::Create {
                    slug,
                    name,
                    api_prefix,
                    require_approval,
                    require_verified,
                    auth_mode,
                    protect_api,
                    disable_signup,
                } => {
                    let mode_model: AppAuthMode = (*auth_mode).into();
                    let protect_model: AppApiProtect = (*protect_api).into();
                    let res = auth
                        .api_json(
                            reqwest::Method::POST,
                            "/api/v1/apps",
                            Some(serde_json::json!({
                                "slug": slug,
                                "name": name,
                                "api_prefix": api_prefix,
                                "require_approval": require_approval,
                                "require_verified": require_verified,
                                "auth_mode": mode_model,
                                "auth_allow_signup": !*disable_signup,
                                "auth_protect_api": protect_model,
                            })),
                        )
                        .await?;
                    let url = res
                        .pointer("/app/active_url")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("-");
                    let mode = res["db_clone_mode"].as_str().unwrap_or("-");
                    print_output(
                        format,
                        &res,
                        &format!("created app '{slug}' (url: {url}, db_clone_mode: {mode})"),
                    );
                }
                AppCommand::Info { slug } => {
                    let res = auth
                        .api_json(reqwest::Method::GET, &format!("/api/v1/apps/{slug}"), None)
                        .await?;
                    let pretty = serde_json::to_string_pretty(&res).unwrap_or_default();
                    print_output(format, &res, &pretty);
                }
                AppCommand::Delete { slug } => {
                    let res = auth
                        .api_json(
                            reqwest::Method::DELETE,
                            &format!("/api/v1/apps/{slug}"),
                            None,
                        )
                        .await?;
                    print_output(format, &res, &format!("deleted app '{slug}'"));
                }
            }
        }

        Commands::Env { command } => {
            let auth = ResolvedAuth::from_cli(&cli, &creds_path, true)?;
            match command {
                EnvCommand::List { slug } => {
                    let res = auth
                        .api_json(
                            reqwest::Method::GET,
                            &format!("/api/v1/apps/{slug}/env"),
                            None,
                        )
                        .await?;
                    let pretty = serde_json::to_string_pretty(&res).unwrap_or_default();
                    print_output(format, &res, &pretty);
                }
                EnvCommand::Set {
                    slug,
                    pairs,
                    allow_egress,
                } => {
                    let mut set_map = BTreeMap::new();
                    for pair in pairs {
                        let (k, v) = pair
                            .split_once('=')
                            .ok_or_else(|| format!("expected KEY=VALUE, got '{pair}'"))?;
                        set_map.insert(k.to_owned(), v.to_owned());
                    }
                    let mut body = serde_json::json!({ "set": set_map });
                    if !allow_egress.is_empty() {
                        body["allowed_egress_origins"] = serde_json::json!(allow_egress);
                    }
                    let res = auth
                        .api_json(
                            reqwest::Method::PUT,
                            &format!("/api/v1/apps/{slug}/env"),
                            Some(body),
                        )
                        .await?;
                    print_output(format, &res, &format!("updated env for '{slug}'"));
                }
                EnvCommand::Unset { slug, keys } => {
                    let res = auth
                        .api_json(
                            reqwest::Method::PUT,
                            &format!("/api/v1/apps/{slug}/env"),
                            Some(serde_json::json!({ "unset": keys })),
                        )
                        .await?;
                    print_output(format, &res, &format!("removed env keys on '{slug}'"));
                }
            }
        }

        Commands::Member { command } => {
            let auth = ResolvedAuth::from_cli(&cli, &creds_path, true)?;
            match command {
                MemberCommand::List { slug } => {
                    let res = auth
                        .api_json(
                            reqwest::Method::GET,
                            &format!("/api/v1/apps/{slug}/members"),
                            None,
                        )
                        .await?;
                    let pretty = serde_json::to_string_pretty(&res).unwrap_or_default();
                    print_output(format, &res, &pretty);
                }
                MemberCommand::Add {
                    slug,
                    username,
                    role,
                } => {
                    let role_model: AppMemberRole = (*role).into();
                    let res = auth
                        .api_json(
                            reqwest::Method::POST,
                            &format!("/api/v1/apps/{slug}/members"),
                            Some(serde_json::json!({
                                "username": username,
                                "role": role_model,
                            })),
                        )
                        .await?;
                    print_output(
                        format,
                        &res,
                        &format!("granted {role_model:?} on '{slug}' to '{username}'"),
                    );
                }
            }
        }

        Commands::Deploy {
            dir,
            slug,
            frontend_dir,
            wasm_file,
            migrations_dir,
            migration_file,
            summary,
            promote,
            verify,
            create_if_missing,
            skip_build,
            skip_test,
            allow_destructive,
            no_cdn,
            cdn_scope,
            allow_local_html_paths,
            ttl_hours,
        } => {
            let auth = ResolvedAuth::from_cli(&cli, &creds_path, true)?;
            let manifest = CercisManifest::load_from_dir(dir)
                .map_err(|e| e.to_string())?
                .map(|(_, m)| m);

            let app_slug = slug
                .clone()
                .or_else(|| manifest.as_ref().map(|m| m.app.slug.clone()))
                .ok_or("missing app slug: pass --slug <slug> or add cercis.cirru / cercis.toml")?;

            // Query server global COS/CDN status upfront so `:frontend-cmd` automatically receives
            // `VITE_BASE_URL` / `CERCIS_CDN_BASE_URL` (`https://<cdn>/cercis/<slug>/`) during build!
            let cdn_ctx = if !*no_cdn {
                fetch_app_cdn_context(&auth, &app_slug, cdn_scope.as_deref()).await
            } else {
                None
            };

            if !*skip_test
                && let Some(m) = &manifest
                && let Some(cmd) = &m.test.local_cmd
            {
                run_local_shell_cmd(dir, "test", cmd, &[], format == OutputFormat::Json)?;
            }

            if !*skip_build && let Some(m) = &manifest {
                if let Some(cmd) = &m.build.frontend_cmd {
                    let mut fe_envs: Vec<(&str, &str)> = Vec::new();
                    let inherited_vite = std::env::var("VITE_BASE_URL").ok();
                    if let Some(ctx) = &cdn_ctx {
                        if inherited_vite.as_deref().is_none_or(str::is_empty) {
                            fe_envs.push(("VITE_BASE_URL", ctx.app_cdn_base_url.as_str()));
                        }
                        fe_envs.push(("CERCIS_CDN_BASE_URL", ctx.app_cdn_base_url.as_str()));
                        if format != OutputFormat::Json {
                            eprintln!(
                                "cdn-build: VITE_BASE_URL={}",
                                inherited_vite
                                    .as_deref()
                                    .filter(|s| !s.is_empty())
                                    .unwrap_or(&ctx.app_cdn_base_url)
                            );
                        }
                    }
                    run_local_shell_cmd(dir, "build", cmd, &fe_envs, format == OutputFormat::Json)?;
                }
                if let Some(cmd) = &m.build.wasm_cmd {
                    run_local_shell_cmd(dir, "build", cmd, &[], format == OutputFormat::Json)?;
                }
            }

            if *create_if_missing {
                let check = auth
                    .api_json(
                        reqwest::Method::GET,
                        &format!("/api/v1/apps/{app_slug}"),
                        None,
                    )
                    .await;
                if check.is_err() {
                    let api_prefix = manifest
                        .as_ref()
                        .map(|m| m.app.api_prefix.clone())
                        .unwrap_or_else(|| "/api/".into());
                    let app_name = manifest
                        .as_ref()
                        .and_then(|m| m.app.name.clone())
                        .unwrap_or_else(|| app_slug.clone());
                    let auth_cfg = manifest
                        .as_ref()
                        .map(|m| m.auth.clone())
                        .unwrap_or_default();
                    let _ = auth
                        .api_json(
                            reqwest::Method::POST,
                            "/api/v1/apps",
                            Some(serde_json::json!({
                                "slug": app_slug,
                                "name": app_name,
                                "api_prefix": api_prefix,
                                "auth_mode": auth_cfg.mode,
                                "auth_allow_signup": auth_cfg.allow_signup,
                                "auth_protect_api": auth_cfg.protect_api,
                            })),
                        )
                        .await?;
                }
            }

            let resolved_fe = frontend_dir.clone().or_else(|| {
                manifest
                    .as_ref()
                    .and_then(|m| m.build.frontend_dir.as_ref())
                    .map(|p| dir.join(p))
            });
            let resolved_wasm = wasm_file.clone().or_else(|| {
                manifest
                    .as_ref()
                    .and_then(|m| m.build.wasm_file.as_ref())
                    .map(|p| dir.join(p))
            });
            let resolved_mig_dir = migrations_dir.clone().or_else(|| {
                manifest
                    .as_ref()
                    .and_then(|m| m.build.migrations_dir.as_ref())
                    .map(|p| dir.join(p))
            });
            let resolved_mig = migration_file.clone().or_else(|| {
                manifest
                    .as_ref()
                    .and_then(|m| m.build.migration_file.as_ref())
                    .map(|p| dir.join(p))
            });

            let (frontend_b64, cdn_assets) = match resolved_fe {
                Some(fe_path) if fe_path.is_dir() => {
                    prepare_frontend_for_deploy(
                        &auth,
                        &app_slug,
                        &fe_path,
                        cdn_ctx.as_ref(),
                        cdn_scope.as_deref(),
                        *allow_local_html_paths,
                        format == OutputFormat::Json,
                    )
                    .await?
                }
                Some(fe_path) if frontend_dir.is_some() => {
                    return Err(format!(
                        "frontend directory '{}' does not exist",
                        fe_path.display()
                    ));
                }
                _ => (None, BTreeMap::new()),
            };

            let wasm_b64 = match resolved_wasm {
                Some(w_path) if w_path.is_file() => {
                    let bytes = fs::read(&w_path)
                        .map_err(|e| format!("read '{}': {e}", w_path.display()))?;
                    Some(BASE64_STD.encode(bytes))
                }
                Some(w_path) if wasm_file.is_some() => {
                    return Err(format!("WASM file '{}' does not exist", w_path.display()));
                }
                _ => None,
            };

            let ordered_migrations = match resolved_mig_dir {
                Some(m_dir) if m_dir.is_dir() => collect_ordered_migrations(&m_dir)?,
                Some(m_dir) if migrations_dir.is_some() => {
                    return Err(format!(
                        "migrations directory '{}' does not exist",
                        m_dir.display()
                    ));
                }
                _ => Vec::new(),
            };

            let migration_source = if ordered_migrations.is_empty() {
                match resolved_mig {
                    Some(m_path) if m_path.is_file() => Some(
                        fs::read_to_string(&m_path)
                            .map_err(|e| format!("read '{}': {e}", m_path.display()))?,
                    ),
                    Some(m_path) if migration_file.is_some() => {
                        return Err(format!(
                            "migration file '{}' does not exist",
                            m_path.display()
                        ));
                    }
                    _ => None,
                }
            } else {
                None
            };

            let mut deploy_body = serde_json::json!({
                "summary": summary,
                "frontend_tar_gz_b64": frontend_b64,
                "cdn_assets": cdn_assets,
                "wasm_b64": wasm_b64,
                "migration_source": migration_source,
                "migrations": ordered_migrations,
                "promote": promote,
                "allow_destructive": allow_destructive,
                "ttl_hours": ttl_hours,
            });
            if let Some(m) = &manifest
                && !m.schedules.is_empty()
                && let Some(obj) = deploy_body.as_object_mut()
            {
                obj.insert(
                    "schedules".into(),
                    serde_json::to_value(&m.schedules).unwrap_or_default(),
                );
            }

            let mut res = auth
                .api_json(
                    reqwest::Method::POST,
                    &format!("/api/v1/apps/{app_slug}/revisions"),
                    Some(deploy_body),
                )
                .await?;

            let rev_seq = res
                .pointer("/revision/seq")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0);
            let preview_url = res
                .pointer("/revision/preview_url")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("-")
                .to_owned();
            let clone_mode = res
                .pointer("/revision/clone_mode")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("-")
                .to_owned();
            let promoted = res["promoted"].as_bool().unwrap_or(false);

            let mut verify_line = String::new();
            if *verify && rev_seq > 0 {
                let (v_report, v_summary) = run_verify_flow(
                    &auth,
                    &app_slug,
                    dir,
                    Some(rev_seq),
                    None,
                    None,
                    None,
                    None,
                    false,
                    false,
                    format == OutputFormat::Json,
                )
                .await?;
                if let Some(obj) = res.as_object_mut() {
                    obj.insert("verification".into(), v_report);
                }
                verify_line = format!("\n  verify:     {v_summary}");
            }

            let human_msg = if promoted {
                let active_url = res["active_url"].as_str().unwrap_or(&preview_url);
                format!(
                    "deployed & promoted {app_slug} r{rev_seq}\n  production: {active_url}\n  preview:    {preview_url} (db clone: {clone_mode}){verify_line}"
                )
            } else if *verify {
                format!(
                    "deployed & verified snapshot {app_slug} r{rev_seq}\n  preview:    {preview_url} (db clone: {clone_mode}){verify_line}\n  next:       cercis promote {app_slug} {rev_seq}"
                )
            } else {
                format!(
                    "deployed snapshot {app_slug} r{rev_seq}\n  preview:    {preview_url} (db clone: {clone_mode})\n  next:       cercis verify {app_slug} --revision {rev_seq} && cercis promote {app_slug} {rev_seq}"
                )
            };
            print_output(format, &res, &human_msg);
        }

        Commands::Rev { command } => {
            let auth = ResolvedAuth::from_cli(&cli, &creds_path, true)?;
            match command {
                RevCommand::List { slug } => {
                    let res = auth
                        .api_json(
                            reqwest::Method::GET,
                            &format!("/api/v1/apps/{slug}/revisions"),
                            None,
                        )
                        .await?;
                    let mut lines = Vec::new();
                    if let Some(revs) = res["revisions"].as_array() {
                        for r in revs {
                            let seq = r["seq"].as_u64().unwrap_or(0);
                            let st = r["status"].as_str().unwrap_or("-");
                            let mode = r["clone_mode"].as_str().unwrap_or("-");
                            let url = r["preview_url"].as_str().unwrap_or("-");
                            let sum = r["summary"].as_str().unwrap_or("");
                            lines.push(format!(
                                "r{seq:<4} status={st:<9} cow={mode:<8} {url}  \"{sum}\""
                            ));
                        }
                    }
                    print_output(
                        format,
                        &res,
                        &if lines.is_empty() {
                            "no revisions".into()
                        } else {
                            lines.join("\n")
                        },
                    );
                }
                RevCommand::Info { slug, seq } => {
                    let res = auth
                        .api_json(
                            reqwest::Method::GET,
                            &format!("/api/v1/apps/{slug}/revisions/{seq}"),
                            None,
                        )
                        .await?;
                    print_output(
                        format,
                        &res,
                        &serde_json::to_string_pretty(&res).unwrap_or_default(),
                    );
                }
                RevCommand::Pin { slug, seq, unpin } => {
                    let res = auth
                        .api_json(
                            reqwest::Method::POST,
                            &format!("/api/v1/apps/{slug}/revisions/{seq}/pin"),
                            Some(serde_json::json!({ "pinned": !*unpin })),
                        )
                        .await?;
                    print_output(
                        format,
                        &res,
                        &format!(
                            "{} {slug} r{seq}",
                            if *unpin { "unpinned" } else { "pinned" }
                        ),
                    );
                }
                RevCommand::Delete { slug, seq } => {
                    let res = auth
                        .api_json(
                            reqwest::Method::DELETE,
                            &format!("/api/v1/apps/{slug}/revisions/{seq}"),
                            None,
                        )
                        .await?;
                    print_output(
                        format,
                        &res,
                        &format!("deleted preview revision {slug} r{seq} and reclaimed CoW DB"),
                    );
                }
                RevCommand::Prune { slug, keep } => {
                    let res = auth
                        .api_json(
                            reqwest::Method::POST,
                            &format!("/api/v1/apps/{slug}/revisions/prune"),
                            Some(serde_json::json!({ "keep": keep })),
                        )
                        .await?;
                    let cnt = res["pruned_count"].as_u64().unwrap_or(0);
                    print_output(
                        format,
                        &res,
                        &format!("pruned {cnt} old unpinned revision(s) on '{slug}' (keep={keep})"),
                    );
                }
            }
        }

        Commands::Promote {
            slug,
            revision,
            comment,
            skip_verify,
            allow_destructive,
        } => {
            let auth = ResolvedAuth::from_cli(&cli, &creds_path, true)?;
            let res = auth
                .api_json(
                    reqwest::Method::POST,
                    &format!("/api/v1/apps/{slug}/promote"),
                    Some(serde_json::json!({
                        "revision_seq": revision,
                        "comment": comment,
                        "skip_verify": skip_verify,
                        "allow_destructive": allow_destructive,
                    })),
                )
                .await?;
            if res["approval_required"].as_bool() == Some(true) {
                let id = res
                    .pointer("/approval/id")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0);
                print_output(
                    format,
                    &res,
                    &format!("created approval request #{id} for {slug} r{revision}"),
                );
            } else {
                let url = res["active_url"].as_str().unwrap_or("-");
                print_output(
                    format,
                    &res,
                    &format!("promoted {slug} r{revision} -> {url}"),
                );
            }
        }

        Commands::Rollback { slug } => {
            let auth = ResolvedAuth::from_cli(&cli, &creds_path, true)?;
            let res = auth
                .api_json(
                    reqwest::Method::POST,
                    &format!("/api/v1/apps/{slug}/rollback"),
                    Some(serde_json::json!({})),
                )
                .await?;
            let seq = res
                .pointer("/revision/seq")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0);
            print_output(
                format,
                &res,
                &format!("rolled back '{slug}' to active revision r{seq}"),
            );
        }

        Commands::Verify {
            slug,
            dir,
            revision,
            path,
            expect_status,
            smoke_cmd,
            scenarios_dir,
            skip_scenarios,
            allow_prod_mutations,
        } => {
            let auth = ResolvedAuth::from_cli(&cli, &creds_path, true)?;
            let (report, summary) = run_verify_flow(
                &auth,
                slug,
                dir,
                *revision,
                path.as_deref(),
                *expect_status,
                smoke_cmd.as_deref(),
                scenarios_dir.as_deref(),
                *skip_scenarios,
                *allow_prod_mutations,
                format == OutputFormat::Json,
            )
            .await?;
            print_output(format, &report, &summary);
        }

        Commands::Logs {
            slug,
            revision,
            request_id,
            limit,
        } => {
            let auth = ResolvedAuth::from_cli(&cli, &creds_path, true)?;
            let mut url = format!("/api/v1/apps/{slug}/logs?limit={limit}");
            if let Some(seq) = revision {
                url.push_str(&format!("&revision={seq}"));
            }
            if let Some(rid) = request_id {
                url.push_str(&format!("&request_id={rid}"));
            }
            let res = auth.api_json(reqwest::Method::GET, &url, None).await?;
            let mut lines = Vec::new();
            if let Some(entries) = res["logs"].as_array() {
                for e in entries {
                    let rev = e["revision_seq"].as_u64().unwrap_or(0);
                    let rid = e["request_id"].as_str().unwrap_or("-");
                    let m = e["method"].as_str().unwrap_or("-");
                    let p = e["path"].as_str().unwrap_or("-");
                    let s = e["status"].as_u64().unwrap_or(0);
                    let d = e["duration_ms"].as_u64().unwrap_or(0);
                    let err = e["stderr"].as_str().unwrap_or("").trim();
                    if err.is_empty() {
                        lines.push(format!("[r{rev} {rid}] {m} {p} -> {s} ({d}ms)"));
                    } else {
                        lines.push(format!(
                            "[r{rev} {rid}] {m} {p} -> {s} ({d}ms)\n  stderr: {err}"
                        ));
                    }
                }
            }
            print_output(
                format,
                &res,
                &if lines.is_empty() {
                    "no runtime logs".into()
                } else {
                    lines.join("\n")
                },
            );
        }

        Commands::Errors {
            slug,
            request_id,
            limit,
        } => {
            let auth = ResolvedAuth::from_cli(&cli, &creds_path, true)?;
            let mut url = match slug {
                Some(s) => format!("/api/v1/apps/{s}/errors?limit={limit}"),
                None => format!("/api/v1/errors?limit={limit}"),
            };
            if let Some(rid) = request_id {
                url.push_str(&format!("&request_id={rid}"));
            }
            let res = auth.api_json(reqwest::Method::GET, &url, None).await?;
            let mut lines = Vec::new();
            if let Some(entries) = res["errors"].as_array() {
                for e in entries {
                    let app_s = e["app_slug"].as_str().unwrap_or("-");
                    let rev = e["revision_seq"].as_u64().unwrap_or(0);
                    let rid = e["request_id"].as_str().unwrap_or("-");
                    let src = e["source"].as_str().unwrap_or("-");
                    let m = e["method"].as_str().unwrap_or("-");
                    let p = e["path"].as_str().unwrap_or("-");
                    let st = e["status"].as_u64().unwrap_or(0);
                    let msg = e["message"].as_str().unwrap_or("").trim();
                    lines.push(format!(
                        "[{app_s} r{rev} {rid}] ({src}) {m} {p} -> {st}\n  {msg}"
                    ));
                }
            }
            print_output(
                format,
                &res,
                &if lines.is_empty() {
                    "no recent errors".into()
                } else {
                    lines.join("\n")
                },
            );
        }

        Commands::Doctor { slug, revision } => {
            let auth = ResolvedAuth::from_cli(&cli, &creds_path, true)?;
            let (report, summary) = run_app_doctor(&auth, slug, *revision).await?;
            print_output(format, &report, &summary);
        }

        Commands::Trace {
            slug,
            path,
            method,
            revision,
            data,
            headers,
            app_token,
        } => {
            let auth = ResolvedAuth::from_cli(&cli, &creds_path, true)?;
            let (report, summary) = run_app_trace(
                &auth,
                slug,
                path,
                method,
                *revision,
                data.as_deref(),
                headers,
                app_token.as_deref(),
            )
            .await?;
            print_output(format, &report, &summary);
        }

        Commands::Docs {
            contract,
            unid,
            auth,
            cdn,
        } => {
            let text = render_embedded_docs(*contract, *unid, *auth, *cdn);
            print_output(
                format,
                &serde_json::json!({ "ok": true, "docs": text }),
                &text,
            );
        }

        Commands::Auth { command } => {
            let auth = ResolvedAuth::from_cli(&cli, &creds_path, true)?;
            match command {
                AppAuthAdminCommand::Users { slug, revision } => {
                    let url = match revision {
                        Some(seq) => format!("/api/v1/apps/{slug}/auth-users?revision={seq}"),
                        None => format!("/api/v1/apps/{slug}/auth-users"),
                    };
                    let res = auth.api_json(reqwest::Method::GET, &url, None).await?;
                    let mut lines = Vec::new();
                    if let Some(users) = res["users"].as_array() {
                        for u in users {
                            let id = u["id"].as_str().unwrap_or("-");
                            let uname = u["username"].as_str().unwrap_or("-");
                            let role = u["role"].as_str().unwrap_or("-");
                            let email = u["email"].as_str().unwrap_or("");
                            lines.push(format!("{uname:<20} role={role:<8} id={id}  {email}"));
                        }
                    }
                    print_output(
                        format,
                        &res,
                        &if lines.is_empty() {
                            "no registered app users".into()
                        } else {
                            lines.join("\n")
                        },
                    );
                }
                AppAuthAdminCommand::CreateUser {
                    slug,
                    username,
                    password,
                    email,
                    role,
                    revision,
                } => {
                    let res = auth
                        .api_json(
                            reqwest::Method::POST,
                            &format!("/api/v1/apps/{slug}/auth-users"),
                            Some(serde_json::json!({
                                "username": username,
                                "password": password,
                                "email": email,
                                "role": role,
                                "revision": revision,
                            })),
                        )
                        .await?;
                    print_output(
                        format,
                        &res,
                        &format!("created app user '{username}' (role={role}) on '{slug}'"),
                    );
                }
                AppAuthAdminCommand::ResetPassword {
                    slug,
                    username,
                    password,
                    revision,
                } => {
                    let res = auth
                        .api_json(
                            reqwest::Method::PATCH,
                            &format!("/api/v1/apps/{slug}/auth-users/{username}"),
                            Some(serde_json::json!({
                                "password": password,
                                "revision": revision,
                            })),
                        )
                        .await?;
                    print_output(
                        format,
                        &res,
                        &format!("reset password for app user '{username}' on '{slug}'"),
                    );
                }
                AppAuthAdminCommand::SetRole {
                    slug,
                    username,
                    role,
                    revision,
                } => {
                    let res = auth
                        .api_json(
                            reqwest::Method::PATCH,
                            &format!("/api/v1/apps/{slug}/auth-users/{username}"),
                            Some(serde_json::json!({
                                "role": role,
                                "revision": revision,
                            })),
                        )
                        .await?;
                    print_output(
                        format,
                        &res,
                        &format!("updated app user '{username}' role -> '{role}' on '{slug}'"),
                    );
                }
                AppAuthAdminCommand::DeleteUser {
                    slug,
                    username,
                    revision,
                } => {
                    let url = match revision {
                        Some(seq) => {
                            format!("/api/v1/apps/{slug}/auth-users/{username}?revision={seq}")
                        }
                        None => format!("/api/v1/apps/{slug}/auth-users/{username}"),
                    };
                    let res = auth.api_json(reqwest::Method::DELETE, &url, None).await?;
                    print_output(
                        format,
                        &res,
                        &format!("deleted app user '{username}' on '{slug}'"),
                    );
                }
            }
        }

        Commands::Db { command } => {
            let auth = ResolvedAuth::from_cli(&cli, &creds_path, true)?;
            match command {
                DbCommand::Tables { slug, revision } => {
                    let url = match revision {
                        Some(seq) => format!("/api/v1/apps/{slug}/db/tables?revision={seq}"),
                        None => format!("/api/v1/apps/{slug}/db/tables"),
                    };
                    let res = auth.api_json(reqwest::Method::GET, &url, None).await?;
                    let db_name = res["db_name"].as_str().unwrap_or("-");
                    let mut lines = vec![format!("database: {db_name}")];
                    if let Some(tables) = res["tables"].as_array() {
                        if tables.is_empty() {
                            lines.push("  (no user tables)".into());
                        }
                        for t in tables {
                            let name = t["name"].as_str().unwrap_or("-");
                            let rows = t["rows"].as_u64().unwrap_or(0);
                            lines.push(format!("  {name:<28} {rows} row(s)"));
                        }
                    }
                    print_output(format, &res, &lines.join("\n"));
                }
                DbCommand::Query {
                    slug,
                    query,
                    revision,
                    write,
                } => {
                    let res = auth
                        .api_json(
                            reqwest::Method::POST,
                            &format!("/api/v1/apps/{slug}/db/query"),
                            Some(serde_json::json!({
                                "query": query,
                                "revision": revision,
                                "allow_write": write,
                            })),
                        )
                        .await?;
                    let pretty = serde_json::to_string_pretty(&res["result"]).unwrap_or_default();
                    print_output(format, &res, &pretty);
                }
                DbCommand::Users { slug, revision } => {
                    let url = match revision {
                        Some(seq) => format!("/api/v1/apps/{slug}/auth-users?revision={seq}"),
                        None => format!("/api/v1/apps/{slug}/auth-users"),
                    };
                    let res = auth.api_json(reqwest::Method::GET, &url, None).await?;
                    let mut lines = Vec::new();
                    if let Some(users) = res["users"].as_array() {
                        for u in users {
                            let id = u["id"].as_str().unwrap_or("-");
                            let uname = u["username"].as_str().unwrap_or("-");
                            let role = u["role"].as_str().unwrap_or("-");
                            let email = u["email"].as_str().unwrap_or("");
                            lines.push(format!("{uname:<20} role={role:<8} id={id}  {email}"));
                        }
                    }
                    print_output(
                        format,
                        &res,
                        &if lines.is_empty() {
                            "no registered app users".into()
                        } else {
                            lines.join("\n")
                        },
                    );
                }
                DbCommand::Snapshots { slug } => {
                    let res = auth
                        .api_json(
                            reqwest::Method::GET,
                            &format!("/api/v1/apps/{slug}/db/snapshots"),
                            None,
                        )
                        .await?;
                    let mut lines = vec![format!(
                        "active prod db: {}",
                        res["prod_db_name"].as_str().unwrap_or("-")
                    )];
                    if let Some(snaps) = res["snapshots"].as_array() {
                        if snaps.is_empty() {
                            lines.push("  (no snapshots yet)".into());
                        }
                        for s in snaps {
                            let name = s["name"].as_str().unwrap_or("-");
                            let kind = s["kind"].as_str().unwrap_or("-");
                            let bytes = s["bytes"].as_u64().unwrap_or(0);
                            lines.push(format!("  {name:<42} kind={kind:<12} bytes={bytes}"));
                        }
                    }
                    print_output(format, &res, &lines.join("\n"));
                }
                DbCommand::SnapshotCreate { slug, label } => {
                    let res = auth
                        .api_json(
                            reqwest::Method::POST,
                            &format!("/api/v1/apps/{slug}/db/snapshots"),
                            Some(serde_json::json!({ "label": label })),
                        )
                        .await?;
                    let name = res["snapshot_name"].as_str().unwrap_or("-");
                    let mode = res["clone_mode"].as_str().unwrap_or("-");
                    print_output(
                        format,
                        &res,
                        &format!("created CoW snapshot '{name}' (mode={mode})"),
                    );
                }
                DbCommand::Restore {
                    slug,
                    snapshot_name,
                } => {
                    let res = auth
                        .api_json(
                            reqwest::Method::POST,
                            &format!("/api/v1/apps/{slug}/db/restore"),
                            Some(serde_json::json!({ "snapshot_name": snapshot_name })),
                        )
                        .await?;
                    let active = res["active_prod_db"].as_str().unwrap_or("-");
                    let safety = res["safety_backup_snapshot"].as_str().unwrap_or("-");
                    print_output(
                        format,
                        &res,
                        &format!(
                            "restored '{slug}' prod DB from '{snapshot_name}' -> active={active}\n  safety backup: {safety}"
                        ),
                    );
                }
                DbCommand::Export {
                    slug,
                    table,
                    revision,
                } => {
                    let query = format!("from {table}");
                    let res = auth
                        .api_json(
                            reqwest::Method::POST,
                            &format!("/api/v1/apps/{slug}/db/query"),
                            Some(serde_json::json!({
                                "query": query,
                                "revision": revision,
                                "allow_write": false,
                            })),
                        )
                        .await?;
                    let rows = res
                        .pointer("/result/rows")
                        .cloned()
                        .unwrap_or(serde_json::json!([]));
                    let pretty = serde_json::to_string_pretty(&rows).unwrap_or_default();
                    print_output(
                        format,
                        &serde_json::json!({
                            "ok": true,
                            "slug": slug,
                            "table": table,
                            "revision": revision,
                            "rows": rows,
                        }),
                        &pretty,
                    );
                }
            }
        }

        Commands::Cdn { command } => match command {
            CdnCommand::Status { slug } => {
                let auth = ResolvedAuth::from_cli(&cli, &creds_path, true)?;
                let url = match slug {
                    Some(s) => format!("/api/v1/cdn/status?slug={s}"),
                    None => "/api/v1/cdn/status".to_owned(),
                };
                let res = auth.api_json(reqwest::Method::GET, &url, None).await?;
                let ready = res["ready"].as_bool().unwrap_or(false);
                let bucket = res["bucket"].as_str().unwrap_or("-");
                let region = res["region"].as_str().unwrap_or("-");
                let prefix = res["prefix"].as_str().unwrap_or("-");
                let sub = res["subaccount"].as_str().unwrap_or("-");
                let cdn_base = res["cdn_base_url"].as_str().unwrap_or("-");
                let mut summary = format!(
                    "ready:       {ready}\nbucket:      {bucket} ({region})\nprefix:      {prefix}\nsubaccount:  {sub}\ncdn_base:    {cdn_base}"
                );
                if let Some(app_url) = res["app_cdn_base_url"].as_str() {
                    summary.push_str(&format!("\napp_cdn_url: {app_url}"));
                }
                print_output(format, &res, &summary);
            }
            CdnCommand::Guide { slug, dir, scope } => {
                let auth = ResolvedAuth::from_cli(&cli, &creds_path, true)?;
                let manifest = CercisManifest::load_from_dir(dir)
                    .map_err(|e| e.to_string())?
                    .map(|(_, m)| m);
                let app_slug = slug
                    .clone()
                    .or_else(|| manifest.as_ref().map(|m| m.app.slug.clone()))
                    .ok_or("missing app slug: pass `cercis cdn guide <slug>` or run in a directory with cercis.cirru")?;
                let mut q = format!("/api/v1/cdn/status?slug={app_slug}");
                if let Some(sc) = scope {
                    q.push_str(&format!("&scope={sc}"));
                }
                let res = auth.api_json(reqwest::Method::GET, &q, None).await?;
                let app_cdn_url = res["app_cdn_base_url"]
                    .as_str()
                    .unwrap_or("https://cos-sh.tiye.me/cercis/")
                    .to_owned();
                let guide_text = format_cdn_build_guidance(&app_slug, &app_cdn_url);
                let json_out = serde_json::json!({
                    "ok": true,
                    "ready": res["ready"],
                    "slug": app_slug,
                    "bucket": res["bucket"],
                    "app_prefix": res["app_prefix"],
                    "app_cdn_base_url": app_cdn_url,
                    "vite_base_url_env": format!("VITE_BASE_URL={app_cdn_url}"),
                    "guidance": guide_text,
                });
                print_output(format, &json_out, &guide_text);
            }
            CdnCommand::Check {
                slug,
                dir,
                frontend_dir,
                scope,
                allow_local_html_paths,
            } => {
                let auth = ResolvedAuth::from_cli(&cli, &creds_path, true)?;
                let manifest = CercisManifest::load_from_dir(dir)
                    .map_err(|e| e.to_string())?
                    .map(|(_, m)| m);
                let app_slug = slug
                    .clone()
                    .or_else(|| manifest.as_ref().map(|m| m.app.slug.clone()))
                    .ok_or("missing app slug: pass `cercis cdn check <slug>` or run in a directory with cercis.cirru")?;
                let fe_dir = frontend_dir
                    .clone()
                    .or_else(|| {
                        manifest
                            .as_ref()
                            .and_then(|m| m.build.frontend_dir.as_ref())
                            .map(|p| dir.join(p))
                    })
                    .unwrap_or_else(|| dir.join("dist"));
                if !fe_dir.is_dir() {
                    return Err(format!(
                        "frontend build directory '{}' does not exist (build your frontend first)",
                        fe_dir.display()
                    ));
                }
                let mut q = format!("/api/v1/cdn/status?slug={app_slug}");
                if let Some(sc) = scope {
                    q.push_str(&format!("&scope={sc}"));
                }
                let st = auth.api_json(reqwest::Method::GET, &q, None).await?;
                let expected_base = st["app_cdn_base_url"].as_str().unwrap_or("").to_owned();
                let cdn_origin = st["cdn_base_url"].as_str().unwrap_or("").to_owned();
                let upload_origin = st["upload_origin"].as_str().map(str::to_owned);
                let prefix = st["prefix"].as_str().unwrap_or("cercis/");

                let all_files = collect_local_asset_files(&fe_dir)?;
                let report = check_local_files_html_cdn(
                    &all_files,
                    &app_slug,
                    &expected_base,
                    &cdn_origin,
                    upload_origin.as_deref(),
                    prefix,
                    *allow_local_html_paths,
                )?;
                if !report.ok {
                    return Err(format_html_check_failure(&report));
                }
                let mut lines = vec![format!(
                    "✓ CDN HTML path check passed for '{app_slug}' ({} HTML file(s), {} verified CDN asset reference(s))",
                    report.html_files_checked,
                    report.verified_cdn_refs.len()
                )];
                lines.push(format!("  app_cdn_url: {}", report.expected_cdn_base_url));
                if !report.unhashed_cdn_assets.is_empty() && scope.is_none() {
                    lines.push(format!(
                        "  tip: unhashed filename(s) {:?} detected under shared /cercis/{app_slug}/; prefer Vite content-hashed output or pass --scope <tag>",
                        report.unhashed_cdn_assets
                    ));
                }
                let val = serde_json::to_value(&report).unwrap_or_default();
                print_output(format, &val, &lines.join("\n"));
            }
            CdnCommand::Presign {
                slug,
                path,
                scope,
                ttl_secs,
                force,
            } => {
                let auth = ResolvedAuth::from_cli(&cli, &creds_path, true)?;
                let files = collect_local_asset_files(path)?;
                if files.is_empty() {
                    return Err(format!("no files found in '{}'", path.display()));
                }
                let req_files: Vec<_> = files
                    .iter()
                    .map(|f| {
                        serde_json::json!({
                            "path": f.rel_path,
                            "size": f.bytes.len(),
                            "sha256": f.sha256,
                            "content_type": f.content_type,
                            "cache_control": f.cache_control,
                        })
                    })
                    .collect();
                let res = auth
                    .api_json(
                        reqwest::Method::POST,
                        &format!("/api/v1/apps/{slug}/cdn/presign"),
                        Some(serde_json::json!({
                            "scope": scope,
                            "ttl_secs": ttl_secs,
                            "force": force,
                            "files": req_files,
                        })),
                    )
                    .await?;
                let mut lines = Vec::new();
                if let Some(app_url) = res["app_cdn_base_url"].as_str() {
                    lines.push(format!("app_cdn_url: {app_url}"));
                }
                if let Some(items) = res["items"].as_array() {
                    for it in items {
                        let p = it["path"].as_str().unwrap_or("-");
                        let cdn_url = it["cdn_url"].as_str().unwrap_or("-");
                        let up_url = it["upload_url"].as_str().unwrap_or("-");
                        lines.push(format!(
                            "{p}\n  cdn_url:    {cdn_url}\n  upload_url: {up_url}"
                        ));
                    }
                }
                print_output(format, &res, &lines.join("\n"));
            }
            CdnCommand::Put {
                upload_url,
                file,
                content_type,
                cache_control,
            } => {
                if !file.is_file() {
                    return Err(format!("file '{}' does not exist", file.display()));
                }
                let bytes =
                    fs::read(file).map_err(|e| format!("read '{}': {e}", file.display()))?;
                let ctype = content_type
                    .clone()
                    .unwrap_or_else(|| guess_cli_content_type(file).to_owned());
                let cctrl = cache_control.clone().unwrap_or_else(|| {
                    if file.extension().and_then(|s| s.to_str()) == Some("html") {
                        "no-cache".to_owned()
                    } else {
                        "public, max-age=31536000, immutable".to_owned()
                    }
                });
                let status =
                    put_bytes_to_presigned_url(upload_url, bytes.clone(), &ctype, &cctrl).await?;
                let out = serde_json::json!({
                    "ok": true,
                    "status": status,
                    "bytes": bytes.len(),
                    "content_type": ctype,
                    "cache_control": cctrl,
                    "upload_url": upload_url,
                });
                print_output(
                    format,
                    &out,
                    &format!(
                        "uploaded {} ({} bytes, HTTP {status})",
                        file.display(),
                        bytes.len()
                    ),
                );
            }
            CdnCommand::Push {
                slug,
                path,
                scope,
                ttl_secs,
                force,
                skip_html_check,
                allow_local_html_paths,
            } => {
                let auth = ResolvedAuth::from_cli(&cli, &creds_path, true)?;
                let all_files = collect_local_asset_files(path)?;
                if all_files.is_empty() {
                    return Err(format!("no files found in '{}'", path.display()));
                }
                let has_html = all_files.iter().any(|f| f.rel_path.ends_with(".html"));
                let static_files: Vec<_> = if has_html {
                    if !*skip_html_check
                        && let Some(ctx) =
                            fetch_app_cdn_context(&auth, slug, scope.as_deref()).await
                    {
                        let report = check_local_files_html_cdn(
                            &all_files,
                            slug,
                            &ctx.app_cdn_base_url,
                            &ctx.cdn_origin,
                            ctx.upload_origin.as_deref(),
                            &ctx.prefix,
                            *allow_local_html_paths,
                        )?;
                        if !report.ok {
                            return Err(format_html_check_failure(&report));
                        }
                    }
                    all_files
                        .into_iter()
                        .filter(|f| !f.rel_path.ends_with(".html"))
                        .collect()
                } else {
                    all_files
                };
                if static_files.is_empty() {
                    return Err("no non-HTML static assets to push (HTML entry files are served directly by Cercis app domain)".into());
                }
                let pushed = presign_and_upload_files(
                    &auth,
                    slug,
                    scope.as_deref(),
                    &static_files,
                    *ttl_secs,
                    *force,
                )
                .await?;
                let mut lines = vec![format!(
                    "pushed {} static file(s) ({} uploaded, {} cached) -> {}",
                    static_files.len(),
                    pushed.uploaded_count,
                    pushed.cached_count,
                    pushed.app_cdn_base_url
                )];
                for item in &pushed.items {
                    if let Some(cdn_url) = item["cdn_url"].as_str() {
                        let p = item["path"].as_str().unwrap_or("-");
                        lines.push(format!("  {p:<32} -> {cdn_url}"));
                    }
                }
                print_output(format, &pushed.raw_response, &lines.join("\n"));
            }
        },

        Commands::Approvals { command } => {
            let auth = ResolvedAuth::from_cli(&cli, &creds_path, true)?;
            match command {
                ApprovalCommand::List => {
                    let res = auth
                        .api_json(reqwest::Method::GET, "/api/v1/approvals", None)
                        .await?;
                    print_output(
                        format,
                        &res,
                        &serde_json::to_string_pretty(&res).unwrap_or_default(),
                    );
                }
                ApprovalCommand::Approve { id, comment } => {
                    let res = auth
                        .api_json(
                            reqwest::Method::POST,
                            &format!("/api/v1/approvals/{id}/decide"),
                            Some(serde_json::json!({ "approve": true, "comment": comment })),
                        )
                        .await?;
                    print_output(format, &res, &format!("approved request #{id}"));
                }
                ApprovalCommand::Reject { id, comment } => {
                    let res = auth
                        .api_json(
                            reqwest::Method::POST,
                            &format!("/api/v1/approvals/{id}/decide"),
                            Some(serde_json::json!({ "approve": false, "comment": comment })),
                        )
                        .await?;
                    print_output(format, &res, &format!("rejected request #{id}"));
                }
            }
        }

        Commands::Open {
            slug,
            revision,
            dir,
            no_browser,
        } => {
            let auth = ResolvedAuth::from_cli(&cli, &creds_path, false)?;
            let effective_slug = slug.clone().or_else(|| {
                CercisManifest::load_from_dir(dir)
                    .ok()
                    .flatten()
                    .map(|(_, m)| m.app.slug)
            });
            let (url, label) = if let Some(s) = &effective_slug {
                let health = auth
                    .api_json(reqwest::Method::GET, "/api/v1/health", None)
                    .await?;
                let base_domain = health["base_domain"].as_str().unwrap_or("apps.localhost");
                let scheme = if auth.server_url.starts_with("https://") {
                    "https"
                } else {
                    "http"
                };
                match revision {
                    Some(seq) => (
                        format!("{scheme}://rev{seq}--{s}.{base_domain}/"),
                        format!("{s} preview r{seq}"),
                    ),
                    None => (
                        format!("{scheme}://{s}.{base_domain}/"),
                        format!("{s} prod"),
                    ),
                }
            } else {
                (auth.server_url.clone(), "Cercis console".into())
            };
            if !*no_browser && format != OutputFormat::Json {
                try_open_browser(&url);
            }
            print_output(
                format,
                &serde_json::json!({
                    "ok": true,
                    "slug": effective_slug,
                    "revision": revision,
                    "url": url,
                    "opened": !*no_browser && format != OutputFormat::Json,
                }),
                &format!("open ({label}): {url}"),
            );
        }

        Commands::Completions { shell } => {
            let mut cmd = Cli::command();
            clap_complete::generate(*shell, &mut cmd, "cercis", &mut std::io::stdout());
        }

        Commands::Template { command } => match command {
            TemplateCommand::List => {
                let list = serde_json::json!({
                    "ok": true,
                    "latest_version": TEMPLATE_VERSION,
                    "templates": [
                        {
                            "name": "minimal",
                            "version": TEMPLATE_VERSION,
                            "description": "Manifest (`cercis.cirru`) + `AGENTS.md` in an existing project."
                        },
                        {
                            "name": "static-spa",
                            "version": TEMPLATE_VERSION,
                            "description": "Self-contained static SPA with `/_cercis/auth/ui`, QR handoff & error telemetry."
                        },
                        {
                            "name": "calcit-fullstack",
                            "version": TEMPLATE_VERSION,
                            "description": "Calcit Respo frontend + WASI 0.2 HTTP backend + UnionID migrations + `tests/*.cirru`."
                        }
                    ]
                });
                let human = format!(
                    "Cercis Templates (latest v{TEMPLATE_VERSION}):\n  minimal           Manifest (`cercis.cirru`) + `AGENTS.md`\n  static-spa        Static SPA + `/_cercis/auth/ui` + QR handoff + error telemetry\n  calcit-fullstack  Calcit Respo + WASI 0.2 HTTP + UnionID CoW migrations + `tests/*.cirru`"
                );
                print_output(format, &list, &human);
            }
            TemplateCommand::Status { dir } => {
                let (report, human) = inspect_template_status(dir)?;
                print_output(format, &report, &human);
            }
            TemplateCommand::Upgrade { dir, apply } => {
                let (report, human) = upgrade_template_dir(dir, *apply)?;
                print_output(format, &report, &human);
            }
        },

        Commands::Cron { command } => {
            let auth = ResolvedAuth::from_cli(&cli, &creds_path, true)?;
            match command {
                CronCommand::List { slug } => {
                    let res = auth
                        .api_json(
                            reqwest::Method::GET,
                            &format!("/api/v1/apps/{slug}/schedules"),
                            None,
                        )
                        .await?;
                    let mut lines = Vec::new();
                    if let Some(arr) = res["schedules"].as_array() {
                        for s in arr {
                            let name = s["name"].as_str().unwrap_or("-");
                            let secs = s["every_secs"].as_u64().unwrap_or(0);
                            let path = s["path"].as_str().unwrap_or("-");
                            let enabled = s["enabled"].as_bool().unwrap_or(true);
                            let last_st = s["last_status"]
                                .as_u64()
                                .map_or_else(|| "never".into(), |c| format!("HTTP {c}"));
                            lines.push(format!(
                                "{name:<20} every={secs}s enabled={enabled:<5} {path:<28} last={last_st}"
                            ));
                        }
                    }
                    print_output(
                        format,
                        &res,
                        &if lines.is_empty() {
                            "no schedules configured".into()
                        } else {
                            lines.join("\n")
                        },
                    );
                }
                CronCommand::Sync { slug, dir } => {
                    let (_, manifest) = CercisManifest::load_from_dir(dir)
                        .map_err(|e| e.to_string())?
                        .ok_or("no cercis.cirru or cercis.toml found in directory")?;
                    let app_slug = slug.clone().unwrap_or_else(|| manifest.app.slug.clone());
                    let res = auth
                        .api_json(
                            reqwest::Method::PUT,
                            &format!("/api/v1/apps/{app_slug}/schedules"),
                            Some(serde_json::json!({ "schedules": manifest.schedules })),
                        )
                        .await?;
                    let cnt = res["schedules"].as_array().map_or(0, Vec::len);
                    print_output(
                        format,
                        &res,
                        &format!("synced {cnt} schedule(s) on '{app_slug}'"),
                    );
                }
                CronCommand::Run {
                    slug,
                    name,
                    revision,
                } => {
                    let url = match revision {
                        Some(seq) => {
                            format!("/api/v1/apps/{slug}/schedules/{name}/run?revision={seq}")
                        }
                        None => format!("/api/v1/apps/{slug}/schedules/{name}/run"),
                    };
                    let res = auth.api_json(reqwest::Method::POST, &url, None).await?;
                    let st = res["status"].as_u64().unwrap_or(0);
                    let ms = res["duration_ms"].as_u64().unwrap_or(0);
                    let rid = res["request_id"].as_str().unwrap_or("-");
                    let rev = res["revision_seq"].as_u64().unwrap_or(0);
                    let body = res["body_preview"].as_str().unwrap_or("");
                    print_output(
                        format,
                        &res,
                        &format!(
                            "CRON {slug}/{name} (r{rev}) -> HTTP {st} ({ms}ms, req={rid})\n  body: {body}"
                        ),
                    );
                }
            }
        }

        Commands::Dev {
            dir,
            port,
            dev_user,
            dev_role,
            skip_frontend,
            skip_build,
            no_db,
            env_pairs,
        } => {
            dev_server::run_dev_server(dev_server::DevOptions {
                dir: dir.clone(),
                port: *port,
                dev_user: dev_user.clone(),
                dev_role: dev_role.clone(),
                skip_frontend: *skip_frontend,
                skip_build: *skip_build,
                no_db: *no_db,
                env_pairs: env_pairs.clone(),
            })
            .await?;
        }
    }
    Ok(())
}

fn build_template_manifest(slug: &str, template: InitTemplateArg) -> CercisManifest {
    match template {
        InitTemplateArg::StaticSpa => CercisManifest {
            app: ManifestAppSection {
                slug: slug.to_owned(),
                name: Some(slug.to_owned()),
                api_prefix: "/api/".into(),
            },
            build: ManifestBuildSection {
                frontend_cmd: None,
                frontend_dir: Some("dist".into()),
                wasm_cmd: None,
                wasm_file: None,
                migrations_dir: None,
                migration_file: None,
            },
            test: ManifestTestSection {
                local_cmd: None,
                health_path: Some("/".into()),
                expect_status: Some(200),
                smoke_cmd: None,
                scenarios_dir: Some("tests".into()),
            },
            auth: ManifestAuthSection {
                mode: AppAuthMode::CercisUsers,
                allow_signup: true,
                protect_api: AppApiProtect::Optional,
            },
            runtime: ManifestRuntimeSection::default(),
            schedules: Vec::new(),
        },
        InitTemplateArg::Minimal | InitTemplateArg::CalcitFullstack => CercisManifest {
            app: ManifestAppSection {
                slug: slug.to_owned(),
                name: Some(slug.to_owned()),
                api_prefix: "/api/".into(),
            },
            build: ManifestBuildSection {
                frontend_cmd: Some(
                    "calcit calcit.cirru --entry web js && npx vite build --base=${VITE_BASE_URL:-/}".into(),
                ),
                frontend_dir: Some("dist".into()),
                wasm_cmd: Some(
                    "calcit calcit.cirru wasi --world http --entry http --output build/program.wasm".into(),
                ),
                wasm_file: Some("build/program.wasm".into()),
                migrations_dir: Some("migrations".into()),
                migration_file: None,
            },
            test: ManifestTestSection {
                local_cmd: Some("calcit calcit.cirru --check-only".into()),
                health_path: Some("/api/health".into()),
                expect_status: Some(200),
                smoke_cmd: None,
                scenarios_dir: Some("tests".into()),
            },
            auth: ManifestAuthSection {
                mode: if template == InitTemplateArg::CalcitFullstack {
                    AppAuthMode::CercisUsers
                } else {
                    AppAuthMode::None
                },
                allow_signup: true,
                protect_api: if template == InitTemplateArg::CalcitFullstack {
                    AppApiProtect::Required
                } else {
                    AppApiProtect::Optional
                },
            },
            runtime: ManifestRuntimeSection::default(),
            schedules: Vec::new(),
        },
    }
}

impl InitTemplateArg {
    fn as_str(self) -> &'static str {
        match self {
            Self::Minimal => "minimal",
            Self::StaticSpa => "static-spa",
            Self::CalcitFullstack => "calcit-fullstack",
        }
    }

    fn parse_name(name: &str) -> Option<Self> {
        match name.trim() {
            "minimal" => Some(Self::Minimal),
            "static-spa" => Some(Self::StaticSpa),
            "calcit-fullstack" => Some(Self::CalcitFullstack),
            _ => None,
        }
    }
}

const TEMPLATE_VERSION: &str = "0.2.0";
const TEMPLATE_META_FILE: &str = ".cercis-template.cirru";

fn template_files_for(slug: &str, template: InitTemplateArg) -> Vec<(&'static str, String)> {
    let mut files: Vec<(&'static str, String)> = Vec::new();
    match template {
        InitTemplateArg::Minimal => {}
        InitTemplateArg::StaticSpa => {
            let html = format!(
                r#"<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>{slug} · Cercis SPA</title>
  <style>
    body{{margin:0;font-family:system-ui,-apple-system,sans-serif;background:#f8fafc;color:#0f172a;padding:24px}}
    .card{{max-width:560px;margin:24px auto;background:#fff;border:1px solid #e2e8f0;border-radius:12px;padding:20px}}
    button{{padding:8px 14px;border:none;border-radius:8px;background:#2563eb;color:#fff;font-weight:600;cursor:pointer}}
  </style>
</head>
<body>
  <div class="card" id="box">正在检查登录状态...</div>
  <script>
    window.addEventListener("error", (e) => {{
      fetch("/_cercis/telemetry/error", {{
        method: "POST",
        headers: {{"content-type":"application/json"}},
        body: JSON.stringify({{ message: String(e.message || e), path: location.pathname }}),
      }}).catch(() => {{}});
    }});
    (async () => {{
      const tok = localStorage.getItem("cercis_app_token");
      if (!tok) {{ location.replace("/_cercis/auth/ui?next=/"); return; }}
      const res = await fetch("/_cercis/auth/me", {{ headers: {{ Authorization: "Bearer " + tok }} }}).then(r => r.json());
      if (!res.ok) {{ localStorage.removeItem("cercis_app_token"); location.replace("/_cercis/auth/ui?next=/"); return; }}
      document.getElementById("box").innerHTML =
        `<h2>欢迎，${{res.user.username}}</h2><p>已通过 <code>/_cercis/auth</code> 登录 <strong>{slug}</strong>。</p>` +
        `<button onclick="location.href='/_cercis/auth/ui?next=/'">账号中心 / 手机扫码登录</button>`;
    }})();
  </script>
</body>
</html>"#
            );
            files.push(("dist/index.html", html));
            files.push((
                "tests/01-smoke.cirru",
                "\n{}\n  :name \"|static SPA & hosted auth UI smoke\"\n  :steps $ []\n    {} (:name \"|index page loads\")\n      :method |GET\n      :path |/\n      :expect-status 200\n    {} (:name \"|hosted auth UI loads\")\n      :method |GET\n      :path |/_cercis/auth/ui\n      :expect-status 200\n".to_owned(),
            ));
        }
        InitTemplateArg::CalcitFullstack => {
            files.push((
                "deps.cirru",
                include_str!("../../../examples/calcit-fullstack-notes/deps.cirru").to_owned(),
            ));
            files.push((
                "calcit.cirru",
                include_str!("../../../examples/calcit-fullstack-notes/calcit.cirru").to_owned(),
            ));
            files.push((
                "index.html",
                include_str!("../../../examples/calcit-fullstack-notes/index.html").to_owned(),
            ));
            files.push((
                "main.mjs",
                include_str!("../../../examples/calcit-fullstack-notes/main.mjs").to_owned(),
            ));
            files.push((
                "migrations/001_init.unid",
                include_str!("../../../examples/calcit-fullstack-notes/migrations/001_init.unid")
                    .to_owned(),
            ));
            files.push((
                "migrations/002_note_details.unid",
                include_str!(
                    "../../../examples/calcit-fullstack-notes/migrations/002_note_details.unid"
                )
                .to_owned(),
            ));
            files.push((
                "tests/01-notes-crud.cirru",
                include_str!("../../../examples/calcit-fullstack-notes/tests/01-notes-crud.cirru")
                    .to_owned(),
            ));
        }
    }
    let agents_md = format!(
        "# {slug} — Cercis Apps Agent Guide\n\n\
         - Run `cercis docs --contract` before modifying manifests, migrations, CDN paths, or auth flows.\n\
         - Build, deploy & verify on an isolated CoW preview in one step: `cercis deploy --dir . --verify`\n\
         - Check template & hygiene drift: `cercis template status --dir .` (apply safe boilerplate updates with `cercis template upgrade --dir . --apply`)\n\
         - Verify HTML CDN URLs before push: `cercis cdn check {slug} --dir .`\n\
         - Live troubleshooting: `cercis doctor {slug}` and `cercis trace {slug} /api/health`\n"
    );
    files.push(("AGENTS.md", agents_md));
    files
}

#[derive(Debug, Clone)]
struct TemplateMeta {
    template: InitTemplateArg,
    version: String,
    slug: String,
    files: BTreeMap<String, String>,
}

fn read_template_meta(dir: &Path) -> Result<Option<TemplateMeta>, String> {
    let path = dir.join(TEMPLATE_META_FILE);
    if !path.is_file() {
        return Ok(None);
    }
    let raw = fs::read_to_string(&path).map_err(|e| format!("read '{}': {e}", path.display()))?;
    let edn = cirru_edn::parse(&raw).map_err(|e| format!("parse '{}': {e}", path.display()))?;
    let map = edn
        .view_map()
        .map_err(|e| format!("'{}' must be a Cirru EDN map: {e}", path.display()))?;
    let get_str = |k: &str| -> Option<String> {
        map.get(&cirru_edn::Edn::tag(k)).and_then(|v| match v {
            cirru_edn::Edn::Str(s) => Some(s.to_string()),
            _ => None,
        })
    };
    let tpl_str = get_str("template").ok_or("missing :template in .cercis-template.cirru")?;
    let template = InitTemplateArg::parse_name(&tpl_str)
        .ok_or_else(|| format!("unknown template '{tpl_str}' in .cercis-template.cirru"))?;
    let version = get_str("version").unwrap_or_else(|| "0.1.0".into());
    let slug = get_str("slug").unwrap_or_else(|| "my-app".into());
    let mut files = BTreeMap::new();
    if let Some(files_val) = map.get(&cirru_edn::Edn::tag("files"))
        && let Ok(fmap) = files_val.view_map()
    {
        for (k, v) in fmap.0 {
            if let (cirru_edn::Edn::Str(rel), cirru_edn::Edn::Str(hash)) = (k, v) {
                files.insert(rel.to_string(), hash.to_string());
            }
        }
    }
    Ok(Some(TemplateMeta {
        template,
        version,
        slug,
        files,
    }))
}

fn write_template_meta(dir: &Path, meta: &TemplateMeta) -> Result<(), String> {
    let mut files_map = cirru_edn::EdnMapView::default();
    for (rel, hash) in &meta.files {
        files_map.insert(
            cirru_edn::Edn::str(rel.as_str()),
            cirru_edn::Edn::str(hash.as_str()),
        );
    }
    let mut root = cirru_edn::EdnMapView::default();
    root.insert_key("template", cirru_edn::Edn::str(meta.template.as_str()));
    root.insert_key("version", cirru_edn::Edn::str(meta.version.as_str()));
    root.insert_key("slug", cirru_edn::Edn::str(meta.slug.as_str()));
    root.insert_key("files", cirru_edn::Edn::Map(files_map));
    let formatted = cirru_edn::format(&cirru_edn::Edn::Map(root), true)
        .map_err(|e| format!("format .cercis-template.cirru: {e}"))?;
    let path = dir.join(TEMPLATE_META_FILE);
    fs::write(&path, formatted).map_err(|e| format!("write '{}': {e}", path.display()))
}

fn infer_template_for_dir(dir: &Path) -> (InitTemplateArg, String) {
    let slug = CercisManifest::load_from_dir(dir)
        .ok()
        .flatten()
        .map(|(_, m)| m.app.slug)
        .or_else(|| {
            dir.canonicalize()
                .ok()
                .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        })
        .unwrap_or_else(|| "my-app".into());
    let tpl = if dir.join("calcit.cirru").is_file() {
        InitTemplateArg::CalcitFullstack
    } else if dir.join("dist/index.html").is_file() {
        InitTemplateArg::StaticSpa
    } else {
        InitTemplateArg::Minimal
    };
    (tpl, slug)
}

fn run_template_hygiene_checks(
    dir: &Path,
    template: InitTemplateArg,
    tracked: bool,
) -> Vec<serde_json::Value> {
    let mut checks = Vec::new();
    let mut push = |name: &str, ok: bool, detail: &str| {
        checks.push(serde_json::json!({
            "check": name,
            "ok": ok,
            "detail": detail,
        }));
    };

    push(
        "template_metadata",
        tracked,
        if tracked {
            ".cercis-template.cirru present"
        } else {
            "missing .cercis-template.cirru (run `cercis template upgrade --apply` to start tracking)"
        },
    );

    if let Ok(Some((_, manifest))) = CercisManifest::load_from_dir(dir)
        && let Some(cmd) = &manifest.build.frontend_cmd
        && cmd.contains("vite build")
    {
        let has_base = cmd.contains("VITE_BASE_URL");
        push(
            "cdn_vite_base",
            has_base,
            if has_base {
                ":frontend-cmd passes VITE_BASE_URL to vite build"
            } else {
                ":frontend-cmd runs vite build without --base=${VITE_BASE_URL:-/}"
            },
        );
    }

    let html_path = match template {
        InitTemplateArg::StaticSpa => Some(dir.join("dist/index.html")),
        InitTemplateArg::CalcitFullstack => Some(dir.join("index.html")),
        InitTemplateArg::Minimal => None,
    };
    if let Some(hp) = html_path
        && hp.is_file()
        && let Ok(content) = fs::read_to_string(&hp)
    {
        let has_tel = content.contains("/_cercis/telemetry/error");
        push(
            "error_telemetry",
            has_tel,
            if has_tel {
                "frontend HTML wires window.onerror -> /_cercis/telemetry/error"
            } else {
                "frontend HTML does not report uncaught errors to /_cercis/telemetry/error"
            },
        );
    }

    let agents_path = dir.join("AGENTS.md");
    let has_agents = agents_path.is_file()
        && fs::read_to_string(&agents_path)
            .map(|s| s.contains("cercis docs --contract"))
            .unwrap_or(false);
    push(
        "agents_md",
        has_agents,
        if has_agents {
            "AGENTS.md references `cercis docs --contract`"
        } else {
            "AGENTS.md missing or outdated (run `cercis template upgrade --apply`)"
        },
    );

    checks
}

fn inspect_template_status(dir: &Path) -> Result<(serde_json::Value, String), String> {
    let existing_meta = read_template_meta(dir)?;
    let (template, slug, current_version, base_hashes, tracked) = match existing_meta {
        Some(m) => (m.template, m.slug, m.version, m.files, true),
        None => {
            let (tpl, s) = infer_template_for_dir(dir);
            (tpl, s, "untracked".to_owned(), BTreeMap::new(), false)
        }
    };

    let latest_files = template_files_for(&slug, template);
    let mut file_entries = Vec::new();
    let mut safe_updates = 0usize;
    let mut missing_files = 0usize;
    let mut modified_files = 0usize;

    let mut lines = vec![format!(
        "Cercis Template Status: {} (current: {}, latest: v{}, slug: {})",
        template.as_str(),
        current_version,
        TEMPLATE_VERSION,
        slug
    )];

    for (rel, latest_content) in &latest_files {
        let latest_hash = sha256_hex(latest_content.as_bytes());
        let disk_path = dir.join(rel);
        let status = if !disk_path.is_file() {
            missing_files += 1;
            "missing_new_file"
        } else {
            let disk_bytes =
                fs::read(&disk_path).map_err(|e| format!("read '{}': {e}", disk_path.display()))?;
            let disk_hash = sha256_hex(&disk_bytes);
            if disk_hash == latest_hash {
                "up_to_date"
            } else if base_hashes.get(*rel).is_some_and(|bh| bh == &disk_hash) {
                safe_updates += 1;
                "safe_to_update"
            } else {
                modified_files += 1;
                "modified_by_user"
            }
        };
        let icon = match status {
            "up_to_date" => "✓",
            "safe_to_update" => "↑",
            "missing_new_file" => "+",
            _ => "M",
        };
        lines.push(format!("  {icon} {rel:<34} {status}"));
        file_entries.push(serde_json::json!({
            "path": rel,
            "status": status,
            "latest_sha256": latest_hash,
        }));
    }

    let hygiene = run_template_hygiene_checks(dir, template, tracked);
    lines.push("Hygiene checks:".into());
    for h in &hygiene {
        let ok = h["ok"].as_bool().unwrap_or(false);
        let name = h["check"].as_str().unwrap_or("-");
        let detail = h["detail"].as_str().unwrap_or("-");
        lines.push(format!(
            "  {} {:<18} {}",
            if ok { "✓" } else { "!" },
            name,
            detail
        ));
    }
    if safe_updates > 0 || missing_files > 0 || !tracked {
        lines.push(format!(
            "Next: run `cercis template upgrade --dir {} --apply` ({safe_updates} safe update(s), {missing_files} new file(s), {modified_files} user-modified file(s) preserved).",
            dir.display()
        ));
    }

    let report = serde_json::json!({
        "ok": true,
        "template": template.as_str(),
        "slug": slug,
        "current_version": current_version,
        "latest_version": TEMPLATE_VERSION,
        "tracked": tracked,
        "safe_updates": safe_updates,
        "missing_files": missing_files,
        "modified_files": modified_files,
        "files": file_entries,
        "hygiene": hygiene,
    });
    Ok((report, lines.join("\n")))
}

fn upgrade_template_dir(dir: &Path, apply: bool) -> Result<(serde_json::Value, String), String> {
    let existing_meta = read_template_meta(dir)?;
    let (template, slug, current_version, base_hashes) = match existing_meta {
        Some(m) => (m.template, m.slug, m.version, m.files),
        None => {
            let (tpl, s) = infer_template_for_dir(dir);
            (tpl, s, "untracked".to_owned(), BTreeMap::new())
        }
    };

    let latest_files = template_files_for(&slug, template);
    let mut updated = Vec::new();
    let mut created = Vec::new();
    let mut preserved = Vec::new();
    let mut unchanged = Vec::new();
    let mut new_hashes = BTreeMap::new();

    for (rel, latest_content) in &latest_files {
        let latest_hash = sha256_hex(latest_content.as_bytes());
        let disk_path = dir.join(rel);
        if !disk_path.is_file() {
            if apply {
                if let Some(parent) = disk_path.parent() {
                    fs::create_dir_all(parent)
                        .map_err(|e| format!("create '{}': {e}", parent.display()))?;
                }
                fs::write(&disk_path, latest_content)
                    .map_err(|e| format!("write '{}': {e}", disk_path.display()))?;
            }
            created.push((*rel).to_owned());
            new_hashes.insert((*rel).to_owned(), latest_hash);
        } else {
            let disk_bytes =
                fs::read(&disk_path).map_err(|e| format!("read '{}': {e}", disk_path.display()))?;
            let disk_hash = sha256_hex(&disk_bytes);
            if disk_hash == latest_hash {
                unchanged.push((*rel).to_owned());
                new_hashes.insert((*rel).to_owned(), latest_hash);
            } else if base_hashes.get(*rel).is_some_and(|bh| bh == &disk_hash) {
                if apply {
                    fs::write(&disk_path, latest_content)
                        .map_err(|e| format!("write '{}': {e}", disk_path.display()))?;
                }
                updated.push((*rel).to_owned());
                new_hashes.insert((*rel).to_owned(), latest_hash);
            } else {
                preserved.push((*rel).to_owned());
                if let Some(old_bh) = base_hashes.get(*rel) {
                    new_hashes.insert((*rel).to_owned(), old_bh.clone());
                }
            }
        }
    }

    if apply {
        write_template_meta(
            dir,
            &TemplateMeta {
                template,
                version: TEMPLATE_VERSION.to_owned(),
                slug: slug.clone(),
                files: new_hashes,
            },
        )?;
    }

    let mode = if apply { "APPLIED" } else { "DRY-RUN" };
    let mut lines = vec![format!(
        "Cercis Template Upgrade [{mode}]: {} ({current_version} -> v{TEMPLATE_VERSION})",
        template.as_str()
    )];
    for f in &updated {
        lines.push(format!("  ↑ update    {f}"));
    }
    for f in &created {
        lines.push(format!("  + create    {f}"));
    }
    for f in &preserved {
        lines.push(format!(
            "  M preserve  {f} (modified by user; never overwritten)"
        ));
    }
    if updated.is_empty() && created.is_empty() {
        lines.push("  ✓ no boilerplate files need updating".into());
    }
    if !apply && (!updated.is_empty() || !created.is_empty() || current_version != TEMPLATE_VERSION)
    {
        lines.push(format!(
            "Run `cercis template upgrade --dir {} --apply` to write changes.",
            dir.display()
        ));
    }

    let report = serde_json::json!({
        "ok": true,
        "applied": apply,
        "template": template.as_str(),
        "slug": slug,
        "from_version": current_version,
        "to_version": TEMPLATE_VERSION,
        "updated": updated,
        "created": created,
        "preserved": preserved,
        "unchanged": unchanged,
    });
    Ok((report, lines.join("\n")))
}

fn scaffold_init_template(
    dir: &Path,
    slug: &str,
    template: InitTemplateArg,
) -> Result<Vec<String>, String> {
    let mut created = Vec::new();
    let mut hashes = BTreeMap::new();
    for (rel, content) in template_files_for(slug, template) {
        let p = dir.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("create '{}': {e}", parent.display()))?;
        }
        if !p.exists() {
            fs::write(&p, &content).map_err(|e| format!("write '{}': {e}", p.display()))?;
            created.push(rel.to_owned());
            hashes.insert(rel.to_owned(), sha256_hex(content.as_bytes()));
        }
    }
    write_template_meta(
        dir,
        &TemplateMeta {
            template,
            version: TEMPLATE_VERSION.to_owned(),
            slug: slug.to_owned(),
            files: hashes,
        },
    )?;
    created.push(TEMPLATE_META_FILE.to_owned());
    Ok(created)
}

fn print_output(format: OutputFormat, json_val: &serde_json::Value, human_text: &str) {
    match format {
        OutputFormat::Json => {
            println!("{}", serde_json::to_string(json_val).unwrap_or_default());
        }
        OutputFormat::Human => {
            println!("{human_text}");
        }
    }
}

fn detect_machine_label() -> String {
    std::env::var("HOSTNAME")
        .or_else(|_| {
            ProcessCommand::new("hostname")
                .output()
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        })
        .unwrap_or_else(|_| "local-machine".into())
}

fn try_open_browser(url: &str) {
    #[cfg(target_os = "macos")]
    let _ = ProcessCommand::new("open")
        .arg(url)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
    #[cfg(target_os = "linux")]
    let _ = ProcessCommand::new("xdg-open")
        .arg(url)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
}

#[allow(clippy::too_many_arguments)]
async fn run_verify_flow(
    auth: &ResolvedAuth,
    slug: &str,
    dir: &Path,
    revision: Option<u64>,
    path: Option<&str>,
    expect_status: Option<u16>,
    smoke_cmd: Option<&str>,
    scenarios_dir: Option<&Path>,
    skip_scenarios: bool,
    allow_prod_mutations: bool,
    quiet_stdout: bool,
) -> Result<(serde_json::Value, String), String> {
    let manifest = CercisManifest::load_from_dir(dir)
        .map_err(|e| e.to_string())?
        .map(|(_, m)| m);

    let effective_path = path
        .map(str::to_owned)
        .or_else(|| manifest.as_ref().and_then(|m| m.test.health_path.clone()))
        .unwrap_or_else(|| "/".to_owned());
    let effective_expect_status = expect_status
        .or_else(|| manifest.as_ref().and_then(|m| m.test.expect_status))
        .unwrap_or(200);
    let effective_smoke_cmd = smoke_cmd
        .map(str::to_owned)
        .or_else(|| manifest.as_ref().and_then(|m| m.test.smoke_cmd.clone()));

    let health = auth
        .api_json(reqwest::Method::GET, "/api/v1/health", None)
        .await?;
    let base_domain = health["base_domain"].as_str().unwrap_or("apps.localhost");
    let virtual_host = match revision {
        Some(seq) => format!("rev{seq}--{slug}.{base_domain}"),
        None => format!("{slug}.{base_domain}"),
    };

    let clean_path = if effective_path.starts_with('/') {
        effective_path
    } else {
        format!("/{effective_path}")
    };
    let is_local_dev =
        auth.server_url.contains("127.0.0.1") || auth.server_url.contains("localhost");
    let target_base_url = if is_local_dev {
        auth.server_url.clone()
    } else {
        let scheme = if auth.server_url.starts_with("https://") {
            "https"
        } else {
            "http"
        };
        format!("{scheme}://{virtual_host}")
    };
    let probe_url = format!("{target_base_url}{clean_path}");

    let started = Instant::now();
    let mut req = auth.http.get(&probe_url);
    if is_local_dev {
        req = req.header("x-cercis-host", &virtual_host);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| format!("verification HTTP request failed: {e}"))?;
    let elapsed_ms = started.elapsed().as_millis() as u64;
    let actual_status = resp.status().as_u16();
    let served_rev = resp
        .headers()
        .get("x-cercis-revision")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("-")
        .to_owned();
    let body_preview: String = resp
        .text()
        .await
        .unwrap_or_default()
        .chars()
        .take(300)
        .collect();

    let logs_path = match revision {
        Some(seq) => format!("/api/v1/apps/{slug}/logs?revision={seq}&limit=5"),
        None => format!("/api/v1/apps/{slug}/logs?limit=5"),
    };
    let recent_logs = auth
        .api_json(reqwest::Method::GET, &logs_path, None)
        .await
        .ok()
        .and_then(|v| v.get("logs").cloned())
        .unwrap_or_else(|| serde_json::json!([]));

    let passed = actual_status == effective_expect_status;
    if !passed {
        return Err(format!(
            "verification failed for {virtual_host}{clean_path}: expected HTTP {effective_expect_status}, got {actual_status} ({body_preview})"
        ));
    }

    let mut scenario_reports = Vec::new();
    let resolved_scenarios_dir = if skip_scenarios {
        None
    } else {
        scenarios_dir
            .map(Path::to_path_buf)
            .or_else(|| {
                manifest
                    .as_ref()
                    .and_then(|m| m.test.scenarios_dir.as_ref())
                    .map(|p| dir.join(p))
            })
            .filter(|p| p.is_dir())
    };
    if let Some(s_dir) = resolved_scenarios_dir {
        let loaded = BehaviorScenario::load_dir(&s_dir).map_err(|e| e.to_string())?;
        if revision.is_none()
            && !allow_prod_mutations
            && loaded.iter().any(|(_, sc)| sc.has_mutating_steps())
        {
            return Err(format!(
                "refusing to run mutating behavior scenarios from '{}' against live production; pass `--revision <seq>` to replay safely on a CoW preview branch (or `--allow-prod-mutations` to override)",
                s_dir.display()
            ));
        }
        for (file_path, scenario) in loaded {
            let rep = run_behavior_scenario(
                &auth.http,
                &target_base_url,
                is_local_dev.then_some(virtual_host.as_str()),
                &file_path,
                &scenario,
            )
            .await?;
            scenario_reports.push(rep);
        }
    }

    let mut smoke_ran = false;
    if let Some(cmd) = &effective_smoke_cmd {
        let rev_str = revision
            .map(|s| s.to_string())
            .unwrap_or_else(|| served_rev.trim_start_matches('r').to_owned());
        let envs = [
            ("CERCIS_TARGET_URL", target_base_url.as_str()),
            ("CERCIS_VIRTUAL_HOST", virtual_host.as_str()),
            ("CERCIS_APP_SLUG", slug),
            ("CERCIS_REVISION", rev_str.as_str()),
        ];
        run_local_shell_cmd(dir, "smoke", cmd, &envs, quiet_stdout)?;
        smoke_ran = true;
    }

    let resolved_seq = revision.or_else(|| {
        served_rev
            .strip_prefix('r')
            .and_then(|s| s.parse::<u64>().ok())
    });
    let mut verified_recorded = false;
    if let Some(seq) = resolved_seq {
        let scenario_tag = if scenario_reports.is_empty() {
            String::new()
        } else {
            format!(" + {} scenarios PASS", scenario_reports.len())
        };
        let summary_text = format!(
            "HTTP {actual_status} on {clean_path} ({elapsed_ms}ms){scenario_tag}{}",
            if smoke_ran { " + smoke_cmd PASS" } else { "" }
        );
        let _ = auth
            .api_json(
                reqwest::Method::POST,
                &format!("/api/v1/apps/{slug}/revisions/{seq}/verify"),
                Some(serde_json::json!({
                    "passed": true,
                    "summary": summary_text,
                })),
            )
            .await?;
        verified_recorded = true;
    }

    let report = serde_json::json!({
        "ok": true,
        "slug": slug,
        "virtual_host": virtual_host,
        "path": clean_path,
        "expected_status": effective_expect_status,
        "actual_status": actual_status,
        "served_revision": served_rev,
        "latency_ms": elapsed_ms,
        "scenarios": scenario_reports,
        "smoke_ran": smoke_ran,
        "verified_recorded": verified_recorded,
        "body_preview": body_preview,
        "recent_logs": recent_logs,
    });
    let scenario_human = if scenario_reports.is_empty() {
        String::new()
    } else {
        format!(", {} scenarios passed", scenario_reports.len())
    };
    let summary = format!(
        "PASS {virtual_host}{clean_path} -> HTTP {actual_status} ({served_rev}, {elapsed_ms}ms{scenario_human}{})",
        if verified_recorded { ", verified" } else { "" }
    );
    Ok((report, summary))
}

async fn run_behavior_scenario(
    http: &reqwest::Client,
    target_base_url: &str,
    local_virtual_host: Option<&str>,
    file_path: &Path,
    scenario: &BehaviorScenario,
) -> Result<serde_json::Value, String> {
    let mut vars: BTreeMap<String, serde_json::Value> = BTreeMap::new();
    let mut step_results = Vec::with_capacity(scenario.steps.len());

    for (idx, step) in scenario.steps.iter().enumerate() {
        let method = reqwest::Method::from_bytes(step.method.as_bytes()).map_err(|e| {
            format!(
                "scenario '{}' step {}: invalid method: {e}",
                scenario.name,
                idx + 1
            )
        })?;
        let raw_path = interpolate_vars(&step.path, &vars);
        let clean_path = if raw_path.starts_with('/') {
            raw_path
        } else {
            format!("/{raw_path}")
        };
        let url = format!("{target_base_url}{clean_path}");
        let mut req = http.request(method, &url);
        if let Some(vh) = local_virtual_host {
            req = req.header("x-cercis-host", vh);
        }
        for (hk, hv) in &step.headers {
            req = req.header(hk, interpolate_vars(hv, &vars));
        }
        if let Some(body) = &step.body {
            req = req.json(&interpolate_json_value(body, &vars));
        }

        let started = Instant::now();
        let resp = req.send().await.map_err(|e| {
            format!(
                "scenario '{}' step '{}' ({} {}) failed: {e}",
                scenario.name, step.name, step.method, clean_path
            )
        })?;
        let elapsed_ms = started.elapsed().as_millis() as u64;
        let status = resp.status().as_u16();
        let text = resp.text().await.unwrap_or_default();

        if status != step.expect_status {
            return Err(format!(
                "scenario '{}' step '{}' ({} {}): expected HTTP {}, got {status} (body: {})",
                scenario.name,
                step.name,
                step.method,
                clean_path,
                step.expect_status,
                text.chars().take(240).collect::<String>()
            ));
        }

        let needs_json =
            step.expect_json.is_some() || !step.capture.is_empty() || step.assert_expr.is_some();
        let parsed_json = if needs_json {
            Some(
                serde_json::from_str::<serde_json::Value>(&text).map_err(|e| {
                    format!(
                        "scenario '{}' step '{}': response is not valid JSON: {e} (body: {})",
                        scenario.name,
                        step.name,
                        text.chars().take(200).collect::<String>()
                    )
                })?,
            )
        } else {
            None
        };

        if let (Some(expected), Some(actual)) = (&step.expect_json, &parsed_json) {
            json_partial_match(actual, expected).map_err(|e| {
                format!(
                    "scenario '{}' step '{}': JSON expectation failed: {e}",
                    scenario.name, step.name
                )
            })?;
        }

        if let (Some(expr), Some(actual)) = (&step.assert_expr, &parsed_json) {
            eval_behavior_assertion(expr, actual, &vars)
                .map_err(|e| format!("scenario '{}' step '{}': {e}", scenario.name, step.name))?;
        }

        if let Some(actual) = &parsed_json {
            for (var_name, json_path) in &step.capture {
                let val = resolve_json_path(actual, json_path).ok_or_else(|| {
                    format!(
                        "scenario '{}' step '{}': capture path '{json_path}' not found in response",
                        scenario.name, step.name
                    )
                })?;
                vars.insert(var_name.clone(), val);
            }
        }

        step_results.push(serde_json::json!({
            "name": step.name,
            "method": step.method,
            "path": clean_path,
            "status": status,
            "latency_ms": elapsed_ms,
        }));
    }

    Ok(serde_json::json!({
        "file": file_path.file_name().and_then(|n| n.to_str()).unwrap_or(""),
        "name": scenario.name,
        "ok": true,
        "steps": step_results,
    }))
}

fn run_local_shell_cmd(
    dir: &Path,
    phase: &str,
    cmd: &str,
    envs: &[(&str, &str)],
    quiet_stdout: bool,
) -> Result<(), String> {
    if !quiet_stdout {
        eprintln!("running {phase}: {cmd}");
    }
    let mut command = ProcessCommand::new("sh");
    command
        .arg("-c")
        .arg(cmd)
        .current_dir(dir)
        .stdout(if quiet_stdout {
            Stdio::piped()
        } else {
            Stdio::inherit()
        })
        .stderr(Stdio::inherit());
    for (k, v) in envs {
        command.env(k, v);
    }
    let status = command
        .status()
        .map_err(|e| format!("spawn {phase} command '{cmd}': {e}"))?;
    if !status.success() {
        return Err(format!("{phase} command failed ({status}): {cmd}"));
    }
    Ok(())
}

fn collect_ordered_migrations(dir: &Path) -> Result<Vec<MigrationScript>, String> {
    let mut files = Vec::new();
    for entry in fs::read_dir(dir).map_err(|e| format!("read '{}': {e}", dir.display()))? {
        let entry = entry.map_err(|e| e.to_string())?;
        let path = entry.path();
        if path.is_file() && path.extension().and_then(|e| e.to_str()) == Some("unid") {
            let name = entry.file_name().to_string_lossy().into_owned();
            files.push((name, path));
        }
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    let mut scripts = Vec::with_capacity(files.len());
    for (name, path) in files {
        let source = fs::read_to_string(&path)
            .map_err(|e| format!("read migration '{}': {e}", path.display()))?;
        if !source.trim().is_empty() {
            scripts.push(MigrationScript::from_source(name, source));
        }
    }
    Ok(scripts)
}

fn pack_dir_to_tar_gz(root: &Path) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    {
        let enc = GzEncoder::new(&mut out, Compression::default());
        let mut tar = tar::Builder::new(enc);
        append_dir_filtered(&mut tar, root, root)?;
        let enc = tar.into_inner().map_err(|e| format!("finish tar: {e}"))?;
        enc.finish().map_err(|e| format!("finish gzip: {e}"))?;
    }
    Ok(out)
}

fn append_dir_filtered<W: std::io::Write>(
    tar: &mut tar::Builder<W>,
    base: &Path,
    current: &Path,
) -> Result<(), String> {
    let mut entries: Vec<_> = fs::read_dir(current)
        .map_err(|e| format!("read dir '{}': {e}", current.display()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let name = entry.file_name();
        if name == ".DS_Store" {
            continue;
        }
        let path = entry.path();
        let rel = path.strip_prefix(base).map_err(|e| e.to_string())?;
        let meta = fs::symlink_metadata(&path).map_err(|e| e.to_string())?;
        if meta.is_dir() {
            append_dir_filtered(tar, base, &path)?;
        } else if meta.is_file() {
            tar.append_path_with_name(&path, rel)
                .map_err(|e| format!("pack '{}': {e}", path.display()))?;
        }
    }
    Ok(())
}

#[derive(Debug, Clone)]
struct LocalAssetFile {
    rel_path: String,
    bytes: Vec<u8>,
    sha256: String,
    content_type: String,
    cache_control: String,
}

struct CdnPushOutcome {
    uploaded_count: usize,
    cached_count: usize,
    app_cdn_base_url: String,
    assets_map: BTreeMap<String, String>,
    items: Vec<serde_json::Value>,
    raw_response: serde_json::Value,
}

#[derive(Debug, Clone)]
struct AppCdnContext {
    app_cdn_base_url: String,
    cdn_origin: String,
    upload_origin: Option<String>,
    prefix: String,
}

async fn fetch_app_cdn_context(
    auth: &ResolvedAuth,
    slug: &str,
    scope: Option<&str>,
) -> Option<AppCdnContext> {
    let mut url = format!("/api/v1/cdn/status?slug={slug}");
    if let Some(sc) = scope.filter(|s| !s.trim().is_empty()) {
        url.push_str(&format!("&scope={sc}"));
    }
    let st = auth.api_json(reqwest::Method::GET, &url, None).await.ok()?;
    if !st["ready"].as_bool().unwrap_or(false) {
        return None;
    }
    let app_cdn_base_url = st["app_cdn_base_url"].as_str()?.to_owned();
    let cdn_origin = st["cdn_base_url"].as_str().unwrap_or("").to_owned();
    let upload_origin = st["upload_origin"].as_str().map(str::to_owned);
    let prefix = st["prefix"].as_str().unwrap_or("cercis/").to_owned();
    Some(AppCdnContext {
        app_cdn_base_url,
        cdn_origin,
        upload_origin,
        prefix,
    })
}

fn check_local_files_html_cdn(
    all_files: &[LocalAssetFile],
    app_slug: &str,
    expected_cdn_base_url: &str,
    cdn_origin: &str,
    upload_origin: Option<&str>,
    prefix: &str,
    allow_local_paths: bool,
) -> Result<cercis_core::HtmlCdnCheckReport, String> {
    let dist_set: BTreeSet<String> = all_files.iter().map(|f| f.rel_path.clone()).collect();
    let mut html_pairs = Vec::new();
    for f in all_files {
        if f.rel_path.ends_with(".html") {
            let src = std::str::from_utf8(&f.bytes)
                .map_err(|e| format!("HTML file '{}' is not valid UTF-8: {e}", f.rel_path))?;
            html_pairs.push((f.rel_path.clone(), src.to_owned()));
        }
    }
    Ok(inspect_html_cdn_paths(
        &html_pairs,
        &dist_set,
        app_slug,
        expected_cdn_base_url,
        cdn_origin,
        upload_origin,
        prefix,
        allow_local_paths,
    ))
}

fn format_html_check_failure(report: &cercis_core::HtmlCdnCheckReport) -> String {
    let mut msg = format!(
        "前端 HTML 路径检查未通过（应用 '{}'，期望 CDN 路径前缀 '{}'）：\n",
        report.app_slug, report.expected_cdn_base_url
    );
    for issue in &report.issues {
        msg.push_str(&format!("  ✗ {}\n", issue.message));
    }
    msg.push('\n');
    msg.push_str(&format_cdn_build_guidance(
        &report.app_slug,
        &report.expected_cdn_base_url,
    ));
    msg.push_str(
        "\n  • 若本次确需跳过 CDN 使用本地静态包，请传 `--no-cdn`（或传 `--allow-local-html-paths` 由网关兜底改写）。",
    );
    msg
}

fn collect_local_asset_files(target: &Path) -> Result<Vec<LocalAssetFile>, String> {
    if target.is_file() {
        let name = target
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| format!("invalid file name '{}'", target.display()))?
            .to_owned();
        let bytes = fs::read(target).map_err(|e| format!("read '{}': {e}", target.display()))?;
        let sha256 = sha256_hex(&bytes);
        let content_type = guess_cli_content_type(target).to_owned();
        let cache_control = if name.ends_with(".html") {
            "no-cache".to_owned()
        } else {
            "public, max-age=31536000, immutable".to_owned()
        };
        return Ok(vec![LocalAssetFile {
            rel_path: name,
            bytes,
            sha256,
            content_type,
            cache_control,
        }]);
    }
    if !target.is_dir() {
        return Err(format!("path '{}' does not exist", target.display()));
    }
    let mut out = Vec::new();
    collect_dir_assets_rec(target, target, &mut out)?;
    out.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    Ok(out)
}

fn collect_dir_assets_rec(
    base: &Path,
    current: &Path,
    out: &mut Vec<LocalAssetFile>,
) -> Result<(), String> {
    for entry in fs::read_dir(current).map_err(|e| format!("read '{}': {e}", current.display()))? {
        let entry = entry.map_err(|e| e.to_string())?;
        if entry.file_name() == ".DS_Store" {
            continue;
        }
        let path = entry.path();
        let meta = fs::symlink_metadata(&path).map_err(|e| e.to_string())?;
        if meta.is_dir() {
            collect_dir_assets_rec(base, &path, out)?;
        } else if meta.is_file() {
            let rel = path
                .strip_prefix(base)
                .map_err(|e| e.to_string())?
                .to_string_lossy()
                .replace('\\', "/");
            let bytes = fs::read(&path).map_err(|e| format!("read '{}': {e}", path.display()))?;
            let sha256 = sha256_hex(&bytes);
            let content_type = guess_cli_content_type(&path).to_owned();
            let cache_control = if rel.ends_with(".html") {
                "no-cache".to_owned()
            } else {
                "public, max-age=31536000, immutable".to_owned()
            };
            out.push(LocalAssetFile {
                rel_path: rel,
                bytes,
                sha256,
                content_type,
                cache_control,
            });
        }
    }
    Ok(())
}

fn pack_selected_files_to_tar_gz(files: &[LocalAssetFile]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    {
        let enc = GzEncoder::new(&mut out, Compression::default());
        let mut tar = tar::Builder::new(enc);
        for f in files {
            let mut header = tar::Header::new_gnu();
            header.set_size(f.bytes.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            tar.append_data(&mut header, &f.rel_path, f.bytes.as_slice())
                .map_err(|e| format!("pack '{}': {e}", f.rel_path))?;
        }
        let enc = tar.into_inner().map_err(|e| format!("finish tar: {e}"))?;
        enc.finish().map_err(|e| format!("finish gzip: {e}"))?;
    }
    Ok(out)
}

async fn put_bytes_to_presigned_url(
    upload_url: &str,
    bytes: Vec<u8>,
    content_type: &str,
    cache_control: &str,
) -> Result<u16, String> {
    let mut builder = reqwest::Client::builder().timeout(Duration::from_secs(120));
    if upload_url.contains("127.0.0.1") || upload_url.contains("localhost") {
        builder = builder.no_proxy();
    }
    let client = builder
        .build()
        .map_err(|e| format!("build upload client: {e}"))?;
    let resp = client
        .put(upload_url)
        .header(reqwest::header::CONTENT_TYPE, content_type)
        .header(reqwest::header::CACHE_CONTROL, cache_control)
        .body(bytes)
        .send()
        .await
        .map_err(|e| format!("PUT to authorized URL failed: {e}"))?;
    let status = resp.status();
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        return Err(format!(
            "authorized upload rejected ({status}): {}",
            body.chars().take(240).collect::<String>()
        ));
    }
    Ok(status.as_u16())
}

async fn presign_and_upload_files(
    auth: &ResolvedAuth,
    slug: &str,
    scope: Option<&str>,
    files: &[LocalAssetFile],
    ttl_secs: Option<u64>,
    force: bool,
) -> Result<CdnPushOutcome, String> {
    let req_files: Vec<_> = files
        .iter()
        .map(|f| {
            serde_json::json!({
                "path": f.rel_path,
                "size": f.bytes.len(),
                "sha256": f.sha256,
                "content_type": f.content_type,
                "cache_control": f.cache_control,
            })
        })
        .collect();
    let presign_res = auth
        .api_json(
            reqwest::Method::POST,
            &format!("/api/v1/apps/{slug}/cdn/presign"),
            Some(serde_json::json!({
                "scope": scope,
                "ttl_secs": ttl_secs,
                "force": force,
                "files": req_files,
            })),
        )
        .await?;

    let items = presign_res["items"]
        .as_array()
        .cloned()
        .ok_or_else(|| "missing items array in presign response".to_owned())?;
    let file_by_path: BTreeMap<&str, &LocalAssetFile> =
        files.iter().map(|f| (f.rel_path.as_str(), f)).collect();

    let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(8));
    let mut join_set = tokio::task::JoinSet::new();
    let mut cached_count = 0_usize;
    let mut assets_map = BTreeMap::new();
    let mut confirm_uploads = Vec::new();

    for item in &items {
        let rel_path = item["path"].as_str().unwrap_or("").to_owned();
        let object_key = item["object_key"].as_str().unwrap_or("").to_owned();
        let upload_url = item["upload_url"].as_str().unwrap_or("").to_owned();
        let already = item["already_uploaded"].as_bool().unwrap_or(false);
        let Some(&local_f) = file_by_path.get(rel_path.as_str()) else {
            continue;
        };
        assets_map.insert(rel_path.clone(), object_key.clone());
        if already {
            cached_count += 1;
            continue;
        }
        confirm_uploads.push(serde_json::json!({
            "object_key": object_key,
            "sha256": local_f.sha256,
        }));
        let bytes = local_f.bytes.clone();
        let ctype = local_f.content_type.clone();
        let cctrl = local_f.cache_control.clone();
        let sem_clone = std::sync::Arc::clone(&sem);
        join_set.spawn(async move {
            let _permit = sem_clone.acquire_owned().await.map_err(|e| e.to_string())?;
            put_bytes_to_presigned_url(&upload_url, bytes, &ctype, &cctrl)
                .await
                .map_err(|e| format!("upload '{rel_path}': {e}"))
        });
    }

    let mut uploaded_count = 0_usize;
    while let Some(res) = join_set.join_next().await {
        let _ = res.map_err(|e| format!("upload task join: {e}"))??;
        uploaded_count += 1;
    }

    if !confirm_uploads.is_empty() {
        let _ = auth
            .api_json(
                reqwest::Method::POST,
                &format!("/api/v1/apps/{slug}/cdn/confirm"),
                Some(serde_json::json!({ "uploads": confirm_uploads })),
            )
            .await;
    }

    let app_cdn_base_url = presign_res["app_cdn_base_url"]
        .as_str()
        .or_else(|| presign_res["cdn_base_url"].as_str())
        .unwrap_or("")
        .to_owned();
    let raw_response = serde_json::json!({
        "ok": true,
        "slug": slug,
        "scope": scope,
        "uploaded_count": uploaded_count,
        "cached_count": cached_count,
        "app_cdn_base_url": app_cdn_base_url,
        "items": items,
    });
    Ok(CdnPushOutcome {
        uploaded_count,
        cached_count,
        app_cdn_base_url,
        assets_map,
        items,
        raw_response,
    })
}

/// Package `fe_path` for `cercis deploy`: when global COS/CDN is active (`cdn_ctx.is_some()`),
/// validates that local `.html` files reference the application's exact `/cercis/<slug>/` CDN URL
/// (catching wrong slugs, missing dist files, or unrewritten local paths BEFORE upload), then pushes
/// non-HTML static assets to `/cercis/<slug>/...` and packs `.html` entry files into `frontend_tar_gz_b64`.
async fn prepare_frontend_for_deploy(
    auth: &ResolvedAuth,
    slug: &str,
    fe_path: &Path,
    cdn_ctx: Option<&AppCdnContext>,
    cdn_scope: Option<&str>,
    allow_local_html_paths: bool,
    quiet_stdout: bool,
) -> Result<(Option<String>, BTreeMap<String, String>), String> {
    if let Some(ctx) = cdn_ctx {
        let all_files = collect_local_asset_files(fe_path)?;
        let report = check_local_files_html_cdn(
            &all_files,
            slug,
            &ctx.app_cdn_base_url,
            &ctx.cdn_origin,
            ctx.upload_origin.as_deref(),
            &ctx.prefix,
            allow_local_html_paths,
        )?;
        if !report.ok {
            return Err(format_html_check_failure(&report));
        }
        if !quiet_stdout && !report.unhashed_cdn_assets.is_empty() && cdn_scope.is_none() {
            eprintln!(
                "cdn-tip: unhashed asset filename(s) {:?} uploaded under shared /cercis/{slug}/; prefer Vite content-hashed output or --cdn-scope <tag>",
                report.unhashed_cdn_assets
            );
        }

        let (html_files, static_files): (Vec<_>, Vec<_>) = all_files
            .into_iter()
            .partition(|f| f.rel_path.ends_with(".html"));
        if !static_files.is_empty() {
            let pushed =
                presign_and_upload_files(auth, slug, cdn_scope, &static_files, None, false).await?;
            if !quiet_stdout {
                eprintln!(
                    "cdn: offloaded {} static asset(s) ({} uploaded, {} cached) -> {}",
                    static_files.len(),
                    pushed.uploaded_count,
                    pushed.cached_count,
                    pushed.app_cdn_base_url
                );
            }
            let html_b64 = if html_files.is_empty() {
                None
            } else {
                Some(BASE64_STD.encode(pack_selected_files_to_tar_gz(&html_files)?))
            };
            return Ok((html_b64, pushed.assets_map));
        }
    }

    let archive = pack_dir_to_tar_gz(fe_path)?;
    Ok((Some(BASE64_STD.encode(archive)), BTreeMap::new()))
}

fn guess_cli_content_type(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase()
        .as_str()
    {
        "html" | "htm" => "text/html; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" | "map" => "application/json; charset=utf-8",
        "wasm" => "application/wasm",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        "gif" => "image/gif",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        "woff" => "font/woff",
        "ttf" => "font/ttf",
        "txt" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

fn render_embedded_docs(contract: bool, unid: bool, auth: bool, cdn: bool) -> String {
    let show_all = contract || (!unid && !auth && !cdn);
    let mut sections = Vec::new();
    if show_all {
        sections.push(
            "# Cercis Apps Compact Agent Contract (`cercis docs --contract`)\n\
             \n\
             ## Lifecycle\n\
             1. `cercis deploy --dir . --verify` -> builds frontend (`VITE_BASE_URL` auto-injected), checks `dist/*.html` CDN URLs, pushes assets to `/cercis/<slug>/`, deploys WASI + incremental `migrations/*.unid` onto an isolated CoW preview (`rev<seq>--<slug>`), and replays `tests/*.cirru` automatically.\n\
             2. `cercis promote <slug> <seq>` -> atomic CoW pre-backup + incremental prod migration + switch traffic.\n\
             3. `cercis dev --dir .` (local UnionID + hot-reloading WASI 0.2 + mock auth + Vite proxy) | `cercis cron list|sync|run <slug>` (`:schedules` periodic WASI triggers).\n\
             4. `cercis open [slug] [--revision <seq>]` | `cercis completions zsh` | `cercis template status|upgrade --dir .`.\n\
             5. `cercis rollback <slug>` (code) | `cercis db snapshots/restore <slug>` (data) | `cercis rev prune <slug> --keep 3`.\n\
             \n\
             ## Troubleshooting\n\
             - `cercis doctor <slug> [--revision <seq>]` -> 7-point live check (domain, HTML/CDN asset HEAD, `/api/health`, `/_cercis/auth/ui`, DB tables, recent errors).\n\
             - `cercis trace <slug> <path> [--method GET] [--revision <seq>] [--data '...'] [--app-token cercis_u_...]` -> sends traced request (`x-cercis-request-id`) and automatically fetches matching server WASI stderr/error.\n\
             - `cercis logs <slug> --request-id <id>` / `cercis errors <slug> --request-id <id>`."
                .to_owned(),
        );
    }
    if show_all || unid {
        sections.push(
            "## UnionID Query & Migration Syntax (`--unid`)\n\
             - DDL (in ordered `migrations/001_init.unid`): `type Note =\\n  id int\\n  title text\\ntable notes Note\\n  key id`\n\
             - Read: `from notes | filter id == $id | sort -id | take 20`\n\
             - Insert: `insert notes $row` (parameterized record)\n\
             - Update: `update notes | filter id == $id | set { title = $title }`\n\
             - Delete: `delete notes | filter id == $id` (unfiltered `delete` and `drop table` are blocked by default unless `--allow-destructive`)\n\
             - CLI inspection: `cercis db tables <slug>`, `cercis db query <slug> \"from notes\"` (read-only by default; `--write` Owner/Admin only), `cercis db export <slug> <table>`."
                .to_owned(),
        );
    }
    if show_all || auth {
        sections.push(
            "## Per-App Auth & Managed File Uploads (`--auth`)\n\
             - Endpoints on app domain: `POST /_cercis/auth/{register,login,logout,change-password,qr/issue}`, `GET /_cercis/auth/{me,ui,qr/claim}`.\n\
             - Token: `Bearer cercis_u_...` (isolated per app DB `_cercis_auth_users` / `_cercis_auth_sessions`; platform PATs are rejected).\n\
             - Trusted WASI headers injected by gateway: `x-cercis-user-id`, `x-cercis-user-name`, `x-cercis-user-role`, `x-cercis-request-id`.\n\
             - Owner CLI user management (works even when `allow_signup: false`): `cercis auth create-user|reset-password|set-role|delete-user <slug>`.\n\
             - Managed user file upload presign: `POST /_cercis/files/presign` (`{filename, content_type?, size?}` <= 20 MiB) -> returns COS `PUT` `upload_url` & `cdn_url` under `/cercis/<slug>/uploads/<user_id>/...`."
                .to_owned(),
        );
    }
    if show_all || cdn {
        sections.push(
            "## Global COS / CDN Frontend Assets (`--cdn`)\n\
             - Every app's static assets live under `/cercis/<slug>/...` on the global COS bucket & CDN (`cercis cdn guide <slug>`).\n\
             - `cercis.cirru` recommended `:frontend-cmd`: `\"|calcit calcit.cirru --entry web js && npx vite build --base=${VITE_BASE_URL:-/}\"`.\n\
             - Local `dist/index.html` must reference `https://<cdn>/cercis/<slug>/...`; run `cercis cdn check <slug>` to validate before deploying."
                .to_owned(),
        );
    }
    sections.join("\n\n")
}

async fn resolve_target_endpoint(
    auth: &ResolvedAuth,
    slug: &str,
    revision: Option<u64>,
) -> Result<(String, String, Option<String>, serde_json::Value), String> {
    let app_info = auth
        .api_json(reqwest::Method::GET, &format!("/api/v1/apps/{slug}"), None)
        .await?;
    let health = auth
        .api_json(reqwest::Method::GET, "/api/v1/health", None)
        .await?;
    let base_domain = health["base_domain"].as_str().unwrap_or("apps.localhost");
    let virtual_host = match revision {
        Some(seq) => format!("rev{seq}--{slug}.{base_domain}"),
        None => format!("{slug}.{base_domain}"),
    };
    let is_local_server =
        auth.server_url.contains("127.0.0.1") || auth.server_url.contains("localhost");
    let (target_base_url, vhost_hdr) = if is_local_server {
        (auth.server_url.clone(), Some(virtual_host.clone()))
    } else {
        let scheme = if auth.server_url.starts_with("https://") {
            "https"
        } else {
            "http"
        };
        (format!("{scheme}://{virtual_host}"), None)
    };
    Ok((target_base_url, virtual_host, vhost_hdr, app_info))
}

async fn run_app_doctor(
    auth: &ResolvedAuth,
    slug: &str,
    revision: Option<u64>,
) -> Result<(serde_json::Value, String), String> {
    let (target_base_url, virtual_host, vhost_hdr, app_info) =
        resolve_target_endpoint(auth, slug, revision).await?;
    let active_rev = app_info
        .pointer("/app/active_revision_seq")
        .and_then(serde_json::Value::as_u64);
    let auth_mode = app_info
        .pointer("/app/auth_mode")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("none")
        .to_owned();

    let mut checks: Vec<serde_json::Value> = Vec::new();
    let mut lines: Vec<String> = vec![format!("Cercis Doctor: {slug} ({virtual_host})")];
    let mut all_ok = true;

    let mut push_check = |name: &str, ok: bool, detail: String| {
        if !ok {
            all_ok = false;
        }
        let icon = if ok { "✓" } else { "✗" };
        lines.push(format!("  {icon} {name:<18} {detail}"));
        checks.push(serde_json::json!({
            "check": name,
            "ok": ok,
            "detail": detail,
        }));
    };

    // 1. Revision target presence
    let target_ok = revision.is_some() || active_rev.is_some();
    push_check(
        "revision",
        target_ok,
        match (revision, active_rev) {
            (Some(seq), _) => format!("preview r{seq}"),
            (None, Some(seq)) => format!("production active=r{seq}"),
            (None, None) => {
                "no active production revision (pass --revision <seq> or run `cercis promote`)"
                    .into()
            }
        },
    );

    let send_get = |full_url: String, with_vhost: bool| {
        let mut req = auth.http.get(&full_url);
        if with_vhost && let Some(vh) = &vhost_hdr {
            req = req.header("x-cercis-host", vh);
        }
        req
    };

    // 2. Live homepage HTML & 3. Live CDN Asset HEAD probe
    let mut cdn_urls: Vec<String> = Vec::new();
    let t0 = Instant::now();
    match send_get(format!("{target_base_url}/"), true).send().await {
        Ok(resp) => {
            let st = resp.status().as_u16();
            let served_rev = resp
                .headers()
                .get("x-cercis-revision")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("-")
                .to_owned();
            let body = resp.text().await.unwrap_or_default();
            let ms = t0.elapsed().as_millis();
            push_check(
                "homepage",
                (200..400).contains(&st),
                format!("HTTP {st} ({served_rev}, {ms}ms, {} bytes)", body.len()),
            );
            for marker in ["src=\"https://", "href=\"https://"] {
                let mut rest = body.as_str();
                while let Some(idx) = rest.find(marker) {
                    let after = &rest[idx + marker.len() - 8..];
                    if let Some(end) = after.find('"') {
                        let candidate = &after[..end];
                        if (candidate.ends_with(".js")
                            || candidate.ends_with(".mjs")
                            || candidate.ends_with(".css"))
                            && !cdn_urls.contains(&candidate.to_owned())
                        {
                            cdn_urls.push(candidate.to_owned());
                        }
                        rest = &after[end..];
                    } else {
                        break;
                    }
                }
            }
        }
        Err(e) => push_check("homepage", false, format!("request failed: {e}")),
    }

    if !cdn_urls.is_empty() {
        let mut cdn_ok_cnt = 0usize;
        let mut cdn_errs = Vec::new();
        for u in cdn_urls.iter().take(8) {
            match auth.http.head(u).send().await {
                Ok(r) if r.status().is_success() => cdn_ok_cnt += 1,
                Ok(r) => cdn_errs.push(format!("{u} -> HTTP {}", r.status().as_u16())),
                Err(e) => cdn_errs.push(format!("{u} -> {e}")),
            }
        }
        push_check(
            "cdn_assets",
            cdn_errs.is_empty(),
            if cdn_errs.is_empty() {
                format!(
                    "{cdn_ok_cnt}/{} asset(s) reachable (HTTP 200)",
                    cdn_urls.len()
                )
            } else {
                cdn_errs.join("; ")
            },
        );
    }

    // 4. Live WASI /api/health probe
    let t1 = Instant::now();
    match send_get(format!("{target_base_url}/api/health"), true)
        .send()
        .await
    {
        Ok(resp) => {
            let st = resp.status().as_u16();
            let req_id = resp
                .headers()
                .get("x-cercis-request-id")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("-")
                .to_owned();
            let ms = t1.elapsed().as_millis();
            push_check(
                "wasi_health",
                st == 200,
                format!("HTTP {st} ({ms}ms, req={req_id})"),
            );
        }
        Err(e) => push_check("wasi_health", false, format!("request failed: {e}")),
    }

    // 5. Auth UI probe when enabled
    if auth_mode == "cercis_users" {
        match send_get(format!("{target_base_url}/_cercis/auth/ui"), true)
            .send()
            .await
        {
            Ok(resp) => {
                let st = resp.status().as_u16();
                push_check("app_auth", st == 200, format!("/_cercis/auth/ui HTTP {st}"));
            }
            Err(e) => push_check("app_auth", false, format!("auth ui probe failed: {e}")),
        }
    }

    // 6. UnionID DB tables check
    let db_url = match revision {
        Some(seq) => format!("/api/v1/apps/{slug}/db/tables?revision={seq}"),
        None => format!("/api/v1/apps/{slug}/db/tables"),
    };
    match auth.api_json(reqwest::Method::GET, &db_url, None).await {
        Ok(db_res) => {
            let db_name = db_res["db_name"].as_str().unwrap_or("-");
            let cnt = db_res["tables"].as_array().map_or(0, Vec::len);
            push_check("database", true, format!("{db_name} ({cnt} user table(s))"));
        }
        Err(e) => push_check("database", false, e),
    }

    // 7. Recent errors check
    let err_res = auth
        .api_json(
            reqwest::Method::GET,
            &format!("/api/v1/apps/{slug}/errors?limit=5"),
            None,
        )
        .await
        .ok();
    let recent_errors = err_res
        .as_ref()
        .and_then(|v| v["errors"].as_array())
        .cloned()
        .unwrap_or_default();
    push_check(
        "recent_errors",
        recent_errors.is_empty(),
        if recent_errors.is_empty() {
            "0 recent error(s)".into()
        } else {
            format!(
                "{} recent error(s) (run `cercis errors {slug}`)",
                recent_errors.len()
            )
        },
    );

    let report = serde_json::json!({
        "ok": all_ok,
        "slug": slug,
        "target_host": virtual_host,
        "revision": revision,
        "checks": checks,
        "recent_errors": recent_errors,
    });
    Ok((report, lines.join("\n")))
}

#[allow(clippy::too_many_arguments)]
async fn run_app_trace(
    auth: &ResolvedAuth,
    slug: &str,
    path: &str,
    method: &str,
    revision: Option<u64>,
    data: Option<&str>,
    extra_headers: &[String],
    app_token: Option<&str>,
) -> Result<(serde_json::Value, String), String> {
    let (target_base_url, virtual_host, vhost_hdr, _) =
        resolve_target_endpoint(auth, slug, revision).await?;
    let clean_path = if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("/{path}")
    };
    let http_method = reqwest::Method::from_bytes(method.trim().to_ascii_uppercase().as_bytes())
        .map_err(|e| format!("invalid HTTP method '{method}': {e}"))?;
    let trace_id = format!(
        "trc_{}",
        &sha256_hex(format!("{slug}:{clean_path}:{}", cercis_core::now_ms()).as_bytes())[..12]
    );

    let url = format!("{target_base_url}{clean_path}");
    let mut req = auth
        .http
        .request(http_method.clone(), &url)
        .header("x-cercis-request-id", &trace_id);
    if let Some(vh) = &vhost_hdr {
        req = req.header("x-cercis-host", vh);
    }
    if let Some(tok) = app_token {
        req = req.bearer_auth(tok);
    }
    for raw_h in extra_headers {
        if let Some((k, v)) = raw_h.split_once(':') {
            req = req.header(k.trim(), v.trim());
        }
    }
    if let Some(body) = data {
        req = req
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body.to_owned());
    }

    let started = Instant::now();
    let resp = req
        .send()
        .await
        .map_err(|e| format!("trace request failed: {e}"))?;
    let elapsed_ms = started.elapsed().as_millis() as u64;
    let status = resp.status().as_u16();
    let served_rev = resp
        .headers()
        .get("x-cercis-revision")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("-")
        .to_owned();
    let resp_req_id = resp
        .headers()
        .get("x-cercis-request-id")
        .and_then(|v| v.to_str().ok())
        .unwrap_or(&trace_id)
        .to_owned();
    let body_text = resp.text().await.unwrap_or_default();
    let body_preview: String = body_text.chars().take(600).collect();

    let logs_res = auth
        .api_json(
            reqwest::Method::GET,
            &format!("/api/v1/apps/{slug}/logs?request_id={resp_req_id}&limit=5"),
            None,
        )
        .await
        .ok();
    let errs_res = auth
        .api_json(
            reqwest::Method::GET,
            &format!("/api/v1/apps/{slug}/errors?request_id={resp_req_id}&limit=5"),
            None,
        )
        .await
        .ok();
    let matched_logs = logs_res
        .as_ref()
        .and_then(|v| v["logs"].as_array())
        .cloned()
        .unwrap_or_default();
    let matched_errors = errs_res
        .as_ref()
        .and_then(|v| v["errors"].as_array())
        .cloned()
        .unwrap_or_default();

    let mut summary = format!(
        "TRACE {} {virtual_host}{clean_path} -> HTTP {status} ({served_rev}, {elapsed_ms}ms, req={resp_req_id})\n  body: {body_preview}",
        http_method
    );
    for l in &matched_logs {
        let stderr = l["stderr"].as_str().unwrap_or("").trim();
        let dur = l["duration_ms"].as_u64().unwrap_or(0);
        summary.push_str(&format!("\n  wasi_log: duration={dur}ms"));
        if !stderr.is_empty() {
            summary.push_str(&format!(" stderr={stderr}"));
        }
    }
    for e in &matched_errors {
        let src = e["source"].as_str().unwrap_or("-");
        let msg = e["message"].as_str().unwrap_or("").trim();
        summary.push_str(&format!("\n  error[{src}]: {msg}"));
    }

    let report = serde_json::json!({
        "ok": (200..400).contains(&status),
        "slug": slug,
        "target_host": virtual_host,
        "method": http_method.as_str(),
        "path": clean_path,
        "status": status,
        "served_revision": served_rev,
        "request_id": resp_req_id,
        "latency_ms": elapsed_ms,
        "body_preview": body_preview,
        "runtime_logs": matched_logs,
        "errors": matched_errors,
    });
    Ok((report, summary))
}
