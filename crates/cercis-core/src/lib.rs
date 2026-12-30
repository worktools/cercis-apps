//! Core domain models, slug/host routing rules, RBAC, AEAD secret sealing,
//! password hashing, and `cercis.cirru` (Cirru EDN) / `cercis.toml` manifest parsing.

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use argon2::Argon2;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chacha20::ChaCha20;
use chacha20::cipher::{KeyIvInit, StreamCipher};
use cirru_edn::Edn;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

pub mod cos;
pub mod testing;

pub use cos::{
    CosCdnConfig, CosPresignedUpload, DEFAULT_COS_BUCKET, DEFAULT_COS_PREFIX, DEFAULT_COS_REGION,
    DEFAULT_COS_SUBACCOUNT, HtmlCdnCheckReport, HtmlPathIssue, HtmlPathIssueKind, ServerFileConfig,
    encode_object_key_path, format_cdn_build_guidance, inspect_html_cdn_paths,
    normalize_cos_prefix, rewrite_html_cdn_assets, sanitize_relative_asset_path,
};

pub use testing::{
    BehaviorScenario, BehaviorStep, DestructiveMigrationFinding, MigrationDiffReport,
    TableRowDelta, detect_destructive_migrations, eval_behavior_assertion, interpolate_json_value,
    interpolate_vars, json_partial_match, resolve_json_path,
};

/// Reserved subdomains that cannot be used as application slugs.
pub const RESERVED_APP_SLUGS: &[&str] = &[
    "admin",
    "api",
    "app",
    "apps",
    "auth",
    "cercis",
    "console",
    "dashboard",
    "docs",
    "health",
    "internal",
    "login",
    "mail",
    "metrics",
    "static",
    "status",
    "system",
    "www",
];

/// Structured platform error with a machine-readable code.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CercisError {
    pub code: String,
    pub message: String,
}

impl CercisError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }

    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::new("E_BAD_REQUEST", message)
    }

    pub fn unauthorized(message: impl Into<String>) -> Self {
        Self::new("E_UNAUTHORIZED", message)
    }

    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::new("E_FORBIDDEN", message)
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new("E_NOT_FOUND", message)
    }

    pub fn conflict(message: impl Into<String>) -> Self {
        Self::new("E_CONFLICT", message)
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new("E_INTERNAL", message)
    }
}

impl fmt::Display for CercisError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for CercisError {}

pub type Result<T> = std::result::Result<T, CercisError>;

/// Return current UTC timestamp in milliseconds.
pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

/// Compute lowercase hex SHA-256 digest of bytes.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let out = hasher.finalize();
    out.iter().map(|b| format!("{b:02x}")).collect()
}

/// Validate an application slug:
/// - 2..=48 characters
/// - lowercase ASCII alphanumeric with single hyphens (`^[a-z0-9]+(-[a-z0-9]+)*$`)
/// - strictly forbids double hyphens `--` (reserved for `r<seq>--<slug>` preview hosts)
/// - rejects reserved platform names.
pub fn validate_app_slug(slug: &str) -> Result<()> {
    if !(2..=48).contains(&slug.len()) {
        return Err(CercisError::bad_request(
            "app slug must be between 2 and 48 characters",
        ));
    }
    if slug.contains("--") {
        return Err(CercisError::bad_request(
            "app slug must not contain '--' (reserved for r<seq>--<slug> preview routing)",
        ));
    }
    if slug.starts_with('-') || slug.ends_with('-') {
        return Err(CercisError::bad_request(
            "app slug must not start or end with '-'",
        ));
    }
    if !slug
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(CercisError::bad_request(
            "app slug must match ^[a-z0-9]+(-[a-z0-9]+)*$",
        ));
    }
    if RESERVED_APP_SLUGS.contains(&slug) {
        return Err(CercisError::bad_request(format!(
            "app slug '{slug}' is reserved by the platform"
        )));
    }
    Ok(())
}

/// Target resolved from an incoming HTTP `Host` header relative to `base_domain`
/// (for example `base_domain = "apps.topix.im"`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostRoute {
    /// Control plane UI & `/api/v1/*` (`apps.topix.im` or bare IP/localhost fallback).
    ControlPlane,
    /// Active production revision of an app (`<slug>.apps.topix.im`).
    ActiveApp { slug: String },
    /// Specific snapshot revision preview (`r<seq>--<slug>.apps.topix.im`).
    RevisionPreview { slug: String, revision_seq: u64 },
}

/// Classify an HTTP `Host` header (with optional `:port`) against `base_domain`.
///
/// Single-level wildcard rule (compatible with `*.apps.<root>` TLS certificates):
/// - `<base_domain>` -> [`HostRoute::ControlPlane`]
/// - `r<seq>--<slug>.<base_domain>` -> [`HostRoute::RevisionPreview`]
/// - `<slug>.<base_domain>` -> [`HostRoute::ActiveApp`]
pub fn classify_host(raw_host: &str, base_domain: &str) -> Result<HostRoute> {
    classify_host_with_consoles(raw_host, base_domain, &[])
}

/// Classify an HTTP `Host` header against `base_domain` and additional explicit
/// `console_hosts` (for example `base_domain = "apps.topix.im"` and
/// `console_hosts = ["cercis.topix.im", "apps.topix.im"]`).
pub fn classify_host_with_consoles(
    raw_host: &str,
    base_domain: &str,
    console_hosts: &[String],
) -> Result<HostRoute> {
    let host = strip_port(raw_host)
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let base = strip_port(base_domain)
        .trim_end_matches('.')
        .to_ascii_lowercase();

    let is_extra_console = console_hosts.iter().any(|candidate| {
        strip_port(candidate)
            .trim_end_matches('.')
            .eq_ignore_ascii_case(&host)
    });

    if host.is_empty()
        || host == base
        || is_extra_console
        || host == "localhost"
        || host == "127.0.0.1"
    {
        return Ok(HostRoute::ControlPlane);
    }

    let suffix = format!(".{base}");
    let Some(label) = host.strip_suffix(&suffix) else {
        return Err(CercisError::not_found(format!(
            "unrecognized host '{host}' (expected '{base}' or '*.{base}')"
        )));
    };
    if label.is_empty() || label.contains('.') {
        return Err(CercisError::bad_request(format!(
            "multi-level subdomain '{host}' is not covered by single-level wildcard '*.{base}'"
        )));
    }

    if let Some((rev_part, slug_part)) = label.split_once("--") {
        // Canonical format is `rev<number>--<slug>` so `--` never lands at label positions 3-4
        // (RFC 5891 IDNA2008 R-LDH reserves `??--*` for Punycode such as `xn--`).
        let seq_str = rev_part
            .strip_prefix("rev")
            .or_else(|| rev_part.strip_prefix('r'))
            .ok_or_else(|| {
                CercisError::bad_request(format!(
                    "invalid preview revision prefix '{rev_part}': expected 'rev<number>--<slug>'"
                ))
            })?;
        let seq: u64 = seq_str.parse().map_err(|_| {
            CercisError::bad_request(format!("invalid preview revision number '{rev_part}'"))
        })?;
        if seq == 0 {
            return Err(CercisError::bad_request(
                "revision sequence number must be >= 1",
            ));
        }
        validate_app_slug(slug_part)?;
        return Ok(HostRoute::RevisionPreview {
            slug: slug_part.to_owned(),
            revision_seq: seq,
        });
    }

    validate_app_slug(label)?;
    Ok(HostRoute::ActiveApp {
        slug: label.to_owned(),
    })
}

fn strip_port(host: &str) -> &str {
    if let Some(bracketed) = host.strip_prefix('[')
        && let Some((inside, _)) = bracketed.split_once(']')
    {
        return inside;
    }
    host.split_once(':').map_or(host, |(h, _)| h)
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum UserRole {
    Admin,
    Member,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserRecord {
    pub id: u64,
    pub username: String,
    pub email: String,
    pub password_hash: String,
    pub role: UserRole,
    pub sso_provider: Option<String>,
    pub sso_subject: Option<String>,
    pub disabled: bool,
    pub created_at_ms: i64,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum AppMemberRole {
    Viewer,
    Maintainer,
    Owner,
}

impl AppMemberRole {
    pub fn can_deploy(self) -> bool {
        matches!(self, Self::Maintainer | Self::Owner)
    }

    pub fn can_promote_without_approval(self) -> bool {
        matches!(self, Self::Owner)
    }

    pub fn can_manage_members(self) -> bool {
        matches!(self, Self::Owner)
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AppAuthMode {
    /// No built-in `/_cercis/auth/*` endpoints; app is public or manages its own auth.
    #[default]
    None,
    /// Built-in per-app end-user auth hosted at `/_cercis/auth/*` backed by `_cercis_auth_users`
    /// and `_cercis_auth_sessions` in the app's own UnionID database (isolated from platform admin).
    CercisUsers,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AppApiProtect {
    /// Strip spoofed `x-cercis-user-*` headers and inject verified identity when Bearer token is present.
    #[default]
    Optional,
    /// Require a valid `cercis_u_` Bearer token on `/api/*` (except `/api/health`); return 401 otherwise.
    Required,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppRecord {
    pub id: u64,
    pub slug: String,
    pub name: String,
    pub owner_id: u64,
    pub active_revision_seq: Option<u64>,
    pub prod_db_name: String,
    pub prod_db_token_enc: String,
    pub api_prefix: String,
    pub allowed_egress_origins: Vec<String>,
    #[serde(default)]
    pub env_vars_enc: BTreeMap<String, String>,
    pub require_approval: bool,
    #[serde(default)]
    pub require_verified: bool,
    #[serde(default)]
    pub auth_mode: AppAuthMode,
    #[serde(default = "default_true_bool")]
    pub auth_allow_signup: bool,
    #[serde(default)]
    pub auth_protect_api: AppApiProtect,
    /// Periodic WASI HTTP trigger schedules synced from `cercis.cirru` or `/api/v1/apps/{slug}/schedules`.
    #[serde(default)]
    pub schedules: Vec<AppSchedule>,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

/// A lightweight periodic HTTP trigger for an app's active WASI component (scale-to-zero friendly).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppSchedule {
    pub name: String,
    /// Interval in seconds (minimum 30s; parsed from e.g. `"5m"`, `"1h"`, `"24h"` or integer seconds).
    pub every_secs: u64,
    /// Target path invoked on the WASI component (defaults to `/_cercis/cron/<name>`).
    pub path: String,
    /// HTTP method (`POST` by default).
    #[serde(default = "default_cron_method")]
    pub method: String,
    #[serde(default = "default_true_bool")]
    pub enabled: bool,
    #[serde(default)]
    pub last_run_at_ms: Option<i64>,
    #[serde(default)]
    pub last_status: Option<u16>,
    #[serde(default)]
    pub last_error: Option<String>,
}

fn default_cron_method() -> String {
    "POST".to_owned()
}

/// Parse a human interval string such as `"30s"`, `"5m"`, `"1h"`, `"24h"`, `"7d"` into seconds.
pub fn parse_interval_secs(raw: &str) -> Result<u64> {
    let s = raw.trim().to_ascii_lowercase();
    if s.is_empty() {
        return Err(CercisError::bad_request(
            "schedule interval cannot be empty",
        ));
    }
    let (num_str, mult) = if let Some(n) = s.strip_suffix('s') {
        (n, 1_u64)
    } else if let Some(n) = s.strip_suffix('m') {
        (n, 60_u64)
    } else if let Some(n) = s.strip_suffix('h') {
        (n, 3600_u64)
    } else if let Some(n) = s.strip_suffix('d') {
        (n, 86400_u64)
    } else {
        (s.as_str(), 1_u64)
    };
    let n: u64 = num_str.parse().map_err(|_| {
        CercisError::bad_request(format!(
            "invalid schedule interval '{raw}': use e.g. '60s', '5m', '1h', '24h'"
        ))
    })?;
    let secs = n
        .checked_mul(mult)
        .ok_or_else(|| CercisError::bad_request("schedule interval overflow"))?;
    if secs < 30 {
        return Err(CercisError::bad_request(format!(
            "schedule interval '{raw}' ({secs}s) is too frequent; minimum is 30s"
        )));
    }
    Ok(secs)
}

pub fn validate_schedule_name(name: &str) -> Result<()> {
    let n = name.trim();
    if !(1..=48).contains(&n.len())
        || !n
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    {
        return Err(CercisError::bad_request(format!(
            "invalid schedule name '{name}': use 1..=48 lowercase alphanumeric, '-' or '_'"
        )));
    }
    Ok(())
}

fn default_true_bool() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppMemberRecord {
    pub app_id: u64,
    pub user_id: u64,
    pub username: String,
    pub role: AppMemberRole,
    pub created_at_ms: i64,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RevisionStatus {
    Ready,
    Active,
    Archived,
    Expired,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RevisionDbMode {
    SharedProd,
    ForkedPreview,
}

/// Ordered, checksummed database migration script attached to a Revision.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MigrationScript {
    pub name: String,
    pub sha256: String,
    pub source: String,
}

impl MigrationScript {
    /// Build a checksummed migration script from a file name and UTF-8 UnionID query source.
    pub fn from_source(name: impl Into<String>, source: impl Into<String>) -> Self {
        let name = name.into();
        let source = source.into();
        let digest = Sha256::digest(source.as_bytes());
        let sha256 = digest.iter().map(|b| format!("{b:02x}")).collect();
        Self {
            name,
            sha256,
            source,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevisionRecord {
    pub id: u64,
    pub app_id: u64,
    pub app_slug: String,
    pub seq: u64,
    pub status: RevisionStatus,
    pub summary: String,
    pub frontend_sha256: Option<String>,
    /// Static asset paths offloaded to COS/CDN (`rel_path` -> `object_key` under `cercis/...`).
    #[serde(default)]
    pub cdn_assets: BTreeMap<String, String>,
    pub wasm_sha256: Option<String>,
    pub migration_source: Option<String>,
    #[serde(default)]
    pub migrations: Vec<MigrationScript>,
    pub db_mode: RevisionDbMode,
    pub db_name: String,
    pub db_token_enc: String,
    pub clone_mode: String,
    pub pinned: bool,
    #[serde(default)]
    pub verified: bool,
    #[serde(default)]
    pub verified_at_ms: Option<i64>,
    #[serde(default)]
    pub verify_summary: Option<String>,
    #[serde(default)]
    pub pre_promote_backup_db: Option<String>,
    #[serde(default)]
    pub migration_diff: Option<MigrationDiffReport>,
    pub expires_at_ms: Option<i64>,
    pub created_by: u64,
    pub created_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiTokenRecord {
    pub id: u64,
    pub user_id: u64,
    pub name: String,
    pub token_prefix: String,
    pub token_hmac: String,
    pub expires_at_ms: Option<i64>,
    pub created_at_ms: i64,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CliDeviceAuthStatus {
    Pending,
    Approved,
    Consumed,
    Expired,
}

/// Ephemeral browser-authorized CLI login session (`cercis login`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CliDeviceSessionRecord {
    pub device_code: String,
    pub user_code: String,
    pub client_label: String,
    pub callback_url: Option<String>,
    pub status: CliDeviceAuthStatus,
    pub approved_user_id: Option<u64>,
    pub approved_username: Option<String>,
    pub issued_token_enc: Option<String>,
    pub created_at_ms: i64,
    pub expires_at_ms: i64,
}

/// Generate a `(device_code, human_user_code)` pair for `cercis login`, e.g. `("dev_...", "K7M9-P4X2")`.
pub fn generate_cli_device_codes() -> Result<(String, String)> {
    const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let mut raw_dev = [0_u8; 24];
    let mut raw_usr = [0_u8; 8];
    getrandom::fill(&mut raw_dev)
        .map_err(|e| CercisError::internal(format!("generate device code: {e}")))?;
    getrandom::fill(&mut raw_usr)
        .map_err(|e| CercisError::internal(format!("generate user code: {e}")))?;
    let device_code = format!("cercis_dev_{}", URL_SAFE_NO_PAD.encode(raw_dev));
    let mut chars = String::with_capacity(9);
    for (idx, byte) in raw_usr.iter().enumerate() {
        if idx == 4 {
            chars.push('-');
        }
        chars.push(ALPHABET[(*byte as usize) % ALPHABET.len()] as char);
    }
    Ok((device_code, chars))
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalStatus {
    Pending,
    Approved,
    Rejected,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalRequestRecord {
    pub id: u64,
    pub app_id: u64,
    pub app_slug: String,
    pub revision_seq: u64,
    pub requester_id: u64,
    pub reviewer_id: Option<u64>,
    pub status: ApprovalStatus,
    pub comment: String,
    pub created_at_ms: i64,
    pub decided_at_ms: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditLogRecord {
    pub id: u64,
    pub actor_id: u64,
    pub app_slug: Option<String>,
    pub action: String,
    pub target: String,
    pub detail: String,
    pub created_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppRuntimeLogEntry {
    pub timestamp_ms: i64,
    #[serde(default)]
    pub request_id: Option<String>,
    pub revision_seq: u64,
    pub method: String,
    pub path: String,
    pub status: u16,
    pub duration_ms: u64,
    pub stderr: String,
}

/// Aggregated error event from WASI 5xx responses, WASI guest traps, or frontend JS telemetry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppErrorLogEntry {
    pub timestamp_ms: i64,
    #[serde(default)]
    pub request_id: Option<String>,
    pub app_slug: String,
    pub revision_seq: u64,
    /// `"wasi_5xx"`, `"wasi_trap"`, `"wasi_timeout"`, or `"client_js"`.
    pub source: String,
    pub method: String,
    pub path: String,
    pub status: u16,
    pub message: String,
}

/// Return `true` when a UnionID query string contains only read-only (`from ...`) pipelines
/// and no DDL or data-mutation statements (`insert`, `update`, `delete`, `drop`, `truncate`, `table`, `type`).
pub fn is_read_only_unid_query(query: &str) -> bool {
    let mut has_statement = false;
    for raw_line in query.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with("--")
            || trimmed.starts_with('#')
            || trimmed.starts_with("//")
        {
            continue;
        }
        has_statement = true;
        for segment in trimmed.split('|') {
            let first = segment
                .split_whitespace()
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();
            if matches!(
                first.as_str(),
                "insert"
                    | "update"
                    | "delete"
                    | "drop"
                    | "truncate"
                    | "table"
                    | "type"
                    | "create"
                    | "alter"
            ) {
                return false;
            }
        }
    }
    has_statement
}

/// Project manifest (`cercis.cirru` or `cercis.toml`) placed in an application repository.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CercisManifest {
    pub app: ManifestAppSection,
    #[serde(default)]
    pub build: ManifestBuildSection,
    #[serde(default)]
    pub test: ManifestTestSection,
    #[serde(default)]
    pub auth: ManifestAuthSection,
    #[serde(default)]
    pub runtime: ManifestRuntimeSection,
    #[serde(default)]
    pub schedules: Vec<ManifestScheduleEntry>,
}

/// Declarative schedule entry in `cercis.cirru` (`:schedules`) or `cercis.toml` (`[[schedules]]`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ManifestScheduleEntry {
    pub name: String,
    /// Human interval string (e.g. `"5m"`, `"1h"`, `"24h"`).
    #[serde(default)]
    pub every: Option<String>,
    /// Explicit interval in seconds (>= 30).
    #[serde(default)]
    pub every_secs: Option<u64>,
    /// Optional path (defaults to `/_cercis/cron/<name>`).
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default = "default_cron_method")]
    pub method: String,
    #[serde(default = "default_true_bool")]
    pub enabled: bool,
}

impl ManifestScheduleEntry {
    pub fn to_app_schedule(&self) -> Result<AppSchedule> {
        validate_schedule_name(&self.name)?;
        let secs = match (&self.every, self.every_secs) {
            (Some(s), _) => parse_interval_secs(s)?,
            (None, Some(n)) => {
                if n < 30 {
                    return Err(CercisError::bad_request(format!(
                        "schedule '{}' every_secs={n} is below minimum 30s",
                        self.name
                    )));
                }
                n
            }
            (None, None) => {
                return Err(CercisError::bad_request(format!(
                    "schedule '{}' requires :every (e.g. |1h) or :every-secs",
                    self.name
                )));
            }
        };
        let path = self
            .path
            .clone()
            .unwrap_or_else(|| format!("/_cercis/cron/{}", self.name));
        if !path.starts_with('/') {
            return Err(CercisError::bad_request(format!(
                "schedule '{}' path '{}' must start with '/'",
                self.name, path
            )));
        }
        let method = self.method.trim().to_ascii_uppercase();
        if !matches!(method.as_str(), "GET" | "POST" | "PUT" | "PATCH" | "DELETE") {
            return Err(CercisError::bad_request(format!(
                "schedule '{}' has invalid HTTP method '{}'",
                self.name, self.method
            )));
        }
        Ok(AppSchedule {
            name: self.name.clone(),
            every_secs: secs,
            path,
            method,
            enabled: self.enabled,
            last_run_at_ms: None,
            last_status: None,
            last_error: None,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestAuthSection {
    #[serde(default)]
    pub mode: AppAuthMode,
    #[serde(default = "default_true_bool")]
    pub allow_signup: bool,
    #[serde(default)]
    pub protect_api: AppApiProtect,
}

impl Default for ManifestAuthSection {
    fn default() -> Self {
        Self {
            mode: AppAuthMode::None,
            allow_signup: true,
            protect_api: AppApiProtect::Optional,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManifestAppSection {
    pub slug: String,
    pub name: Option<String>,
    #[serde(default = "default_api_prefix")]
    pub api_prefix: String,
}

fn default_api_prefix() -> String {
    "/api/".to_owned()
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ManifestBuildSection {
    pub frontend_cmd: Option<String>,
    pub frontend_dir: Option<String>,
    pub wasm_cmd: Option<String>,
    pub wasm_file: Option<String>,
    pub migrations_dir: Option<String>,
    pub migration_file: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ManifestTestSection {
    pub local_cmd: Option<String>,
    pub health_path: Option<String>,
    pub expect_status: Option<u16>,
    pub smoke_cmd: Option<String>,
    pub scenarios_dir: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ManifestRuntimeSection {
    #[serde(default)]
    pub allowed_egress_origins: Vec<String>,
}

impl CercisManifest {
    pub fn parse_toml(source: &str) -> Result<Self> {
        let manifest: Self = toml::from_str(source)
            .map_err(|err| CercisError::bad_request(format!("invalid cercis.toml: {err}")))?;
        validate_app_slug(&manifest.app.slug)?;
        Ok(manifest)
    }

    /// Parse a `cercis.cirru` manifest written in Cirru EDN (accepts kebab-case and snake_case keys).
    pub fn parse_cirru_edn(source: &str) -> Result<Self> {
        let root = cirru_edn::parse(source)
            .map_err(|err| CercisError::bad_request(format!("invalid cercis.cirru: {err}")))?;
        let app_edn = edn_map_get(&root, &["app"])
            .ok_or_else(|| CercisError::bad_request("invalid cercis.cirru: missing :app map"))?;
        let slug = edn_opt_string(app_edn, &["slug"])?
            .ok_or_else(|| CercisError::bad_request("invalid cercis.cirru: missing :app/:slug"))?;
        validate_app_slug(&slug)?;
        let app = ManifestAppSection {
            slug,
            name: edn_opt_string(app_edn, &["name"])?,
            api_prefix: edn_opt_string(app_edn, &["api-prefix", "api_prefix"])?
                .unwrap_or_else(default_api_prefix),
        };

        let build = if let Some(b) = edn_map_get(&root, &["build"]) {
            ManifestBuildSection {
                frontend_cmd: edn_opt_string(b, &["frontend-cmd", "frontend_cmd"])?,
                frontend_dir: edn_opt_string(b, &["frontend-dir", "frontend_dir"])?,
                wasm_cmd: edn_opt_string(b, &["wasm-cmd", "wasm_cmd"])?,
                wasm_file: edn_opt_string(b, &["wasm-file", "wasm_file"])?,
                migrations_dir: edn_opt_string(b, &["migrations-dir", "migrations_dir"])?,
                migration_file: edn_opt_string(b, &["migration-file", "migration_file"])?,
            }
        } else {
            ManifestBuildSection::default()
        };

        let test = if let Some(t) = edn_map_get(&root, &["test"]) {
            let expect_status = match edn_map_get(t, &["expect-status", "expect_status"]) {
                Some(Edn::Number(n)) if *n >= 100.0 && *n <= 599.0 && n.fract() == 0.0 => {
                    Some(*n as u16)
                }
                Some(Edn::Nil) | None => None,
                Some(other) => {
                    return Err(CercisError::bad_request(format!(
                        "invalid cercis.cirru: :expect-status must be an HTTP status integer, got {other}"
                    )));
                }
            };
            ManifestTestSection {
                local_cmd: edn_opt_string(t, &["local-cmd", "local_cmd"])?,
                health_path: edn_opt_string(t, &["health-path", "health_path"])?,
                expect_status,
                smoke_cmd: edn_opt_string(t, &["smoke-cmd", "smoke_cmd"])?,
                scenarios_dir: edn_opt_string(t, &["scenarios-dir", "scenarios_dir"])?,
            }
        } else {
            ManifestTestSection::default()
        };

        let auth = if let Some(a) = edn_map_get(&root, &["auth"]) {
            let mode = match edn_opt_string_or_tag(a, &["mode"])?.as_deref() {
                None | Some("none") => AppAuthMode::None,
                Some("cercis-users") | Some("cercis_users") => AppAuthMode::CercisUsers,
                Some(other) => {
                    return Err(CercisError::bad_request(format!(
                        "invalid cercis.cirru: :auth/:mode must be 'none' or 'cercis-users', got '{other}'"
                    )));
                }
            };
            let allow_signup = match edn_map_get(a, &["allow-signup", "allow_signup"]) {
                None | Some(Edn::Nil) => true,
                Some(Edn::Bool(b)) => *b,
                Some(other) => {
                    return Err(CercisError::bad_request(format!(
                        "invalid cercis.cirru: :auth/:allow-signup expects bool, got {other}"
                    )));
                }
            };
            let protect_api = match edn_opt_string_or_tag(a, &["protect-api", "protect_api"])?
                .as_deref()
            {
                None | Some("optional") => AppApiProtect::Optional,
                Some("required") => AppApiProtect::Required,
                Some(other) => {
                    return Err(CercisError::bad_request(format!(
                        "invalid cercis.cirru: :auth/:protect-api must be 'optional' or 'required', got '{other}'"
                    )));
                }
            };
            ManifestAuthSection {
                mode,
                allow_signup,
                protect_api,
            }
        } else {
            ManifestAuthSection::default()
        };

        let runtime = if let Some(r) = edn_map_get(&root, &["runtime"]) {
            let allowed_egress_origins = match edn_map_get(
                r,
                &["allowed-egress-origins", "allowed_egress_origins"],
            ) {
                Some(Edn::List(list)) => {
                    let mut out = Vec::with_capacity(list.len());
                    for item in list.iter() {
                        match item {
                            Edn::Str(s) => out.push(s.to_string()),
                            other => {
                                return Err(CercisError::bad_request(format!(
                                    "invalid cercis.cirru: :allowed-egress-origins expects strings, got {other}"
                                )));
                            }
                        }
                    }
                    out
                }
                Some(Edn::Nil) | None => Vec::new(),
                Some(other) => {
                    return Err(CercisError::bad_request(format!(
                        "invalid cercis.cirru: :allowed-egress-origins expects a list, got {other}"
                    )));
                }
            };
            ManifestRuntimeSection {
                allowed_egress_origins,
            }
        } else {
            ManifestRuntimeSection::default()
        };

        let schedules = if let Some(scheds) = edn_map_get(&root, &["schedules"]) {
            match scheds {
                Edn::List(list) => {
                    let mut out = Vec::with_capacity(list.len());
                    for item in list.iter() {
                        let name = edn_opt_string(item, &["name"])?.ok_or_else(|| {
                            CercisError::bad_request("invalid cercis.cirru: schedule missing :name")
                        })?;
                        let every = edn_opt_string(item, &["every"])?;
                        let every_secs = match edn_map_get(item, &["every-secs", "every_secs"]) {
                            Some(Edn::Number(n)) if *n >= 1.0 && n.fract() == 0.0 => {
                                Some(*n as u64)
                            }
                            Some(Edn::Nil) | None => None,
                            Some(other) => {
                                return Err(CercisError::bad_request(format!(
                                    "invalid cercis.cirru: :every-secs must be a positive integer, got {other}"
                                )));
                            }
                        };
                        let path = edn_opt_string(item, &["path"])?;
                        let method = edn_opt_string_or_tag(item, &["method"])?
                            .unwrap_or_else(default_cron_method);
                        let enabled = match edn_map_get(item, &["enabled"]) {
                            None | Some(Edn::Nil) => true,
                            Some(Edn::Bool(b)) => *b,
                            Some(other) => {
                                return Err(CercisError::bad_request(format!(
                                    "invalid cercis.cirru: schedule :enabled expects bool, got {other}"
                                )));
                            }
                        };
                        let entry = ManifestScheduleEntry {
                            name,
                            every,
                            every_secs,
                            path,
                            method,
                            enabled,
                        };
                        // Validate upfront so invalid schedules fail fast on load.
                        let _ = entry.to_app_schedule()?;
                        out.push(entry);
                    }
                    out
                }
                Edn::Nil => Vec::new(),
                other => {
                    return Err(CercisError::bad_request(format!(
                        "invalid cercis.cirru: :schedules expects a list, got {other}"
                    )));
                }
            }
        } else {
            Vec::new()
        };

        Ok(Self {
            app,
            build,
            test,
            auth,
            runtime,
            schedules,
        })
    }

    /// Format this manifest as idiomatic kebab-case Cirru EDN (`cercis.cirru`).
    pub fn to_cirru_edn(&self) -> Result<String> {
        let mut app_entries = vec![(Edn::tag("slug"), Edn::str(self.app.slug.as_str()))];
        if let Some(name) = &self.app.name {
            app_entries.push((Edn::tag("name"), Edn::str(name.as_str())));
        }
        app_entries.push((
            Edn::tag("api-prefix"),
            Edn::str(self.app.api_prefix.as_str()),
        ));

        let mut build_entries = Vec::new();
        if let Some(v) = &self.build.frontend_cmd {
            build_entries.push((Edn::tag("frontend-cmd"), Edn::str(v.as_str())));
        }
        if let Some(v) = &self.build.frontend_dir {
            build_entries.push((Edn::tag("frontend-dir"), Edn::str(v.as_str())));
        }
        if let Some(v) = &self.build.wasm_cmd {
            build_entries.push((Edn::tag("wasm-cmd"), Edn::str(v.as_str())));
        }
        if let Some(v) = &self.build.wasm_file {
            build_entries.push((Edn::tag("wasm-file"), Edn::str(v.as_str())));
        }
        if let Some(v) = &self.build.migrations_dir {
            build_entries.push((Edn::tag("migrations-dir"), Edn::str(v.as_str())));
        }
        if let Some(v) = &self.build.migration_file {
            build_entries.push((Edn::tag("migration-file"), Edn::str(v.as_str())));
        }

        let mut test_entries = Vec::new();
        if let Some(v) = &self.test.local_cmd {
            test_entries.push((Edn::tag("local-cmd"), Edn::str(v.as_str())));
        }
        if let Some(v) = &self.test.health_path {
            test_entries.push((Edn::tag("health-path"), Edn::str(v.as_str())));
        }
        if let Some(v) = self.test.expect_status {
            test_entries.push((Edn::tag("expect-status"), Edn::Number(f64::from(v))));
        }
        if let Some(v) = &self.test.smoke_cmd {
            test_entries.push((Edn::tag("smoke-cmd"), Edn::str(v.as_str())));
        }
        if let Some(v) = &self.test.scenarios_dir {
            test_entries.push((Edn::tag("scenarios-dir"), Edn::str(v.as_str())));
        }

        let egress_list: Vec<Edn> = self
            .runtime
            .allowed_egress_origins
            .iter()
            .map(|s| Edn::str(s.as_str()))
            .collect();
        let runtime_entries = vec![(
            Edn::tag("allowed-egress-origins"),
            Edn::List(egress_list.into()),
        )];

        let auth_entries = vec![
            (
                Edn::tag("mode"),
                Edn::str(match self.auth.mode {
                    AppAuthMode::None => "none",
                    AppAuthMode::CercisUsers => "cercis-users",
                }),
            ),
            (Edn::tag("allow-signup"), Edn::Bool(self.auth.allow_signup)),
            (
                Edn::tag("protect-api"),
                Edn::str(match self.auth.protect_api {
                    AppApiProtect::Optional => "optional",
                    AppApiProtect::Required => "required",
                }),
            ),
        ];

        let mut root_entries = vec![
            (Edn::tag("app"), Edn::map_from_iter(app_entries)),
            (Edn::tag("build"), Edn::map_from_iter(build_entries)),
            (Edn::tag("test"), Edn::map_from_iter(test_entries)),
            (Edn::tag("auth"), Edn::map_from_iter(auth_entries)),
            (Edn::tag("runtime"), Edn::map_from_iter(runtime_entries)),
        ];
        if !self.schedules.is_empty() {
            let sched_list: Vec<Edn> = self
                .schedules
                .iter()
                .map(|s| {
                    let mut m = vec![(Edn::tag("name"), Edn::str(s.name.as_str()))];
                    if let Some(ev) = &s.every {
                        m.push((Edn::tag("every"), Edn::str(ev.as_str())));
                    } else if let Some(secs) = s.every_secs {
                        m.push((Edn::tag("every-secs"), Edn::Number(secs as f64)));
                    }
                    if let Some(p) = &s.path {
                        m.push((Edn::tag("path"), Edn::str(p.as_str())));
                    }
                    if !s.method.eq_ignore_ascii_case("POST") {
                        m.push((Edn::tag("method"), Edn::str(s.method.as_str())));
                    }
                    if !s.enabled {
                        m.push((Edn::tag("enabled"), Edn::Bool(false)));
                    }
                    Edn::map_from_iter(m)
                })
                .collect();
            root_entries.push((Edn::tag("schedules"), Edn::List(sched_list.into())));
        }
        let root = Edn::map_from_iter(root_entries);

        cirru_edn::format(&root, true)
            .map_err(|err| CercisError::internal(format!("format cercis.cirru: {err}")))
    }

    /// Discover and parse a project manifest from `dir`.
    /// Prefers `cercis.cirru` (Cirru EDN), falls back to `cercis.toml`, and errors if both exist.
    pub fn load_from_dir(dir: &Path) -> Result<Option<(PathBuf, Self)>> {
        let cirru_path = dir.join("cercis.cirru");
        let toml_path = dir.join("cercis.toml");
        match (cirru_path.is_file(), toml_path.is_file()) {
            (true, true) => Err(CercisError::bad_request(format!(
                "both '{}' and '{}' exist; keep only one manifest file",
                cirru_path.display(),
                toml_path.display()
            ))),
            (true, false) => {
                let raw = std::fs::read_to_string(&cirru_path).map_err(|e| {
                    CercisError::bad_request(format!("read '{}': {e}", cirru_path.display()))
                })?;
                Ok(Some((cirru_path, Self::parse_cirru_edn(&raw)?)))
            }
            (false, true) => {
                let raw = std::fs::read_to_string(&toml_path).map_err(|e| {
                    CercisError::bad_request(format!("read '{}': {e}", toml_path.display()))
                })?;
                Ok(Some((toml_path, Self::parse_toml(&raw)?)))
            }
            (false, false) => Ok(None),
        }
    }
}

fn edn_map_get<'a>(edn: &'a Edn, keys: &[&str]) -> Option<&'a Edn> {
    let Edn::Map(map) = edn else {
        return None;
    };
    for key in keys {
        if let Some(v) = map.get(&Edn::tag(*key)) {
            return Some(v);
        }
        if let Some(v) = map.get(&Edn::str(*key)) {
            return Some(v);
        }
    }
    None
}

fn edn_opt_string_or_tag(edn: &Edn, keys: &[&str]) -> Result<Option<String>> {
    match edn_map_get(edn, keys) {
        None | Some(Edn::Nil) => Ok(None),
        Some(Edn::Str(s)) => Ok(Some(s.to_string())),
        Some(Edn::Tag(t)) => Ok(Some(t.arc_str().to_string())),
        Some(other) => Err(CercisError::bad_request(format!(
            "invalid cercis.cirru: key :{} expects string or tag, got {other}",
            keys[0]
        ))),
    }
}

fn edn_opt_string(edn: &Edn, keys: &[&str]) -> Result<Option<String>> {
    match edn_map_get(edn, keys) {
        None | Some(Edn::Nil) => Ok(None),
        Some(Edn::Str(s)) => Ok(Some(s.to_string())),
        Some(other) => Err(CercisError::bad_request(format!(
            "invalid cercis.cirru: key :{} expects string, got {other}",
            keys[0]
        ))),
    }
}

/// Hash a plaintext password with Argon2id.
pub fn hash_password(password: &str) -> Result<String> {
    if password.len() < 8 {
        return Err(CercisError::bad_request(
            "password must be at least 8 characters",
        ));
    }
    let mut salt_bytes = [0_u8; 16];
    getrandom::fill(&mut salt_bytes)
        .map_err(|e| CercisError::internal(format!("generate password salt: {e}")))?;
    let salt = SaltString::encode_b64(&salt_bytes)
        .map_err(|e| CercisError::internal(format!("encode password salt: {e}")))?;
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|hash| hash.to_string())
        .map_err(|e| CercisError::internal(format!("hash password: {e}")))
}

/// Verify a plaintext password against an Argon2id PHC string.
pub fn verify_password(password: &str, phc_hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(phc_hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

/// Authenticated stream-cipher + HMAC-SHA256 Encrypt-then-MAC sealer for database tokens
/// and application secrets stored at rest in `platform_meta.redb`.
#[derive(Clone)]
pub struct SecretSealer {
    enc_key: [u8; 32],
    mac_key: [u8; 32],
}

impl SecretSealer {
    /// Derive independent encryption and MAC keys from an arbitrary master secret string.
    pub fn from_master_secret(master: &str) -> Result<Self> {
        if master.trim().len() < 16 {
            return Err(CercisError::bad_request(
                "master secret must be at least 16 characters",
            ));
        }
        let enc_key = derive_subkey(master.as_bytes(), b"cercis-apps/v1/chacha20-enc");
        let mac_key = derive_subkey(master.as_bytes(), b"cercis-apps/v1/hmac-sha256");
        Ok(Self { enc_key, mac_key })
    }

    pub fn seal(&self, plaintext: &str) -> Result<String> {
        let mut nonce = [0_u8; 12];
        getrandom::fill(&mut nonce)
            .map_err(|e| CercisError::internal(format!("generate seal nonce: {e}")))?;
        let mut buffer = plaintext.as_bytes().to_vec();
        let mut cipher = ChaCha20::new((&self.enc_key).into(), (&nonce).into());
        cipher.apply_keystream(&mut buffer);

        let mut mac =
            HmacSha256::new_from_slice(&self.mac_key).expect("HMAC accepts 32-byte secret");
        mac.update(&nonce);
        mac.update(&buffer);
        let tag = mac.finalize().into_bytes();

        let mut combined = Vec::with_capacity(12 + 32 + buffer.len());
        combined.extend_from_slice(&nonce);
        combined.extend_from_slice(&tag);
        combined.extend_from_slice(&buffer);
        Ok(format!("v1.{}", URL_SAFE_NO_PAD.encode(combined)))
    }

    pub fn open(&self, sealed: &str) -> Result<String> {
        let encoded = sealed
            .strip_prefix("v1.")
            .ok_or_else(|| CercisError::internal("unsupported sealed secret version"))?;
        let raw = URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|_| CercisError::internal("corrupt sealed secret encoding"))?;
        if raw.len() < 44 {
            return Err(CercisError::internal("truncated sealed secret"));
        }
        let nonce: &[u8; 12] = raw[..12]
            .try_into()
            .map_err(|_| CercisError::internal("invalid nonce slice"))?;
        let tag = &raw[12..44];
        let ciphertext = &raw[44..];

        let mut mac =
            HmacSha256::new_from_slice(&self.mac_key).expect("HMAC accepts 32-byte secret");
        mac.update(nonce);
        mac.update(ciphertext);
        mac.verify_slice(tag)
            .map_err(|_| CercisError::internal("sealed secret authentication failed"))?;

        let mut buffer = ciphertext.to_vec();
        let mut cipher = ChaCha20::new((&self.enc_key).into(), nonce.into());
        cipher.apply_keystream(&mut buffer);
        String::from_utf8(buffer)
            .map_err(|_| CercisError::internal("decrypted secret is not valid UTF-8"))
    }

    /// Compute deterministic HMAC-SHA256 hex digest for API bearer token lookup.
    pub fn hash_api_token(&self, token: &str) -> String {
        let mut mac =
            HmacSha256::new_from_slice(&self.mac_key).expect("HMAC accepts 32-byte secret");
        mac.update(b"cercis-api-token:");
        mac.update(token.as_bytes());
        let out = mac.finalize().into_bytes();
        out.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Compute per-application domain-separated HMAC-SHA256 digest for `/_cercis/auth/*`
    /// end-user session tokens so tokens can never cross application or control-plane boundaries.
    pub fn hash_app_user_token(&self, app_id: u64, token: &str) -> String {
        let mut mac =
            HmacSha256::new_from_slice(&self.mac_key).expect("HMAC accepts 32-byte secret");
        mac.update(format!("cercis-app-user-token-v1:{app_id}:").as_bytes());
        mac.update(token.as_bytes());
        let out = mac.finalize().into_bytes();
        out.iter().map(|b| format!("{b:02x}")).collect()
    }
}

fn derive_subkey(master: &[u8], context: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(context).expect("HMAC accepts arbitrary key length");
    mac.update(master);
    mac.finalize().into_bytes().into()
}

/// Generate a new URL-safe personal access token (`cercis_pat_<random>`).
pub fn generate_api_token() -> Result<(String, String)> {
    let mut bytes = [0_u8; 32];
    getrandom::fill(&mut bytes)
        .map_err(|e| CercisError::internal(format!("generate API token: {e}")))?;
    let full = format!("cercis_pat_{}", URL_SAFE_NO_PAD.encode(bytes));
    let prefix = full.chars().take(18).collect::<String>();
    Ok((full, prefix))
}

/// Generate a per-app end-user session token (`cercis_u_<random>`) isolated from platform admin tokens.
pub fn generate_app_user_token() -> Result<String> {
    let mut bytes = [0_u8; 32];
    getrandom::fill(&mut bytes)
        .map_err(|e| CercisError::internal(format!("generate app user token: {e}")))?;
    Ok(format!("cercis_u_{}", URL_SAFE_NO_PAD.encode(bytes)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slug_validation_and_wildcard_host_routing_avoid_dnspod_conflicts() {
        assert!(validate_app_slug("notes").is_ok());
        assert!(validate_app_slug("my-todo-2").is_ok());
        assert!(validate_app_slug("bad--slug").is_err());
        assert!(validate_app_slug("admin").is_err());
        assert!(validate_app_slug("-leading").is_err());
        assert!(validate_app_slug("Upper").is_err());

        assert_eq!(
            classify_host("apps.topix.im", "apps.topix.im").unwrap(),
            HostRoute::ControlPlane
        );
        assert_eq!(
            classify_host("apps.topix.im:7900", "apps.topix.im").unwrap(),
            HostRoute::ControlPlane
        );
        assert_eq!(
            classify_host("notes.apps.topix.im", "apps.topix.im").unwrap(),
            HostRoute::ActiveApp {
                slug: "notes".into()
            }
        );
        assert_eq!(
            classify_host("rev1--my-todo.apps.topix.im:8443", "apps.topix.im").unwrap(),
            HostRoute::RevisionPreview {
                slug: "my-todo".into(),
                revision_seq: 1,
            }
        );
        assert_eq!(
            classify_host("r12--my-todo.apps.topix.im:8443", "apps.topix.im").unwrap(),
            HostRoute::RevisionPreview {
                slug: "my-todo".into(),
                revision_seq: 12,
            }
        );
        // Multi-level subdomains must be rejected because `*.apps.topix.im` TLS certs don't cover them.
        assert!(classify_host("r12.my-todo.apps.topix.im", "apps.topix.im").is_err());
        // Sibling subdomains on root domain (`timegrass.topix.im`) never match `apps.topix.im`.
        assert!(classify_host("timegrass.topix.im", "apps.topix.im").is_err());

        // Extra console hosts (e.g. `cercis.topix.im`) map to ControlPlane without affecting siblings.
        let consoles = vec!["cercis.topix.im".to_owned(), "apps.topix.im".to_owned()];
        assert_eq!(
            classify_host_with_consoles("cercis.topix.im", "apps.topix.im", &consoles).unwrap(),
            HostRoute::ControlPlane
        );
        assert_eq!(
            classify_host_with_consoles("r3--notes.apps.topix.im", "apps.topix.im", &consoles)
                .unwrap(),
            HostRoute::RevisionPreview {
                slug: "notes".into(),
                revision_seq: 3,
            }
        );
        assert!(
            classify_host_with_consoles("timegrass.topix.im", "apps.topix.im", &consoles).is_err()
        );
    }

    #[test]
    fn secret_sealer_and_password_hash_round_trip() {
        let sealer = SecretSealer::from_master_secret("unit-test-master-secret-key-2026").unwrap();
        let sealed = sealer.seal("uid_fork_super_secret_token").unwrap();
        assert!(sealed.starts_with("v1."));
        assert!(!sealed.contains("uid_fork"));
        assert_eq!(sealer.open(&sealed).unwrap(), "uid_fork_super_secret_token");

        // Tampered ciphertext must fail authentication.
        let mut tampered = sealed.clone();
        tampered.push('A');
        assert!(sealer.open(&tampered).is_err());

        let hash = hash_password("correct-horse-battery").unwrap();
        assert!(verify_password("correct-horse-battery", &hash));
        assert!(!verify_password("wrong-password", &hash));

        assert!(is_read_only_unid_query("from notes | sort -id"));
        assert!(!is_read_only_unid_query("insert notes $row"));
        assert!(!is_read_only_unid_query("from notes | delete"));
        assert!(!is_read_only_unid_query("drop table notes"));
        assert!(!is_read_only_unid_query(
            "update notes | set {title = \"x\"}"
        ));
    }

    #[test]
    fn manifest_supports_cirru_edn_primary_and_toml_fallback() {
        let cirru_src = r#"
{}
  :app $ {}
    :slug |notes
    :name "|Calcit Full-Stack Notes"
    :api-prefix |/api/
  :build $ {}
    :frontend-cmd "|calcit calcit.cirru --entry web js && npx vite build"
    :frontend-dir |dist
    :wasm-cmd "|calcit calcit.cirru wasi --world http --entry http --output build/program.wasm"
    :wasm-file |build/program.wasm
    :migrations-dir |migrations
  :test $ {}
    :local-cmd "|calcit calcit.cirru check"
    :health-path |/api/health
    :expect-status 200
  :runtime $ {}
    :allowed-egress-origins $ [] |https://api.example.com
"#;
        let parsed = CercisManifest::parse_cirru_edn(cirru_src).unwrap();
        assert_eq!(parsed.app.slug, "notes");
        assert_eq!(parsed.app.name.as_deref(), Some("Calcit Full-Stack Notes"));
        assert_eq!(parsed.build.migrations_dir.as_deref(), Some("migrations"));
        assert_eq!(parsed.test.health_path.as_deref(), Some("/api/health"));
        assert_eq!(parsed.test.expect_status, Some(200));
        assert_eq!(
            parsed.runtime.allowed_egress_origins,
            vec!["https://api.example.com".to_owned()]
        );

        // Round-trip via `to_cirru_edn`.
        let formatted = parsed.to_cirru_edn().unwrap();
        let reparsed = CercisManifest::parse_cirru_edn(&formatted).unwrap();
        assert_eq!(reparsed.app.slug, "notes");
        assert_eq!(reparsed.test.expect_status, Some(200));

        // Directory discovery: prefers cercis.cirru, falls back to cercis.toml, errors on both.
        let base = std::env::temp_dir().join(format!("cercis-manifest-test-{}", now_ms()));
        std::fs::create_dir_all(&base).unwrap();
        let toml_path = base.join("cercis.toml");
        std::fs::write(&toml_path, "[app]\nslug = \"fallback-app\"\n").unwrap();
        let (path1, m1) = CercisManifest::load_from_dir(&base).unwrap().unwrap();
        assert_eq!(path1, toml_path);
        assert_eq!(m1.app.slug, "fallback-app");

        let cirru_path = base.join("cercis.cirru");
        std::fs::write(&cirru_path, &formatted).unwrap();
        assert!(CercisManifest::load_from_dir(&base).is_err());

        std::fs::remove_file(&toml_path).unwrap();
        let (path2, m2) = CercisManifest::load_from_dir(&base).unwrap().unwrap();
        assert_eq!(path2, cirru_path);
        assert_eq!(m2.app.slug, "notes");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn schedules_interval_and_cirru_manifest_round_trip() {
        assert_eq!(parse_interval_secs("30s").unwrap(), 30);
        assert_eq!(parse_interval_secs("5m").unwrap(), 300);
        assert_eq!(parse_interval_secs("1h").unwrap(), 3600);
        assert_eq!(parse_interval_secs("24h").unwrap(), 86400);
        assert_eq!(parse_interval_secs("2d").unwrap(), 172800);
        assert!(parse_interval_secs("10s").is_err());

        let src = r#"
{}
  :app $ {} (:slug |cron-demo)
  :schedules $ []
    {} (:name |daily-cleanup)
      :every |24h
    {} (:name |ping)
      :every |5m
      :path |/api/health
      :method |GET
"#;
        let parsed = CercisManifest::parse_cirru_edn(src).unwrap();
        assert_eq!(parsed.schedules.len(), 2);
        let s0 = parsed.schedules[0].to_app_schedule().unwrap();
        assert_eq!(s0.every_secs, 86400);
        assert_eq!(s0.path, "/_cercis/cron/daily-cleanup");
        assert_eq!(s0.method, "POST");
        let s1 = parsed.schedules[1].to_app_schedule().unwrap();
        assert_eq!(s1.every_secs, 300);
        assert_eq!(s1.path, "/api/health");
        assert_eq!(s1.method, "GET");

        let formatted = parsed.to_cirru_edn().unwrap();
        let reparsed = CercisManifest::parse_cirru_edn(&formatted).unwrap();
        assert_eq!(reparsed.schedules.len(), 2);
    }
}
