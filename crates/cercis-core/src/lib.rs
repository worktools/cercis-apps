//! Core domain models, slug/host routing rules, RBAC, AEAD secret sealing,
//! password hashing, and `cercis.toml` manifest parsing for `cercis-apps`.

use std::collections::BTreeMap;
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use argon2::Argon2;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chacha20::ChaCha20;
use chacha20::cipher::{KeyIvInit, StreamCipher};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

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
        let seq_str = rev_part.strip_prefix('r').ok_or_else(|| {
            CercisError::bad_request(format!(
                "invalid preview revision prefix '{rev_part}': expected 'r<number>--<slug>'"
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
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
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
    pub revision_seq: u64,
    pub method: String,
    pub path: String,
    pub status: u16,
    pub duration_ms: u64,
    pub stderr: String,
}

/// Project manifest (`cercis.toml`) placed in an application repository.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CercisManifest {
    pub app: ManifestAppSection,
    #[serde(default)]
    pub build: ManifestBuildSection,
    #[serde(default)]
    pub test: ManifestTestSection,
    #[serde(default)]
    pub runtime: ManifestRuntimeSection,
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
    }
}
