//! Tencent Cloud COS v5 (`q-sign-algorithm=sha1`) presigned `PUT` URL generation,
//! server-side `config.cirru` loader, and HTML static asset CDN URL rewriting.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use cirru_edn::{Edn, EdnMapView};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha1::{Digest as _, Sha1};

use crate::{CercisError, Result};

type HmacSha1 = Hmac<Sha1>;

pub const DEFAULT_COS_BUCKET: &str = "tiye-cn-1306748783";
pub const DEFAULT_COS_REGION: &str = "ap-shanghai";
pub const DEFAULT_COS_PREFIX: &str = "cercis/";
pub const DEFAULT_COS_SUBACCOUNT: &str = "100057088201(cercis)";
pub const DEFAULT_PRESIGN_TTL_SECS: u64 = 900;

fn default_cos_bucket() -> String {
    DEFAULT_COS_BUCKET.to_owned()
}

fn default_cos_region() -> String {
    DEFAULT_COS_REGION.to_owned()
}

fn default_cos_prefix() -> String {
    DEFAULT_COS_PREFIX.to_owned()
}

fn default_cos_subaccount() -> String {
    DEFAULT_COS_SUBACCOUNT.to_owned()
}

fn default_presign_ttl_secs() -> u64 {
    DEFAULT_PRESIGN_TTL_SECS
}

/// Top-level `config.cirru` / `config.toml` server configuration file.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServerFileConfig {
    #[serde(default)]
    pub cos: CosCdnConfig,
}

/// Tencent Cloud COS + CDN configuration for offloading static frontend assets under `/cercis/`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CosCdnConfig {
    /// Optional explicit switch. When `None`, COS CDN mode activates automatically as soon as
    /// `secret_id` and `secret_key` are filled in; set `Some(false)` to force-disable.
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default = "default_cos_bucket")]
    pub bucket: String,
    #[serde(default = "default_cos_region")]
    pub region: String,
    #[serde(default = "default_cos_prefix")]
    pub prefix: String,
    #[serde(default = "default_cos_subaccount")]
    pub subaccount: String,
    /// Public CDN origin (e.g. `https://cos-sh.tiye.me`). When empty, falls back to the COS bucket origin.
    #[serde(default)]
    pub cdn_base_url: Option<String>,
    /// Optional custom upload origin (used for private VPC COS endpoints or local mock tests).
    #[serde(default)]
    pub upload_endpoint: Option<String>,
    #[serde(default)]
    pub secret_id: String,
    #[serde(default)]
    pub secret_key: String,
    /// Optional STS security token (`x-cos-security-token`) if temporary credentials are used.
    #[serde(default)]
    pub session_token: Option<String>,
    #[serde(default = "default_presign_ttl_secs")]
    pub presign_ttl_secs: u64,
}

impl Default for CosCdnConfig {
    fn default() -> Self {
        Self {
            enabled: None,
            bucket: default_cos_bucket(),
            region: default_cos_region(),
            prefix: default_cos_prefix(),
            subaccount: default_cos_subaccount(),
            cdn_base_url: None,
            upload_endpoint: None,
            secret_id: String::new(),
            secret_key: String::new(),
            session_token: None,
            presign_ttl_secs: DEFAULT_PRESIGN_TTL_SECS,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CosPresignedUpload {
    pub object_key: String,
    pub upload_url: String,
    pub cdn_url: String,
    pub content_type: String,
    pub cache_control: String,
    pub expires_at_ms: i64,
}

impl ServerFileConfig {
    /// Render a clean starter `config.cirru` file pre-filled with bucket `tiye-cn-1306748783`,
    /// subaccount `100057088201(cercis)`, and `/cercis/` path prefix so the operator only needs
    /// to fill in `:secret-id`, `:secret-key`, and optional `:cdn-base-url`.
    pub fn default_cirru_template() -> String {
        r#"{}
  :cos $ {}
    :bucket |tiye-cn-1306748783
    :region |ap-shanghai
    :prefix |cercis/
    :subaccount "|100057088201(cercis)"
    :cdn-base-url |
    :secret-id |
    :secret-key |
    :presign-ttl-secs 900
"#
        .to_owned()
    }

    /// Parse `ServerFileConfig` from a `.cirru` (Cirru EDN) or `.toml` file.
    pub fn from_file(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path).map_err(|e| {
            CercisError::bad_request(format!("read server config '{}': {e}", path.display()))
        })?;
        let is_toml = path
            .extension()
            .and_then(|s| s.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("toml"));
        if is_toml {
            toml::from_str(&raw).map_err(|e| {
                CercisError::bad_request(format!("parse TOML config '{}': {e}", path.display()))
            })
        } else {
            Self::from_cirru_str(&raw)
        }
    }

    /// Parse `ServerFileConfig` from Cirru EDN source.
    pub fn from_cirru_str(raw: &str) -> Result<Self> {
        let doc = cirru_edn::parse(raw)
            .map_err(|e| CercisError::bad_request(format!("parse Cirru EDN server config: {e}")))?;
        let root = doc.view_map().map_err(|e| {
            CercisError::bad_request(format!("server config root must be a map: {e}"))
        })?;
        let mut cfg = Self::default();
        let cos_edn = edn_get(&root, "cos");
        if !matches!(cos_edn, Edn::Nil) {
            let m = cos_edn.view_map().map_err(|e| {
                CercisError::bad_request(format!(":cos section must be a map: {e}"))
            })?;
            if let Some(b) = edn_opt_bool(&m, "enabled")? {
                cfg.cos.enabled = Some(b);
            }
            if let Some(v) = edn_opt_str(&m, "bucket")?
                && !v.is_empty()
            {
                cfg.cos.bucket = v;
            }
            if let Some(v) = edn_opt_str(&m, "region")?
                && !v.is_empty()
            {
                cfg.cos.region = v;
            }
            if let Some(v) = edn_opt_str(&m, "prefix")?
                && !v.is_empty()
            {
                cfg.cos.prefix = v;
            }
            if let Some(v) = edn_opt_str(&m, "subaccount")?
                && !v.is_empty()
            {
                cfg.cos.subaccount = v;
            }
            if let Some(v) = edn_opt_str(&m, "cdn-base-url")? {
                cfg.cos.cdn_base_url = (!v.is_empty()).then_some(v);
            }
            if let Some(v) = edn_opt_str(&m, "upload-endpoint")? {
                cfg.cos.upload_endpoint = (!v.is_empty()).then_some(v);
            }
            if let Some(v) = edn_opt_str(&m, "secret-id")? {
                cfg.cos.secret_id = v;
            }
            if let Some(v) = edn_opt_str(&m, "secret-key")? {
                cfg.cos.secret_key = v;
            }
            if let Some(v) = edn_opt_str(&m, "session-token")? {
                cfg.cos.session_token = (!v.is_empty()).then_some(v);
            }
            if let Some(ttl) = edn_opt_u64(&m, "presign-ttl-secs")? {
                cfg.cos.presign_ttl_secs = ttl.clamp(60, 86_400);
            }
        }
        Ok(cfg)
    }
}

impl CosCdnConfig {
    /// Apply optional `CERCIS_COS_*` environment variable overrides on top of file config.
    pub fn apply_env_overrides(&mut self) {
        if let Ok(v) = std::env::var("CERCIS_COS_ENABLED") {
            let trimmed = v.trim();
            if trimmed.eq_ignore_ascii_case("true") || trimmed == "1" {
                self.enabled = Some(true);
            } else if trimmed.eq_ignore_ascii_case("false") || trimmed == "0" {
                self.enabled = Some(false);
            }
        }
        if let Ok(v) = std::env::var("CERCIS_COS_BUCKET")
            && !v.trim().is_empty()
        {
            self.bucket = v.trim().to_owned();
        }
        if let Ok(v) = std::env::var("CERCIS_COS_REGION")
            && !v.trim().is_empty()
        {
            self.region = v.trim().to_owned();
        }
        if let Ok(v) = std::env::var("CERCIS_COS_PREFIX")
            && !v.trim().is_empty()
        {
            self.prefix = v.trim().to_owned();
        }
        if let Ok(v) = std::env::var("CERCIS_COS_SUBACCOUNT")
            && !v.trim().is_empty()
        {
            self.subaccount = v.trim().to_owned();
        }
        if let Ok(v) = std::env::var("CERCIS_COS_CDN_BASE_URL") {
            let trimmed = v.trim();
            self.cdn_base_url = (!trimmed.is_empty()).then(|| trimmed.to_owned());
        }
        if let Ok(v) = std::env::var("CERCIS_COS_UPLOAD_ENDPOINT") {
            let trimmed = v.trim();
            self.upload_endpoint = (!trimmed.is_empty()).then(|| trimmed.to_owned());
        }
        if let Ok(v) = std::env::var("CERCIS_COS_SECRET_ID")
            && !v.trim().is_empty()
        {
            self.secret_id = v.trim().to_owned();
        }
        if let Ok(v) = std::env::var("CERCIS_COS_SECRET_KEY")
            && !v.trim().is_empty()
        {
            self.secret_key = v.trim().to_owned();
        }
        if let Ok(v) = std::env::var("CERCIS_COS_SESSION_TOKEN") {
            let trimmed = v.trim();
            self.session_token = (!trimmed.is_empty()).then(|| trimmed.to_owned());
        }
    }

    pub fn is_ready(&self) -> bool {
        self.enabled != Some(false)
            && !self.bucket.trim().is_empty()
            && !self.region.trim().is_empty()
            && !self.secret_id.trim().is_empty()
            && !self.secret_key.trim().is_empty()
    }

    /// Normalized object prefix guaranteed to have no leading `/` and end with `/` (e.g. `"cercis/"`).
    pub fn normalized_prefix(&self) -> String {
        normalize_cos_prefix(&self.prefix)
    }

    /// Resolve `(upload_origin, host_header)` for COS `PUT` requests.
    pub fn resolve_upload_origin_and_host(&self) -> Result<(String, String)> {
        if let Some(ep) = &self.upload_endpoint {
            let trimmed = ep.trim().trim_end_matches('/');
            let rest = trimmed
                .strip_prefix("https://")
                .or_else(|| trimmed.strip_prefix("http://"))
                .ok_or_else(|| {
                    CercisError::bad_request(format!(
                        "upload_endpoint '{trimmed}' must start with http:// or https://"
                    ))
                })?;
            let host = rest.split('/').next().unwrap_or(rest);
            if host.is_empty() {
                return Err(CercisError::bad_request("empty upload_endpoint host"));
            }
            let scheme = if trimmed.starts_with("https://") {
                "https"
            } else {
                "http"
            };
            return Ok((format!("{scheme}://{host}"), host.to_owned()));
        }
        let host = format!(
            "{}.cos.{}.myqcloud.com",
            self.bucket.trim(),
            self.region.trim()
        );
        Ok((format!("https://{host}"), host))
    }

    /// Resolve the public CDN base URL (without trailing `/`), falling back to the upload origin.
    pub fn resolve_public_base_url(&self) -> Result<String> {
        if let Some(cdn) = &self.cdn_base_url {
            let trimmed = cdn.trim().trim_end_matches('/');
            if !trimmed.is_empty() {
                return Ok(trimmed.to_owned());
            }
        }
        let (origin, _) = self.resolve_upload_origin_and_host()?;
        Ok(origin)
    }

    /// Build a public CDN URL for an already-validated `object_key`.
    pub fn public_url_for_key(&self, object_key: &str) -> Result<String> {
        let base = self.resolve_public_base_url()?;
        let clean = object_key.trim_start_matches('/');
        Ok(format!("{base}/{}", encode_object_key_path(clean)))
    }

    /// Resolve the per-application COS object key prefix under `<self.normalized_prefix()>`,
    /// e.g. `"cercis/notes/"` (or `"cercis/notes/v1/"` when `scope` is provided).
    pub fn app_object_prefix(&self, slug: &str, scope: Option<&str>) -> Result<String> {
        crate::validate_app_slug(slug)?;
        let root = self.normalized_prefix();
        match scope.map(str::trim).filter(|s| !s.is_empty()) {
            Some(sc) => {
                let clean_sc = sanitize_relative_asset_path(sc)?;
                Ok(format!("{root}{slug}/{clean_sc}/"))
            }
            None => Ok(format!("{root}{slug}/")),
        }
    }

    /// Resolve the per-application public CDN base URL ending with `/`,
    /// e.g. `"https://cos-sh.tiye.me/cercis/notes/"` (suitable directly for `VITE_BASE_URL`).
    pub fn app_cdn_base_url(&self, slug: &str, scope: Option<&str>) -> Result<String> {
        let app_prefix = self.app_object_prefix(slug, scope)?;
        let base = self.resolve_public_base_url()?;
        Ok(format!(
            "{base}/{}/",
            encode_object_key_path(app_prefix.trim_end_matches('/'))
        ))
    }

    /// Generate a Tencent Cloud COS v5 (`q-sign-algorithm=sha1`) presigned `PUT` URL
    /// strictly scoped under `<self.normalized_prefix()>` (`cercis/...`).
    pub fn presign_put_object(
        &self,
        subpath_under_prefix: &str,
        content_type: &str,
        cache_control: &str,
        now_ms_val: i64,
        ttl_override_secs: Option<u64>,
    ) -> Result<CosPresignedUpload> {
        if !self.is_ready() {
            return Err(CercisError::new(
                "E_COS_NOT_CONFIGURED",
                "Tencent COS credentials are not configured yet; fill in `:secret-id` and `:secret-key` in server `config.cirru`",
            ));
        }
        let clean_rel = sanitize_relative_asset_path(subpath_under_prefix)?;
        let prefix = self.normalized_prefix();
        let object_key = format!("{prefix}{clean_rel}");
        let (upload_origin, host) = self.resolve_upload_origin_and_host()?;
        let public_base = self.resolve_public_base_url()?;

        let ttl_secs = ttl_override_secs
            .unwrap_or(self.presign_ttl_secs)
            .clamp(60, 86_400);
        let start_sec = (now_ms_val.max(0) / 1000) as u64;
        let end_sec = start_sec + ttl_secs;
        let key_time = format!("{start_sec};{end_sec}");

        let sign_key = hmac_sha1_hex(self.secret_key.trim().as_bytes(), key_time.as_bytes());
        // Tencent COS v5 `HttpString`: lowercase method, decoded `/object_key`, empty params, `host=<url_encoded_host>\n`.
        let encoded_host_param = percent_encode_cos_param(&host);
        let http_string = format!("put\n/{object_key}\n\nhost={encoded_host_param}\n");
        let string_to_sign = format!("sha1\n{key_time}\n{}\n", sha1_hex(http_string.as_bytes()));
        let signature = hmac_sha1_hex(sign_key.as_bytes(), string_to_sign.as_bytes());

        let encoded_key = encode_object_key_path(&object_key);
        let mut upload_url = format!(
            "{upload_origin}/{encoded_key}?q-sign-algorithm=sha1&q-ak={}&q-sign-time={key_time}&q-key-time={key_time}&q-header-list=host&q-url-param-list=&q-signature={signature}",
            percent_encode_cos_param(self.secret_id.trim()),
        );
        if let Some(tok) = &self.session_token
            && !tok.trim().is_empty()
        {
            upload_url.push_str("&x-cos-security-token=");
            upload_url.push_str(&percent_encode_cos_param(tok.trim()));
        }

        let cdn_url = format!("{public_base}/{encoded_key}");
        Ok(CosPresignedUpload {
            object_key,
            upload_url,
            cdn_url,
            content_type: content_type.to_owned(),
            cache_control: cache_control.to_owned(),
            expires_at_ms: (end_sec as i64) * 1000,
        })
    }
}

pub fn normalize_cos_prefix(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches('/');
    if trimmed.is_empty() {
        DEFAULT_COS_PREFIX.to_owned()
    } else {
        format!("{trimmed}/")
    }
}

/// Validate a relative asset path (such as `"apps/notes/fe-123/assets/index.js"` or `"assets/index.js"`),
/// rejecting empty strings, backslashes, control characters, or `..` segments.
pub fn sanitize_relative_asset_path(raw: &str) -> Result<String> {
    let mut s = raw.trim();
    while let Some(rest) = s.strip_prefix("./") {
        s = rest;
    }
    s = s.trim_start_matches('/');
    if s.is_empty() {
        return Err(CercisError::bad_request("asset path cannot be empty"));
    }
    if s.contains('\\') || s.bytes().any(|b| b < 0x20) {
        return Err(CercisError::bad_request(format!(
            "invalid characters in asset path '{raw}'"
        )));
    }
    let mut parts = Vec::new();
    for seg in s.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(CercisError::bad_request(format!(
                "path traversal '..' is not allowed in asset path '{raw}'"
            )));
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        return Err(CercisError::bad_request("asset path cannot be empty"));
    }
    Ok(parts.join("/"))
}

/// Encode each path segment of an object key for safe HTTP URL usage while preserving `/`.
pub fn encode_object_key_path(object_key: &str) -> String {
    object_key
        .split('/')
        .map(percent_encode_path_segment)
        .collect::<Vec<_>>()
        .join("/")
}

fn percent_encode_path_segment(seg: &str) -> String {
    let mut out = String::with_capacity(seg.len());
    for &b in seg.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn percent_encode_cos_param(val: &str) -> String {
    let mut out = String::with_capacity(val.len());
    for &b in val.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02x}"));
        }
    }
    out
}

pub fn sha1_hex(data: &[u8]) -> String {
    let digest = Sha1::digest(data);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn hmac_sha1_hex(key: &[u8], msg: &[u8]) -> String {
    let mut mac = HmacSha1::new_from_slice(key).expect("HMAC-SHA1 accepts any key length");
    mac.update(msg);
    let out = mac.finalize().into_bytes();
    out.iter().map(|b| format!("{b:02x}")).collect()
}

/// Rewrite matching local static asset `src="..."` / `href="..."` attributes in an HTML document
/// to point directly to `<cdn_base_url>/<object_key>` when present in `cdn_assets`.
///
/// Only paths explicitly registered in `cdn_assets` are rewritten, so `/_cercis/*`, `/api/*`,
/// external URLs, anchor links, and client-side SPA routes remain completely untouched.
pub fn rewrite_html_cdn_assets(
    html: &str,
    cdn_base_url: &str,
    cdn_assets: &BTreeMap<String, String>,
) -> String {
    if cdn_assets.is_empty() || cdn_base_url.trim().is_empty() {
        return html.to_owned();
    }
    let base = cdn_base_url.trim().trim_end_matches('/');
    let mut out = String::with_capacity(html.len() + 256);
    let bytes = html.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        // Detect `<script` tags so if a `type="module"` script is rewritten to a cross-origin CDN URL
        // without an explicit `crossorigin` attribute, we can add `crossorigin` for anonymous CORS.
        if bytes[i] == b'<'
            && let Some(tag_end_rel) = html[i..].find('>')
        {
            let tag = &html[i..=i + tag_end_rel];
            let rewritten_tag = rewrite_single_html_tag(tag, base, cdn_assets);
            out.push_str(&rewritten_tag);
            i += tag_end_rel + 1;
            continue;
        }
        let ch = html[i..].chars().next().expect("i < bytes.len()");
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

fn rewrite_single_html_tag(tag: &str, base: &str, cdn_assets: &BTreeMap<String, String>) -> String {
    let lower = tag.to_ascii_lowercase();
    if !(lower.starts_with("<script")
        || lower.starts_with("<link")
        || lower.starts_with("<img")
        || lower.starts_with("<source"))
    {
        return tag.to_owned();
    }

    let mut result = String::with_capacity(tag.len() + 64);
    let mut rest = tag;
    let mut any_rewritten = false;

    while let Some((attr_pos, attr_len, quote_char)) = find_next_url_attr(rest) {
        let val_start = attr_pos + attr_len;
        let after_quote = &rest[val_start..];
        let Some(val_end_rel) = after_quote.find(quote_char) else {
            break;
        };
        let raw_val = &after_quote[..val_end_rel];
        result.push_str(&rest[..val_start]);
        if let Some(cdn_url) = resolve_attr_to_cdn_url(raw_val, base, cdn_assets) {
            result.push_str(&cdn_url);
            any_rewritten = true;
        } else {
            result.push_str(raw_val);
        }
        result.push(quote_char);
        rest = &after_quote[val_end_rel + quote_char.len_utf8()..];
    }
    result.push_str(rest);

    if any_rewritten {
        let res_lower = result.to_ascii_lowercase();
        let needs_crossorigin = (res_lower.starts_with("<script")
            && res_lower.contains("module")
            && !res_lower.contains("crossorigin"))
            || (res_lower.starts_with("<link")
                && res_lower.contains("stylesheet")
                && !res_lower.contains("crossorigin"));
        if needs_crossorigin {
            if let Some(close_pos) = result.rfind("/>") {
                result.insert_str(close_pos, " crossorigin ");
            } else if let Some(close_pos) = result.rfind('>') {
                result.insert_str(close_pos, " crossorigin");
            }
        }
    }

    result
}

fn find_next_url_attr(s: &str) -> Option<(usize, usize, char)> {
    let lower = s.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut idx = 0;
    while idx < bytes.len() {
        for attr in ["src=", "href="] {
            if lower[idx..].starts_with(attr) {
                let prev_ok = idx == 0
                    || bytes[idx - 1].is_ascii_whitespace()
                    || matches!(bytes[idx - 1], b'"' | b'\'');
                if prev_ok {
                    let q_pos = idx + attr.len();
                    if let Some(&q) = bytes.get(q_pos)
                        && matches!(q, b'"' | b'\'')
                    {
                        return Some((idx, attr.len() + 1, q as char));
                    }
                }
            }
        }
        idx += 1;
    }
    None
}

fn resolve_attr_to_cdn_url(
    raw_val: &str,
    base: &str,
    cdn_assets: &BTreeMap<String, String>,
) -> Option<String> {
    let trimmed = raw_val.trim();
    if trimmed.is_empty()
        || trimmed.starts_with("http://")
        || trimmed.starts_with("https://")
        || trimmed.starts_with("//")
        || trimmed.starts_with("data:")
        || trimmed.starts_with("mailto:")
        || trimmed.starts_with("javascript:")
        || trimmed.starts_with('#')
        || trimmed.starts_with("/_cercis/")
        || trimmed.starts_with("/api/")
    {
        return None;
    }

    let split_idx = trimmed.find(['?', '#']).unwrap_or(trimmed.len());
    let (path_part, suffix) = trimmed.split_at(split_idx);
    let mut rel = path_part;
    while let Some(r) = rel.strip_prefix("./") {
        rel = r;
    }
    rel = rel.trim_start_matches('/');
    let object_key = cdn_assets.get(rel)?;
    Some(format!(
        "{base}/{}{suffix}",
        encode_object_key_path(object_key.trim_start_matches('/'))
    ))
}

fn edn_get<'a>(map: &'a EdnMapView, key: &str) -> &'a Edn {
    if let Some(val) = map.get(&Edn::tag(key))
        && !matches!(val, Edn::Nil)
    {
        return val;
    }
    map.get(&Edn::str(key)).unwrap_or(&Edn::Nil)
}

fn edn_opt_str(map: &EdnMapView, key: &str) -> Result<Option<String>> {
    match edn_get(map, key) {
        Edn::Nil => Ok(None),
        Edn::Str(s) => Ok(Some(s.trim().to_owned())),
        Edn::Tag(t) => Ok(Some(t.ref_str().trim().to_owned())),
        other => Err(CercisError::bad_request(format!(
            "expected string for :{key}, got {other}"
        ))),
    }
}

fn edn_opt_bool(map: &EdnMapView, key: &str) -> Result<Option<bool>> {
    match edn_get(map, key) {
        Edn::Nil => Ok(None),
        Edn::Bool(b) => Ok(Some(*b)),
        other => Err(CercisError::bad_request(format!(
            "expected bool for :{key}, got {other}"
        ))),
    }
}

fn edn_opt_u64(map: &EdnMapView, key: &str) -> Result<Option<u64>> {
    match edn_get(map, key) {
        Edn::Nil => Ok(None),
        Edn::Number(n) if *n >= 0.0 && n.fract() == 0.0 => Ok(Some(*n as u64)),
        other => Err(CercisError::bad_request(format!(
            "expected non-negative integer for :{key}, got {other}"
        ))),
    }
}

/// Classification of frontend HTML asset URL mistakes caught before uploading to COS/CDN.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HtmlPathIssueKind {
    /// Referenced `http://localhost:...`, `http://127.0.0.1:...`, `file://`, or `../` parent traversal.
    DevOrInvalidPath,
    /// Referenced the COS/CDN host or `/cercis/` under another app slug or without `/cercis/<slug>/`.
    WrongCdnAppPrefix,
    /// Referenced an asset under `<app_cdn_base_url>` or local `dist/` that does not exist on disk.
    MissingAssetOnDisk,
    /// Referenced a local path (`/assets/...` or `./...`) instead of `<app_cdn_base_url>...`.
    LocalPathInsteadOfCdn,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HtmlPathIssue {
    pub html_file: String,
    pub kind: HtmlPathIssueKind,
    pub raw_url: String,
    pub expected_url: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HtmlCdnCheckReport {
    pub ok: bool,
    pub app_slug: String,
    pub expected_cdn_base_url: String,
    pub html_files_checked: usize,
    pub verified_cdn_refs: Vec<String>,
    pub unhashed_cdn_assets: Vec<String>,
    pub issues: Vec<HtmlPathIssue>,
}

/// Audit local built `.html` files (`(rel_path, html_source)`) against `available_dist_files`
/// (all relative file paths present in `dist/`) and the application's expected CDN base URL
/// (`<cdn_base_url>/cercis/<slug>/`).
#[allow(clippy::too_many_arguments)]
pub fn inspect_html_cdn_paths(
    html_files: &[(String, String)],
    available_dist_files: &BTreeSet<String>,
    app_slug: &str,
    expected_cdn_base_url: &str,
    cdn_public_origin: &str,
    upload_origin: Option<&str>,
    cos_prefix: &str,
    allow_local_paths: bool,
) -> HtmlCdnCheckReport {
    let expected_base = format!("{}/", expected_cdn_base_url.trim().trim_end_matches('/'));
    let cdn_origin_clean = cdn_public_origin.trim().trim_end_matches('/');
    let upload_origin_clean = upload_origin.map(|u| u.trim().trim_end_matches('/'));
    let norm_prefix = format!("/{}", normalize_cos_prefix(cos_prefix));

    let mut verified_cdn_refs = Vec::new();
    let mut unhashed_set = BTreeSet::new();
    let mut issues = Vec::new();

    for (html_file, html_src) in html_files {
        for (tag_lower, raw_url) in extract_html_asset_urls(html_src) {
            let trimmed = raw_url.trim();
            if trimmed.is_empty()
                || trimmed.starts_with("data:")
                || trimmed.starts_with("mailto:")
                || trimmed.starts_with("javascript:")
                || trimmed.starts_with('#')
                || trimmed.starts_with("/_cercis/")
                || trimmed.starts_with("/api/")
            {
                continue;
            }
            // Skip non-asset `<link>` relations such as `preconnect`, `dns-prefetch`, or `canonical`.
            if tag_lower.starts_with("<link") && !is_asset_link_tag(&tag_lower, trimmed) {
                continue;
            }

            let split_idx = trimmed.find(['?', '#']).unwrap_or(trimmed.len());
            let (url_no_q, suffix) = trimmed.split_at(split_idx);

            // 1. Block localhost / 127.0.0.1 / file:// / `..` parent traversal.
            let lower_url = url_no_q.to_ascii_lowercase();
            if lower_url.starts_with("http://localhost")
                || lower_url.starts_with("https://localhost")
                || lower_url.starts_with("http://127.0.0.1")
                || lower_url.starts_with("https://127.0.0.1")
                || lower_url.starts_with("file://")
                || url_no_q.split('/').any(|seg| seg == "..")
            {
                issues.push(HtmlPathIssue {
                    html_file: html_file.clone(),
                    kind: HtmlPathIssueKind::DevOrInvalidPath,
                    raw_url: trimmed.to_owned(),
                    expected_url: None,
                    message: format!(
                        "'{html_file}' contains local dev or invalid traversal URL '{trimmed}'"
                    ),
                });
                continue;
            }

            // 2. Matches this application's exact CDN base URL (`https://<cdn>/cercis/<slug>/...`)!
            if let Some(after_base) = url_no_q.strip_prefix(&expected_base) {
                let decoded_rel = percent_decode_path(after_base.trim_start_matches('/'));
                if decoded_rel.is_empty() || !available_dist_files.contains(&decoded_rel) {
                    issues.push(HtmlPathIssue {
                        html_file: html_file.clone(),
                        kind: HtmlPathIssueKind::MissingAssetOnDisk,
                        raw_url: trimmed.to_owned(),
                        expected_url: None,
                        message: format!(
                            "'{html_file}' references CDN asset '{trimmed}', but '{decoded_rel}' does not exist in local build directory"
                        ),
                    });
                } else {
                    verified_cdn_refs.push(trimmed.to_owned());
                    if looks_like_unhashed_bundle_asset(&decoded_rel) {
                        unhashed_set.insert(decoded_rel);
                    }
                }
                continue;
            }

            // 3. Other absolute HTTP(S) / protocol-relative URL:
            if lower_url.starts_with("http://")
                || lower_url.starts_with("https://")
                || lower_url.starts_with("//")
            {
                let hits_our_cdn = (!cdn_origin_clean.is_empty()
                    && url_no_q.starts_with(cdn_origin_clean))
                    || upload_origin_clean
                        .is_some_and(|up| !up.is_empty() && url_no_q.starts_with(up))
                    || url_no_q.contains(&norm_prefix);
                if hits_our_cdn {
                    let suggested = guess_expected_cdn_url(
                        url_no_q,
                        suffix,
                        &expected_base,
                        available_dist_files,
                    );
                    issues.push(HtmlPathIssue {
                        html_file: html_file.clone(),
                        kind: HtmlPathIssueKind::WrongCdnAppPrefix,
                        raw_url: trimmed.to_owned(),
                        expected_url: suggested.clone(),
                        message: format!(
                            "'{html_file}' references wrong CDN/app path '{trimmed}' (must start with '{expected_base}'{})",
                            suggested
                                .as_deref()
                                .map(|s| format!(", e.g. '{s}'"))
                                .unwrap_or_default()
                        ),
                    });
                }
                continue;
            }

            // 4. Local relative or root-relative path (`/assets/index.js`, `./main.mjs`, `logo.svg`).
            let mut rel = url_no_q;
            while let Some(r) = rel.strip_prefix("./") {
                rel = r;
            }
            rel = rel.trim_start_matches('/');
            let decoded_rel = percent_decode_path(rel);
            if decoded_rel.is_empty() || !available_dist_files.contains(&decoded_rel) {
                issues.push(HtmlPathIssue {
                    html_file: html_file.clone(),
                    kind: HtmlPathIssueKind::MissingAssetOnDisk,
                    raw_url: trimmed.to_owned(),
                    expected_url: None,
                    message: format!(
                        "'{html_file}' references local asset '{trimmed}', but '{decoded_rel}' is missing from build directory (check that --frontend-dir points to built dist/, not unbuilt project root)"
                    ),
                });
            } else if !allow_local_paths {
                let expected_full = format!(
                    "{expected_base}{}{suffix}",
                    encode_object_key_path(&decoded_rel)
                );
                issues.push(HtmlPathIssue {
                    html_file: html_file.clone(),
                    kind: HtmlPathIssueKind::LocalPathInsteadOfCdn,
                    raw_url: trimmed.to_owned(),
                    expected_url: Some(expected_full.clone()),
                    message: format!(
                        "'{html_file}' uses local path '{trimmed}' instead of app CDN URL '{expected_full}'"
                    ),
                });
            }
        }
    }

    HtmlCdnCheckReport {
        ok: issues.is_empty(),
        app_slug: app_slug.to_owned(),
        expected_cdn_base_url: expected_base,
        html_files_checked: html_files.len(),
        verified_cdn_refs,
        unhashed_cdn_assets: unhashed_set.into_iter().collect(),
        issues,
    }
}

/// Render copy-pasteable CLI & `cercis.cirru` frontend CDN configuration guidance for an application.
pub fn format_cdn_build_guidance(app_slug: &str, app_cdn_base_url: &str) -> String {
    let base = format!("{}/", app_cdn_base_url.trim().trim_end_matches('/'));
    format!(
        "应用 '{app_slug}' 前端静态资源全局 CDN 路径规范：\n  \
         • 应用专属 CDN 前缀: {base}\n  \
         • 本地手动构建示例:   VITE_BASE_URL=\"{base}\" npx vite build --base=\"{base}\"\n  \
         • cercis.cirru 推荐配置（`cercis deploy` 构建时自动注入 VITE_BASE_URL 与 CERCIS_CDN_BASE_URL）:\n      \
           :frontend-cmd \"|calcit calcit.cirru --entry web js && npx vite build --base=${{VITE_BASE_URL:-/}}\"\n  \
         • 构建后本地 dist/index.html 应直接包含完整 CDN 引用，例如:\n      \
           <script type=\"module\" crossorigin src=\"{base}assets/index-xxxx.js\"></script>\n  \
         • 预检命令: cercis cdn check {app_slug}"
    )
}

fn extract_html_asset_urls(html: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let bytes = html.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'<'
            && let Some(end_rel) = html[i..].find('>')
        {
            let tag = &html[i..=i + end_rel];
            let lower = tag.to_ascii_lowercase();
            if lower.starts_with("<script")
                || lower.starts_with("<link")
                || lower.starts_with("<img")
                || lower.starts_with("<source")
            {
                let mut rest = tag;
                while let Some((attr_pos, attr_len, q_char)) = find_next_url_attr(rest) {
                    let after_q = &rest[attr_pos + attr_len..];
                    let Some(val_end) = after_q.find(q_char) else {
                        break;
                    };
                    out.push((lower.clone(), after_q[..val_end].to_owned()));
                    rest = &after_q[val_end + q_char.len_utf8()..];
                }
            }
            i += end_rel + 1;
            continue;
        }
        let ch = html[i..].chars().next().expect("i < bytes.len()");
        i += ch.len_utf8();
    }
    out
}

fn is_asset_link_tag(tag_lower: &str, url: &str) -> bool {
    for rel in [
        "stylesheet",
        "modulepreload",
        "preload",
        "prefetch",
        "icon",
        "apple-touch-icon",
        "manifest",
    ] {
        if tag_lower.contains(rel) {
            return true;
        }
    }
    let path_only = url.split(['?', '#']).next().unwrap_or(url);
    for ext in [
        ".css",
        ".js",
        ".mjs",
        ".svg",
        ".png",
        ".ico",
        ".webp",
        ".woff2",
        ".woff",
        ".ttf",
        ".webmanifest",
    ] {
        if path_only.ends_with(ext) {
            return true;
        }
    }
    false
}

fn guess_expected_cdn_url(
    wrong_url_no_q: &str,
    suffix: &str,
    expected_base: &str,
    available_dist_files: &BTreeSet<String>,
) -> Option<String> {
    for f in available_dist_files {
        let encoded_f = encode_object_key_path(f);
        if wrong_url_no_q.ends_with(&format!("/{encoded_f}"))
            || wrong_url_no_q.ends_with(&format!("/{f}"))
        {
            return Some(format!("{expected_base}{encoded_f}{suffix}"));
        }
    }
    None
}

fn looks_like_unhashed_bundle_asset(rel_path: &str) -> bool {
    let lower = rel_path.to_ascii_lowercase();
    let Some(stem) = Path::new(&lower).file_stem().and_then(|s| s.to_str()) else {
        return false;
    };
    let is_code_or_style =
        lower.ends_with(".js") || lower.ends_with(".mjs") || lower.ends_with(".css");
    if !is_code_or_style {
        return false;
    }
    // Typical Vite/Rollup/Webpack hashed stems end with `-[a-z0-9_-]{6,}` or `.[a-f0-9]{6,}`.
    let tail_opt = stem
        .rsplit_once('-')
        .map(|(_, t)| t)
        .or_else(|| stem.rsplit_once('.').map(|(_, t)| t));
    match tail_opt {
        Some(tail) if tail.len() >= 6 && tail.chars().any(|c| c.is_ascii_digit()) => false,
        Some(tail) if tail.len() >= 8 => false,
        _ => true,
    }
}

fn percent_decode_path(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(val) = u8::from_str_radix(hex_str, 16)
        {
            out.push(val);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_cirru_template_parses_and_activates_once_secrets_are_filled() {
        let tpl = ServerFileConfig::default_cirru_template();
        let mut parsed = ServerFileConfig::from_cirru_str(&tpl).expect("parse default template");
        assert_eq!(parsed.cos.bucket, "tiye-cn-1306748783");
        assert_eq!(parsed.cos.region, "ap-shanghai");
        assert_eq!(parsed.cos.prefix, "cercis/");
        assert_eq!(parsed.cos.subaccount, "100057088201(cercis)");
        assert!(
            !parsed.cos.is_ready(),
            "empty secrets should not mark COS ready"
        );

        parsed.cos.secret_id = "AKID123".into();
        parsed.cos.secret_key = "SECRET456".into();
        parsed.cos.cdn_base_url = Some("https://cos-sh.tiye.me/".into());
        assert!(parsed.cos.is_ready());

        let presigned = parsed
            .cos
            .presign_put_object(
                "apps/notes/fe-abc123/assets/index-B2.js",
                "text/javascript; charset=utf-8",
                "public, max-age=31536000, immutable",
                1_700_000_000_000,
                Some(600),
            )
            .expect("presign put");
        assert_eq!(
            presigned.object_key,
            "cercis/apps/notes/fe-abc123/assets/index-B2.js"
        );
        assert_eq!(
            presigned.cdn_url,
            "https://cos-sh.tiye.me/cercis/apps/notes/fe-abc123/assets/index-B2.js"
        );
        assert!(
            presigned.upload_url.starts_with(
                "https://tiye-cn-1306748783.cos.ap-shanghai.myqcloud.com/cercis/apps/notes/fe-abc123/assets/index-B2.js?q-sign-algorithm=sha1&q-ak=AKID123&q-sign-time=1700000000;1700000600&q-key-time=1700000000;1700000600&q-header-list=host&q-url-param-list=&q-signature="
            ),
            "unexpected upload_url: {}",
            presigned.upload_url
        );
        // Reject path traversal outside `/cercis/`.
        assert!(
            parsed
                .cos
                .presign_put_object(
                    "../outside.js",
                    "text/plain",
                    "no-cache",
                    1_700_000_000_000,
                    None
                )
                .is_err()
        );
    }

    #[test]
    fn html_cdn_rewriter_rewrites_registered_assets_and_preserves_api_and_spa_links() {
        let mut assets = BTreeMap::new();
        assets.insert(
            "assets/index-B2.js".to_owned(),
            "cercis/apps/notes/fe-99/assets/index-B2.js".to_owned(),
        );
        assets.insert(
            "main.mjs".to_owned(),
            "cercis/apps/notes/fe-99/main.mjs".to_owned(),
        );
        assets.insert(
            "assets/app.css".to_owned(),
            "cercis/apps/notes/fe-99/assets/app.css".to_owned(),
        );

        let html = r#"<!doctype html><html><head>
<link rel="stylesheet" href="/assets/app.css">
<script type="module" src="./main.mjs"></script>
<script type="module" crossorigin src="/assets/index-B2.js?v=1"></script>
</head><body><a href="/notes/1">Note</a><a href="/_cercis/auth/ui">Login</a></body></html>"#;

        let out = rewrite_html_cdn_assets(html, "https://cos-sh.tiye.me", &assets);
        assert!(out.contains(
            r#"<link rel="stylesheet" href="https://cos-sh.tiye.me/cercis/apps/notes/fe-99/assets/app.css" crossorigin>"#
        ));
        assert!(out.contains(
            r#"<script type="module" src="https://cos-sh.tiye.me/cercis/apps/notes/fe-99/main.mjs" crossorigin></script>"#
        ));
        assert!(out.contains(
            r#"<script type="module" crossorigin src="https://cos-sh.tiye.me/cercis/apps/notes/fe-99/assets/index-B2.js?v=1"></script>"#
        ));
        assert!(out.contains(r#"<a href="/notes/1">Note</a>"#));
        assert!(out.contains(r#"<a href="/_cercis/auth/ui">Login</a>"#));
    }

    #[test]
    fn html_cdn_path_inspector_catches_wrong_slug_local_paths_and_missing_files() {
        let dist_files: BTreeSet<String> = [
            "index.html".to_owned(),
            "assets/index-B2QjNjt9.js".to_owned(),
            "assets/style-98abcdef.css".to_owned(),
        ]
        .into_iter()
        .collect();

        // 1. Valid HTML using exact per-app CDN URL (`https://cos-sh.tiye.me/cercis/notes/...`) passes!
        let good_html = r#"<!doctype html><html><head>
<link rel="preconnect" href="https://cos-sh.tiye.me">
<link rel="stylesheet" crossorigin href="https://cos-sh.tiye.me/cercis/notes/assets/style-98abcdef.css">
<script type="module" crossorigin src="https://cos-sh.tiye.me/cercis/notes/assets/index-B2QjNjt9.js"></script>
</head><body><a href="/_cercis/auth/ui">Login</a></body></html>"#;
        let ok_rep = inspect_html_cdn_paths(
            &[("index.html".into(), good_html.into())],
            &dist_files,
            "notes",
            "https://cos-sh.tiye.me/cercis/notes/",
            "https://cos-sh.tiye.me",
            Some("https://tiye-cn-1306748783.cos.ap-shanghai.myqcloud.com"),
            "cercis/",
            false,
        );
        assert!(ok_rep.ok, "expected ok report: {ok_rep:?}");
        assert_eq!(ok_rep.verified_cdn_refs.len(), 2);
        assert!(ok_rep.unhashed_cdn_assets.is_empty());

        // 2. Wrong app slug (`other-app`), local relative path (`/assets/...`), and missing file are all caught!
        let bad_html = r#"<!doctype html><html><head>
<link rel="stylesheet" href="/assets/style-98abcdef.css">
<script type="module" src="https://cos-sh.tiye.me/cercis/other-app/assets/index-B2QjNjt9.js"></script>
<script type="module" src="https://cos-sh.tiye.me/cercis/notes/assets/stale-deleted.js"></script>
</head></html>"#;
        let bad_rep = inspect_html_cdn_paths(
            &[("index.html".into(), bad_html.into())],
            &dist_files,
            "notes",
            "https://cos-sh.tiye.me/cercis/notes/",
            "https://cos-sh.tiye.me",
            Some("https://tiye-cn-1306748783.cos.ap-shanghai.myqcloud.com"),
            "cercis/",
            false,
        );
        assert!(!bad_rep.ok);
        assert_eq!(bad_rep.issues.len(), 3);
        assert_eq!(
            bad_rep.issues[0].kind,
            HtmlPathIssueKind::LocalPathInsteadOfCdn
        );
        assert_eq!(bad_rep.issues[1].kind, HtmlPathIssueKind::WrongCdnAppPrefix);
        assert_eq!(
            bad_rep.issues[2].kind,
            HtmlPathIssueKind::MissingAssetOnDisk
        );
    }
}
