//! Content-addressed static frontend bundle and WASI binary storage.
//!
//! Phase 1 uses [`LocalFsBlobStore`].
//! TODO(storage-cos-s3): Add `CosS3BlobStore` implementation backed by Tencent Cloud COS / S3
//! so static assets can be offloaded directly to object storage + CDN without changing control-plane callers.

use std::collections::BTreeSet;
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use cercis_core::{CercisError, Result, sha256_hex};
use flate2::read::GzDecoder;
use tar::{Archive, EntryType};

const MAX_FRONTEND_ARCHIVE_BYTES: usize = 64 * 1024 * 1024;
const MAX_FRONTEND_EXTRACTED_BYTES: u64 = 128 * 1024 * 1024;
const MAX_FRONTEND_FILES: usize = 2_048;
const MAX_WASM_BYTES: usize = 64 * 1024 * 1024;

/// Static asset payload resolved from a frontend bundle.
#[derive(Debug, Clone)]
pub struct StaticAsset {
    pub bytes: Vec<u8>,
    pub content_type: &'static str,
    pub immutable_cache: bool,
}

/// Content-addressed storage interface for frontend bundles and WASI components.
pub trait BlobStore: Send + Sync {
    /// Validate, content-address, and unpack a `.tar.gz` frontend bundle, returning its SHA-256 hex digest.
    fn put_frontend_tar_gz(&self, archive_bytes: &[u8]) -> Result<String>;

    /// Store a single-file `index.html` as a minimal frontend bundle, returning its SHA-256 hex digest.
    fn put_single_html(&self, html_bytes: &[u8]) -> Result<String>;

    /// Resolve a request path (with optional SPA `index.html` fallback) from a stored frontend bundle.
    fn get_frontend_asset(
        &self,
        frontend_sha256: &str,
        request_path: &str,
        spa_fallback: bool,
    ) -> Result<Option<StaticAsset>>;

    /// Store a `.wasm` component binary by SHA-256 digest.
    fn put_wasm(&self, wasm_bytes: &[u8]) -> Result<String>;

    /// Read a stored `.wasm` component binary by SHA-256 digest.
    fn get_wasm(&self, wasm_sha256: &str) -> Result<Vec<u8>>;

    /// Garbage-collect unreferenced frontend and WASI blobs. Returns `(removed_frontends, removed_wasms)`.
    fn gc_unreferenced(
        &self,
        live_frontends: &BTreeSet<String>,
        live_wasms: &BTreeSet<String>,
    ) -> Result<(usize, usize)>;
}

/// Local filesystem content-addressed [`BlobStore`].
#[derive(Debug, Clone)]
pub struct LocalFsBlobStore {
    frontend_root: PathBuf,
    wasm_root: PathBuf,
}

impl LocalFsBlobStore {
    pub fn new(root: impl AsRef<Path>) -> Result<Self> {
        let frontend_root = root.as_ref().join("frontend");
        let wasm_root = root.as_ref().join("wasm");
        fs::create_dir_all(&frontend_root).map_err(|e| {
            CercisError::internal(format!(
                "create frontend blob dir '{}': {e}",
                frontend_root.display()
            ))
        })?;
        fs::create_dir_all(&wasm_root).map_err(|e| {
            CercisError::internal(format!(
                "create wasm blob dir '{}': {e}",
                wasm_root.display()
            ))
        })?;
        Ok(Self {
            frontend_root,
            wasm_root,
        })
    }

    fn validate_digest(digest: &str) -> Result<()> {
        if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(CercisError::bad_request("invalid sha256 blob digest"));
        }
        Ok(())
    }
}

impl BlobStore for LocalFsBlobStore {
    fn put_frontend_tar_gz(&self, archive_bytes: &[u8]) -> Result<String> {
        if archive_bytes.is_empty() {
            return Err(CercisError::bad_request(
                "frontend archive must not be empty",
            ));
        }
        if archive_bytes.len() > MAX_FRONTEND_ARCHIVE_BYTES {
            return Err(CercisError::bad_request(format!(
                "frontend archive exceeds {} MiB limit",
                MAX_FRONTEND_ARCHIVE_BYTES / (1024 * 1024)
            )));
        }

        let digest = sha256_hex(archive_bytes);
        let final_dir = self.frontend_root.join(&digest);
        if final_dir.is_dir() {
            return Ok(digest);
        }

        let tmp_dir = self
            .frontend_root
            .join(format!(".tmp-{digest}-{}", std::process::id()));
        if tmp_dir.exists() {
            let _ = fs::remove_dir_all(&tmp_dir);
        }
        fs::create_dir_all(&tmp_dir)
            .map_err(|e| CercisError::internal(format!("create temp frontend dir: {e}")))?;

        let unpack_result = (|| -> Result<()> {
            let decoder = GzDecoder::new(archive_bytes);
            let mut archive = Archive::new(decoder);
            let mut total_bytes = 0_u64;
            let mut file_count = 0_usize;

            for entry_res in archive
                .entries()
                .map_err(|e| CercisError::bad_request(format!("invalid tar.gz archive: {e}")))?
            {
                let mut entry = entry_res
                    .map_err(|e| CercisError::bad_request(format!("corrupt tar entry: {e}")))?;
                let entry_type = entry.header().entry_type();
                if entry_type == EntryType::Directory {
                    continue;
                }
                if entry_type != EntryType::Regular && entry_type != EntryType::Continuous {
                    return Err(CercisError::bad_request(
                        "frontend archive may only contain regular files and directories (symlinks are forbidden)",
                    ));
                }

                let rel_path =
                    sanitize_relative_path(&entry.path().map_err(|e| {
                        CercisError::bad_request(format!("invalid entry path: {e}"))
                    })?)?;
                if rel_path.as_os_str().is_empty() {
                    continue;
                }

                file_count += 1;
                if file_count > MAX_FRONTEND_FILES {
                    return Err(CercisError::bad_request(format!(
                        "frontend archive exceeds {MAX_FRONTEND_FILES} files limit"
                    )));
                }

                let size = entry.size();
                total_bytes = total_bytes.saturating_add(size);
                if total_bytes > MAX_FRONTEND_EXTRACTED_BYTES {
                    return Err(CercisError::bad_request(
                        "extracted frontend bundle exceeds 128 MiB limit",
                    ));
                }

                let dest = tmp_dir.join(&rel_path);
                if let Some(parent) = dest.parent() {
                    fs::create_dir_all(parent)
                        .map_err(|e| CercisError::internal(format!("create asset subdir: {e}")))?;
                }
                let mut buf = Vec::with_capacity(size as usize);
                entry
                    .by_ref()
                    .take(MAX_FRONTEND_EXTRACTED_BYTES + 1)
                    .read_to_end(&mut buf)
                    .map_err(|e| CercisError::bad_request(format!("read tar entry: {e}")))?;
                fs::write(&dest, &buf)
                    .map_err(|e| CercisError::internal(format!("write extracted asset: {e}")))?;
            }
            Ok(())
        })();

        if let Err(err) = unpack_result {
            let _ = fs::remove_dir_all(&tmp_dir);
            return Err(err);
        }

        if final_dir.exists() {
            let _ = fs::remove_dir_all(&tmp_dir);
        } else {
            fs::rename(&tmp_dir, &final_dir).map_err(|e| {
                let _ = fs::remove_dir_all(&tmp_dir);
                CercisError::internal(format!("publish extracted frontend bundle: {e}"))
            })?;
        }
        Ok(digest)
    }

    fn put_single_html(&self, html_bytes: &[u8]) -> Result<String> {
        let digest = sha256_hex(html_bytes);
        let final_dir = self.frontend_root.join(&digest);
        if final_dir.is_dir() {
            return Ok(digest);
        }
        let tmp_dir = self
            .frontend_root
            .join(format!(".tmp-html-{digest}-{}", std::process::id()));
        fs::create_dir_all(&tmp_dir)
            .map_err(|e| CercisError::internal(format!("create temp html dir: {e}")))?;
        fs::write(tmp_dir.join("index.html"), html_bytes)
            .map_err(|e| CercisError::internal(format!("write index.html: {e}")))?;
        if final_dir.exists() {
            let _ = fs::remove_dir_all(&tmp_dir);
        } else {
            fs::rename(&tmp_dir, &final_dir)
                .map_err(|e| CercisError::internal(format!("publish html dir: {e}")))?;
        }
        Ok(digest)
    }

    fn get_frontend_asset(
        &self,
        frontend_sha256: &str,
        request_path: &str,
        spa_fallback: bool,
    ) -> Result<Option<StaticAsset>> {
        Self::validate_digest(frontend_sha256)?;
        let bundle_dir = self.frontend_root.join(frontend_sha256);
        if !bundle_dir.is_dir() {
            return Ok(None);
        }

        let trimmed = request_path.trim_start_matches('/');
        let candidate_rel = if trimmed.is_empty() {
            PathBuf::from("index.html")
        } else {
            match sanitize_relative_path(Path::new(trimmed)) {
                Ok(rel) if !rel.as_os_str().is_empty() => rel,
                _ => return Ok(None),
            }
        };

        let exact = bundle_dir.join(&candidate_rel);
        if exact.is_file() {
            let bytes = fs::read(&exact)
                .map_err(|e| CercisError::internal(format!("read static asset: {e}")))?;
            let rel_str = candidate_rel.to_string_lossy();
            let immutable = rel_str.starts_with("assets/") && !rel_str.ends_with(".html");
            return Ok(Some(StaticAsset {
                bytes,
                content_type: guess_content_type(&exact),
                immutable_cache: immutable,
            }));
        }

        let dir_index = exact.join("index.html");
        if dir_index.is_file() {
            let bytes = fs::read(&dir_index)
                .map_err(|e| CercisError::internal(format!("read index.html: {e}")))?;
            return Ok(Some(StaticAsset {
                bytes,
                content_type: "text/html; charset=utf-8",
                immutable_cache: false,
            }));
        }

        if spa_fallback {
            let root_index = bundle_dir.join("index.html");
            if root_index.is_file() {
                let bytes = fs::read(&root_index)
                    .map_err(|e| CercisError::internal(format!("read spa fallback: {e}")))?;
                return Ok(Some(StaticAsset {
                    bytes,
                    content_type: "text/html; charset=utf-8",
                    immutable_cache: false,
                }));
            }
        }
        Ok(None)
    }

    fn put_wasm(&self, wasm_bytes: &[u8]) -> Result<String> {
        if wasm_bytes.len() < 8 || &wasm_bytes[..4] != b"\0asm" {
            return Err(CercisError::bad_request(
                "invalid WebAssembly binary: missing \\0asm magic header",
            ));
        }
        if wasm_bytes.len() > MAX_WASM_BYTES {
            return Err(CercisError::bad_request(
                "WASM component exceeds 64 MiB limit",
            ));
        }
        let digest = sha256_hex(wasm_bytes);
        let final_path = self.wasm_root.join(format!("{digest}.wasm"));
        if final_path.is_file() {
            return Ok(digest);
        }
        let tmp_path = self
            .wasm_root
            .join(format!(".tmp-{digest}-{}.wasm", std::process::id()));
        fs::write(&tmp_path, wasm_bytes)
            .map_err(|e| CercisError::internal(format!("write wasm blob: {e}")))?;
        fs::rename(&tmp_path, &final_path)
            .map_err(|e| CercisError::internal(format!("publish wasm blob: {e}")))?;
        Ok(digest)
    }

    fn get_wasm(&self, wasm_sha256: &str) -> Result<Vec<u8>> {
        Self::validate_digest(wasm_sha256)?;
        let path = self.wasm_root.join(format!("{wasm_sha256}.wasm"));
        fs::read(&path).map_err(|e| {
            CercisError::not_found(format!("wasm blob '{wasm_sha256}' not found: {e}"))
        })
    }

    fn gc_unreferenced(
        &self,
        live_frontends: &BTreeSet<String>,
        live_wasms: &BTreeSet<String>,
    ) -> Result<(usize, usize)> {
        let mut removed_fe = 0_usize;
        let mut removed_wasm = 0_usize;

        if let Ok(entries) = fs::read_dir(&self.frontend_root) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.len() == 64
                    && !live_frontends.contains(&name)
                    && fs::remove_dir_all(entry.path()).is_ok()
                {
                    removed_fe += 1;
                }
            }
        }

        if let Ok(entries) = fs::read_dir(&self.wasm_root) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if let Some(stem) = name.strip_suffix(".wasm")
                    && stem.len() == 64
                    && !live_wasms.contains(stem)
                    && fs::remove_file(entry.path()).is_ok()
                {
                    removed_wasm += 1;
                }
            }
        }
        Ok((removed_fe, removed_wasm))
    }
}

fn sanitize_relative_path(path: &Path) -> Result<PathBuf> {
    let mut clean = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(seg) => {
                let s = seg.to_str().ok_or_else(|| {
                    CercisError::bad_request("non-UTF8 file path in frontend archive")
                })?;
                if s.contains('\\') || s.contains('\0') {
                    return Err(CercisError::bad_request("illegal path character"));
                }
                clean.push(s);
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(CercisError::bad_request(
                    "path traversal ('..' or absolute path) is forbidden in frontend archive",
                ));
            }
        }
    }
    Ok(clean)
}

pub fn guess_content_type(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|ext| ext.to_str())
        .unwrap_or("")
        .to_ascii_lowercase()
        .as_str()
    {
        "html" | "htm" => "text/html; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" => "application/json; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        "ico" => "image/x-icon",
        "wasm" => "application/wasm",
        "woff2" => "font/woff2",
        "txt" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}
