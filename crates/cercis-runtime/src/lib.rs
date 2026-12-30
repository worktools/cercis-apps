//! Standard `wasi:http/proxy@0.2` WebAssembly Component runtime host with
//! AOT `.cwasm` precompilation, bounded memory & CPU epoch limits, SSRF-safe
//! outbound HTTP capability filtering, and Scale-to-0 idle eviction.
//!
//! Compatible out-of-the-box with `calcit wasi --world http` (including
//! `calcit-lang/unionid.calcit` via `CALCIT_HTTP_UPSTREAMS`), Rust, TinyGo,
//! MoonBit, and JS `wasi:http/proxy@0.2` components.
//!
//! TODO(runtime-json-wasi-fallback): If non-HTTP CLI batch scripts ever need
//! hosting without compiling to `wasi:http/proxy@0.2`, add an optional
//! `wasi:cli/command` stdin/stdout JSON adapter module alongside this proxy host.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::future::Future;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::time::{Duration, Instant};

use bytes::Bytes;
use cercis_core::{CercisError, Result};
use http::{HeaderMap, HeaderValue, Method, StatusCode, Uri};
use http_body_util::{BodyExt, Full};
use tokio::sync::Notify;
use wasmtime::component::{Component, Linker, ResourceTable};
use wasmtime::{Config, Engine, Store, StoreLimits, StoreLimitsBuilder};
use wasmtime_wasi::p2::pipe::MemoryOutputPipe;
use wasmtime_wasi::{WasiCtx, WasiCtxView, WasiView};
use wasmtime_wasi_http::p2::bindings::ProxyPre;
use wasmtime_wasi_http::p2::bindings::http::types::Scheme;
use wasmtime_wasi_http::{
    Error as WasiHttpError, RequestOptions, WasiBody, WasiHttpCtx, WasiHttpCtxView, WasiHttpHooks,
    WasiHttpView,
};

const EPOCH_TICK_INTERVAL: Duration = Duration::from_millis(20);
const MAX_CAPTURED_STDERR_BYTES: usize = 16 * 1024;
const MAX_RESPONSE_BODY_BYTES: usize = 16 * 1024 * 1024;

/// Configuration for the [`WasiHttpPool`].
#[derive(Debug, Clone)]
pub struct RuntimeConfig {
    pub cwasm_dir: PathBuf,
    pub unionid_url: String,
    pub max_memory_bytes: usize,
    pub request_timeout: Duration,
    pub idle_unload: Duration,
    pub max_loaded_components: usize,
}

impl RuntimeConfig {
    pub fn with_defaults(cwasm_dir: impl Into<PathBuf>, unionid_url: impl Into<String>) -> Self {
        let idle_unload_secs = std::env::var("CERCIS_WASI_IDLE_UNLOAD_SECS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .map(|s| s.max(5))
            .unwrap_or(60);
        let max_loaded_components = std::env::var("CERCIS_WASI_MAX_LOADED")
            .ok()
            .and_then(|v| v.trim().parse::<usize>().ok())
            .map(|n| n.max(1))
            .unwrap_or(16);
        Self {
            cwasm_dir: cwasm_dir.into(),
            unionid_url: unionid_url.into(),
            max_memory_bytes: 64 * 1024 * 1024,
            request_timeout: Duration::from_secs(10),
            idle_unload: Duration::from_secs(idle_unload_secs),
            max_loaded_components,
        }
    }
}

/// Per-invocation context for one HTTP request routed to a specific Revision.
#[derive(Debug, Clone)]
pub struct WasiInvocationContext {
    pub app_slug: String,
    pub revision_seq: u64,
    pub is_production: bool,
    pub wasm_sha256: String,
    pub db_token: String,
    pub allowed_egress_origins: Vec<String>,
    pub extra_env: BTreeMap<String, String>,
}

/// Incoming HTTP request payload forwarded to a WASI component.
#[derive(Debug, Clone)]
pub struct WasiHttpInput {
    pub method: Method,
    pub uri: Uri,
    pub host_authority: String,
    pub is_https: bool,
    pub headers: HeaderMap,
    pub body: Bytes,
}

/// Materialized HTTP response + captured stderr from a WASI component invocation.
#[derive(Debug, Clone)]
pub struct WasiHttpOutput {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Bytes,
    pub stderr: String,
    pub duration_ms: u64,
    pub cold_loaded: bool,
}

struct OutboundAllowlistHooks {
    allowed_origins: Arc<BTreeSet<String>>,
}

impl OutboundAllowlistHooks {
    fn check_origin_allowed(
        &self,
        uri: &Uri,
        headers: &HeaderMap,
    ) -> std::result::Result<(), WasiHttpError> {
        let scheme = uri.scheme_str().unwrap_or("http").to_ascii_lowercase();
        let authority = match uri.authority().map(|a| a.as_str().to_owned()) {
            Some(auth) => auth,
            None => headers
                .get(http::header::HOST)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned)
                .ok_or(WasiHttpError::HttpRequestUriInvalid)?,
        };
        let normalized = format!("{scheme}://{}", authority.to_ascii_lowercase());
        if self.allowed_origins.contains(&normalized) {
            Ok(())
        } else {
            Err(WasiHttpError::HttpRequestDenied)
        }
    }
}

impl WasiHttpHooks for OutboundAllowlistHooks {
    fn default_scheme(&mut self) -> Option<http::uri::Scheme> {
        Some(http::uri::Scheme::HTTP)
    }

    fn send_request(
        &mut self,
        request: http::Request<WasiBody>,
        options: Option<RequestOptions>,
        fut: Box<dyn Future<Output = std::result::Result<(), WasiHttpError>> + Send>,
    ) -> Box<
        dyn Future<
                Output = std::result::Result<
                    (
                        http::Response<WasiBody>,
                        Box<dyn Future<Output = std::result::Result<(), WasiHttpError>> + Send>,
                    ),
                    WasiHttpError,
                >,
            > + Send,
    > {
        let _ = fut;
        if let Err(denied) = self.check_origin_allowed(request.uri(), request.headers()) {
            return Box::new(async move { Err(denied) });
        }
        Box::new(async move {
            let (res, io) = wasmtime_wasi_http::default_send_request(request, options).await?;
            Ok((
                res.map(BodyExt::boxed_unsync),
                Box::new(io)
                    as Box<dyn Future<Output = std::result::Result<(), WasiHttpError>> + Send>,
            ))
        })
    }
}

struct GuestStoreState {
    wasi: WasiCtx,
    http: WasiHttpCtx,
    table: ResourceTable,
    hooks: OutboundAllowlistHooks,
    limits: StoreLimits,
}

impl WasiView for GuestStoreState {
    fn ctx(&mut self) -> WasiCtxView<'_> {
        WasiCtxView {
            ctx: &mut self.wasi,
            table: &mut self.table,
        }
    }
}

impl WasiHttpView for GuestStoreState {
    fn http(&mut self) -> WasiHttpCtxView<'_> {
        WasiHttpCtxView {
            ctx: &mut self.http,
            table: &mut self.table,
            hooks: &mut self.hooks,
        }
    }
}

struct CachedProxyEntry {
    pre: ProxyPre<GuestStoreState>,
    last_used: Mutex<Instant>,
}

struct EpochTickerState {
    active: usize,
    shutdown: bool,
}

/// RAII guard that wakes the Wasmtime epoch ticker while at least one WASI invocation is in flight
/// and lets it park completely (0 CPU wakeups) when the server is idle.
struct EpochActivityGuard {
    state: Arc<(Mutex<EpochTickerState>, Condvar)>,
}

impl EpochActivityGuard {
    fn acquire(state: &Arc<(Mutex<EpochTickerState>, Condvar)>) -> Self {
        let mut guard = state
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let was_idle = guard.active == 0;
        guard.active += 1;
        if was_idle {
            state.1.notify_one();
        }
        drop(guard);
        Self {
            state: Arc::clone(state),
        }
    }
}

impl Drop for EpochActivityGuard {
    fn drop(&mut self) {
        let mut guard = self
            .state
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.active = guard.active.saturating_sub(1);
    }
}

/// Thread-safe Wasmtime `wasi:http/proxy@0.2` runtime pool with Scale-to-0 unloading.
#[derive(Clone)]
pub struct WasiHttpPool {
    inner: Arc<WasiHttpPoolInner>,
}

struct WasiHttpPoolInner {
    config: RuntimeConfig,
    unionid_origin: String,
    engine: Engine,
    linker: Linker<GuestStoreState>,
    loaded: RwLock<BTreeMap<String, Arc<CachedProxyEntry>>>,
    epoch_state: Arc<(Mutex<EpochTickerState>, Condvar)>,
    reaper_notify: Arc<Notify>,
}

impl Drop for WasiHttpPoolInner {
    fn drop(&mut self) {
        let mut guard = self
            .epoch_state
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.shutdown = true;
        self.epoch_state.1.notify_all();
    }
}

impl WasiHttpPool {
    pub fn new(config: RuntimeConfig) -> Result<Self> {
        fs::create_dir_all(&config.cwasm_dir).map_err(|e| {
            CercisError::internal(format!(
                "create cwasm cache dir '{}': {e}",
                config.cwasm_dir.display()
            ))
        })?;
        let unionid_origin = normalize_origin(&config.unionid_url)?;

        let mut wt_cfg = Config::new();
        wt_cfg.wasm_component_model(true);
        wt_cfg.wasm_component_model_async(true);
        wt_cfg.epoch_interruption(true);

        let engine = Engine::new(&wt_cfg)
            .map_err(|e| CercisError::internal(format!("init wasmtime engine: {e}")))?;

        let mut linker: Linker<GuestStoreState> = Linker::new(&engine);
        wasmtime_wasi::p2::add_to_linker_async(&mut linker)
            .map_err(|e| CercisError::internal(format!("link wasip2 interfaces: {e}")))?;
        wasmtime_wasi_http::p2::add_only_http_to_linker_async(&mut linker)
            .map_err(|e| CercisError::internal(format!("link wasi-http p2 interfaces: {e}")))?;

        let epoch_state = Arc::new((
            Mutex::new(EpochTickerState {
                active: 0,
                shutdown: false,
            }),
            Condvar::new(),
        ));
        let ticker_engine = engine.weak();
        let ticker_state = Arc::clone(&epoch_state);
        std::thread::Builder::new()
            .name("cercis-wasmtime-epoch".into())
            .spawn(move || {
                let (lock, cvar) = &*ticker_state;
                let mut guard = lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                loop {
                    while guard.active == 0 && !guard.shutdown {
                        guard = cvar
                            .wait(guard)
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                    }
                    if guard.shutdown {
                        break;
                    }
                    let (next_guard, _) = cvar
                        .wait_timeout(guard, EPOCH_TICK_INTERVAL)
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    guard = next_guard;
                    if guard.shutdown {
                        break;
                    }
                    if guard.active > 0 {
                        let Some(eng) = ticker_engine.upgrade() else {
                            break;
                        };
                        eng.increment_epoch();
                    }
                }
            })
            .map_err(|e| CercisError::internal(format!("spawn epoch ticker thread: {e}")))?;

        Ok(Self {
            inner: Arc::new(WasiHttpPoolInner {
                config,
                unionid_origin,
                engine,
                linker,
                loaded: RwLock::new(BTreeMap::new()),
                epoch_state,
                reaper_notify: Arc::new(Notify::new()),
            }),
        })
    }

    fn cwasm_path(&self, wasm_sha256: &str) -> PathBuf {
        self.inner
            .config
            .cwasm_dir
            .join(format!("{wasm_sha256}.cwasm"))
    }

    /// Validate that `wasm_bytes` is a valid `wasi:http/proxy@0.2` WebAssembly Component
    /// and precompile it to native `.cwasm` machine code on disk.
    pub fn precompile_and_validate(&self, wasm_sha256: &str, wasm_bytes: &[u8]) -> Result<PathBuf> {
        let cwasm_bytes = self
            .inner
            .engine
            .precompile_component(wasm_bytes)
            .map_err(|e| {
                CercisError::bad_request(format!("invalid WebAssembly Component: {e:#}"))
            })?;

        // Verify that the component satisfies `wasi:http/proxy@0.2` linking & exports.
        // SAFETY: `cwasm_bytes` was just produced by `self.inner.engine.precompile_component`
        // in this exact process.
        let component = unsafe { Component::deserialize(&self.inner.engine, &cwasm_bytes) }
            .map_err(|e| CercisError::internal(format!("deserialize precompiled cwasm: {e:#}")))?;
        let instance_pre = self.inner.linker.instantiate_pre(&component).map_err(|e| {
            CercisError::bad_request(format!(
                "component imports are incompatible with standard wasi:http/proxy@0.2: {e:#}"
            ))
        })?;
        let pre = ProxyPre::new(instance_pre).map_err(|e| {
            CercisError::bad_request(format!(
                "component does not export standard wasi:http/incoming-handler@0.2: {e:#}"
            ))
        })?;

        let final_path = self.cwasm_path(wasm_sha256);
        let tmp_path = self
            .inner
            .config
            .cwasm_dir
            .join(format!(".tmp-{wasm_sha256}-{}.cwasm", std::process::id()));
        fs::write(&tmp_path, &cwasm_bytes)
            .map_err(|e| CercisError::internal(format!("write cwasm cache: {e}")))?;
        fs::rename(&tmp_path, &final_path)
            .map_err(|e| CercisError::internal(format!("publish cwasm cache: {e}")))?;

        // Seed hot cache immediately (bounded by `max_loaded_components` LRU cap).
        self.insert_cached_proxy(wasm_sha256, pre);

        Ok(final_path)
    }

    fn insert_cached_proxy(
        &self,
        wasm_sha256: &str,
        pre: ProxyPre<GuestStoreState>,
    ) -> Arc<CachedProxyEntry> {
        let mut map = self
            .inner
            .loaded
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let max_cap = self.inner.config.max_loaded_components.max(1);
        if !map.contains_key(wasm_sha256) && map.len() >= max_cap {
            // Evict least-recently-used component to keep memory strictly bounded.
            let oldest_key = map
                .iter()
                .min_by_key(|(_, entry)| {
                    *entry
                        .last_used
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                })
                .map(|(k, _)| k.clone());
            if let Some(k) = oldest_key {
                map.remove(&k);
            }
        }
        let entry = Arc::new(CachedProxyEntry {
            pre,
            last_used: Mutex::new(Instant::now()),
        });
        map.insert(wasm_sha256.to_owned(), Arc::clone(&entry));
        drop(map);
        self.inner.reaper_notify.notify_one();
        entry
    }

    /// Return the number of currently resident `Component` handles in memory.
    pub fn loaded_count(&self) -> usize {
        self.inner
            .loaded
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    /// Return the number of currently executing WASI invocations.
    pub fn active_invocations(&self) -> usize {
        self.inner
            .epoch_state
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .active
    }

    /// Configured idle unload duration in seconds.
    pub fn idle_unload_secs(&self) -> u64 {
        self.inner.config.idle_unload.as_secs()
    }

    /// Compute how long until the oldest resident component reaches `idle_unload`,
    /// or `None` when already scaled to zero (`loaded_count() == 0`).
    pub fn next_eviction_delay(&self) -> Option<Duration> {
        let max_idle = self.inner.config.idle_unload;
        let map = self
            .inner
            .loaded
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if map.is_empty() {
            return None;
        }
        let min_remaining = map
            .values()
            .map(|entry| {
                let elapsed = entry
                    .last_used
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .elapsed();
                max_idle.saturating_sub(elapsed)
            })
            .min()
            .unwrap_or(Duration::ZERO);
        Some(min_remaining.max(Duration::from_millis(250)))
    }

    /// Spawn a demand-driven Scale-to-0 reaper task. When 0 components are resident in memory,
    /// the task parks on `Notify` with zero wakeups and zero CPU usage.
    pub fn spawn_idle_reaper(&self, shutdown: Arc<AtomicBool>) -> tokio::task::JoinHandle<()> {
        let pool = self.clone();
        tokio::spawn(async move {
            while !shutdown.load(Ordering::Acquire) {
                let Some(delay) = pool.next_eviction_delay() else {
                    pool.inner.reaper_notify.notified().await;
                    continue;
                };
                tokio::select! {
                    _ = tokio::time::sleep(delay) => {
                        if shutdown.load(Ordering::Acquire) {
                            break;
                        }
                        let _ = pool.evict_idle();
                    }
                    _ = pool.inner.reaper_notify.notified() => {}
                }
            }
        })
    }

    /// Evict all cached `Component` handles that have been idle for at least `idle_unload`.
    /// Returns the number of unloaded components (Scale-to-0).
    pub fn evict_idle(&self) -> usize {
        if self.loaded_count() == 0 {
            return 0;
        }
        let max_idle = self.inner.config.idle_unload;
        let mut map = self
            .inner
            .loaded
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let before = map.len();
        map.retain(|_, entry| {
            let last = *entry
                .last_used
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            last.elapsed() < max_idle
        });
        before.saturating_sub(map.len())
    }

    /// Explicitly unload a specific WASM digest from memory (and optionally remove its `.cwasm`).
    pub fn unload(&self, wasm_sha256: &str, remove_cwasm: bool) {
        self.inner
            .loaded
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(wasm_sha256);
        if remove_cwasm {
            let _ = fs::remove_file(self.cwasm_path(wasm_sha256));
        }
    }

    fn load_or_get_proxy(
        &self,
        wasm_sha256: &str,
        fallback_wasm_loader: impl FnOnce() -> Result<Vec<u8>>,
    ) -> Result<(ProxyPre<GuestStoreState>, bool)> {
        if let Some(existing) = self
            .inner
            .loaded
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(wasm_sha256)
            .cloned()
        {
            *existing
                .last_used
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Instant::now();
            return Ok((existing.pre.clone(), false));
        }

        let cwasm_path = self.cwasm_path(wasm_sha256);
        if !cwasm_path.is_file() {
            let raw_wasm = fallback_wasm_loader()?;
            self.precompile_and_validate(wasm_sha256, &raw_wasm)?;
            let entry = self
                .inner
                .loaded
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(wasm_sha256)
                .cloned()
                .ok_or_else(|| CercisError::internal("precompiled entry missing"))?;
            return Ok((entry.pre.clone(), true));
        }

        // SAFETY: `cwasm_path` is managed exclusively inside `cwasm_dir` by this binary's
        // `Engine::precompile_component`. If Wasmtime rejects a stale engine version header,
        // we fall back to recompiling from the content-addressed `.wasm` source blob.
        let component =
            match unsafe { Component::deserialize_file(&self.inner.engine, &cwasm_path) } {
                Ok(comp) => comp,
                Err(_) => {
                    let raw_wasm = fallback_wasm_loader()?;
                    self.precompile_and_validate(wasm_sha256, &raw_wasm)?;
                    let entry = self
                        .inner
                        .loaded
                        .read()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .get(wasm_sha256)
                        .cloned()
                        .ok_or_else(|| CercisError::internal("recompiled entry missing"))?;
                    return Ok((entry.pre.clone(), true));
                }
            };

        let instance_pre =
            self.inner.linker.instantiate_pre(&component).map_err(|e| {
                CercisError::internal(format!("instantiate_pre cached cwasm: {e:#}"))
            })?;
        let pre = ProxyPre::new(instance_pre)
            .map_err(|e| CercisError::internal(format!("ProxyPre cached cwasm: {e:#}")))?;

        let entry = self.insert_cached_proxy(wasm_sha256, pre);
        Ok((entry.pre.clone(), true))
    }

    /// Execute one incoming HTTP request against the target Revision's WASI 0.2 HTTP component.
    pub async fn invoke_http(
        &self,
        ctx: WasiInvocationContext,
        input: WasiHttpInput,
        fallback_wasm_loader: impl FnOnce() -> Result<Vec<u8>> + Send + 'static,
    ) -> Result<WasiHttpOutput> {
        let started = Instant::now();
        let _epoch_guard = EpochActivityGuard::acquire(&self.inner.epoch_state);
        // Fast warm path stays on the current worker thread; cold `.cwasm` deserialization
        // is offloaded to `spawn_blocking` so concurrent requests are never stalled.
        let (pre, cold_loaded) = if let Some(existing) = self
            .inner
            .loaded
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&ctx.wasm_sha256)
            .cloned()
        {
            *existing
                .last_used
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Instant::now();
            (existing.pre.clone(), false)
        } else {
            let pool = self.clone();
            let sha = ctx.wasm_sha256.clone();
            tokio::task::spawn_blocking(move || pool.load_or_get_proxy(&sha, fallback_wasm_loader))
                .await
                .map_err(|e| {
                    CercisError::internal(format!("cold-load WASI task panicked: {e}"))
                })??
        };

        let mut allowed_origins = BTreeSet::new();
        allowed_origins.insert(self.inner.unionid_origin.clone());
        for raw_origin in &ctx.allowed_egress_origins {
            if let Ok(norm) = normalize_origin(raw_origin)
                && !is_prohibited_metadata_origin(&norm)
            {
                allowed_origins.insert(norm);
            }
        }

        let stderr_pipe = MemoryOutputPipe::new(MAX_CAPTURED_STDERR_BYTES);
        let stdout_pipe = MemoryOutputPipe::new(MAX_CAPTURED_STDERR_BYTES);

        let mut wasi_builder = WasiCtx::builder();
        wasi_builder.stdout(stdout_pipe.clone());
        wasi_builder.stderr(stderr_pipe.clone());

        // User-defined env vars first so platform-managed UnionID bindings take precedence.
        for (k, v) in &ctx.extra_env {
            wasi_builder.env(k, v);
        }
        wasi_builder.env("CERCIS_APP_SLUG", &ctx.app_slug);
        wasi_builder.env("CERCIS_REVISION", format!("r{}", ctx.revision_seq));
        wasi_builder.env(
            "CERCIS_ENV",
            if ctx.is_production {
                "production"
            } else {
                "preview"
            },
        );
        wasi_builder.env(
            "CALCIT_HTTP_UPSTREAMS",
            format!("unionid={}", self.inner.unionid_origin),
        );
        wasi_builder.env("UNIONID_HTTP_URL", &self.inner.unionid_origin);
        wasi_builder.env("UNIONID_AUTH_TOKEN", &ctx.db_token);

        let limits = StoreLimitsBuilder::new()
            .memory_size(self.inner.config.max_memory_bytes)
            .instances(16)
            .tables(32)
            .memories(8)
            .build();

        let mut store = Store::new(
            &self.inner.engine,
            GuestStoreState {
                wasi: wasi_builder.build(),
                http: WasiHttpCtx::new(),
                table: ResourceTable::new(),
                hooks: OutboundAllowlistHooks {
                    allowed_origins: Arc::new(allowed_origins),
                },
                limits,
            },
        );
        store.limiter(|state| &mut state.limits);

        let deadline_ticks = (self.inner.config.request_timeout.as_millis()
            / EPOCH_TICK_INTERVAL.as_millis())
        .max(2) as u64;
        store.set_epoch_deadline(deadline_ticks);

        let path_and_query = input
            .uri
            .path_and_query()
            .map(|pq| pq.as_str())
            .unwrap_or("/");
        let mut req_builder = http::Request::builder()
            .method(input.method)
            .uri(path_and_query);
        for (name, value) in &input.headers {
            req_builder = req_builder.header(name, value);
        }
        if !input.headers.contains_key(http::header::HOST)
            && let Ok(hv) = HeaderValue::from_str(&input.host_authority)
        {
            req_builder = req_builder.header(http::header::HOST, hv);
        }
        let hyper_req = req_builder
            .body(Full::new(input.body))
            .map_err(|e| CercisError::bad_request(format!("construct WASI HTTP request: {e}")))?;

        let scheme = if input.is_https {
            Scheme::Https
        } else {
            Scheme::Http
        };
        let (tx, rx) = tokio::sync::oneshot::channel();
        let req_res = store
            .data_mut()
            .http()
            .new_incoming_request(scheme, hyper_req)
            .map_err(|e| CercisError::bad_request(format!("prepare incoming request: {e:#}")))?;
        let out_res = store
            .data_mut()
            .http()
            .new_response_outparam(tx)
            .map_err(|e| CercisError::internal(format!("prepare response outparam: {e:#}")))?;

        let guest_task = tokio::task::spawn(async move {
            let proxy = pre.instantiate_async(&mut store).await?;
            proxy
                .wasi_http_incoming_handler()
                .call_handle(store, req_res, out_res)
                .await
        });

        let collect_stderr = || -> String {
            let mut out = String::new();
            let err_bytes = stderr_pipe.contents();
            if !err_bytes.is_empty() {
                out.push_str(&String::from_utf8_lossy(&err_bytes));
            }
            let std_bytes = stdout_pipe.contents();
            if !std_bytes.is_empty() {
                if !out.is_empty() && !out.ends_with('\n') {
                    out.push('\n');
                }
                out.push_str(&String::from_utf8_lossy(&std_bytes));
            }
            out
        };

        let timeout_dur = self.inner.config.request_timeout;
        let hyper_resp = match tokio::time::timeout(timeout_dur, rx).await {
            Err(_) => {
                guest_task.abort();
                let stderr = collect_stderr();
                let suffix = if stderr.trim().is_empty() {
                    String::new()
                } else {
                    format!(" (stderr: {})", stderr.trim())
                };
                return Err(CercisError::new(
                    "E_TIMEOUT",
                    format!(
                        "WASI handler exceeded {}s execution timeout{suffix}",
                        timeout_dur.as_secs()
                    ),
                ));
            }
            Ok(Ok(Ok(resp))) => resp,
            Ok(Ok(Err(code))) => {
                let _ = guest_task.await;
                let stderr = collect_stderr();
                return Err(CercisError::internal(format!(
                    "WASI handler returned transport error ({code:?}): {stderr}"
                )));
            }
            Ok(Err(_)) => {
                let task_err = match guest_task.await {
                    Ok(Ok(())) => "guest exited without writing HTTP response".to_owned(),
                    Ok(Err(err)) => format!("{err:#}"),
                    Err(join_err) => format!("guest task panicked: {join_err}"),
                };
                let stderr = collect_stderr();
                let detail = if stderr.trim().is_empty() {
                    task_err
                } else {
                    format!("{task_err}\nstderr:\n{stderr}")
                };
                return Err(CercisError::internal(format!(
                    "WASI execution trapped: {detail}"
                )));
            }
        };

        let status = hyper_resp.status();
        let headers = hyper_resp.headers().clone();
        let collected = tokio::time::timeout(timeout_dur, hyper_resp.into_body().collect())
            .await
            .map_err(|_| {
                CercisError::new(
                    "E_TIMEOUT",
                    format!(
                        "WASI response body stream timed out after {}s",
                        timeout_dur.as_secs()
                    ),
                )
            })?
            .map_err(|e| CercisError::internal(format!("read WASI response stream: {e:?}")))?;
        let body = collected.to_bytes();
        if body.len() > MAX_RESPONSE_BODY_BYTES {
            return Err(CercisError::bad_request(
                "WASI response body exceeded 16 MiB limit",
            ));
        }
        // Wait briefly for guest epilogue (`cabi_post_*`) to finish cleanly.
        let _ = tokio::time::timeout(Duration::from_millis(500), guest_task).await;

        Ok(WasiHttpOutput {
            status,
            headers,
            body,
            stderr: collect_stderr(),
            duration_ms: started.elapsed().as_millis() as u64,
            cold_loaded,
        })
    }
}

/// Normalize `"http://127.0.0.1:7879/"` -> `"http://127.0.0.1:7879"`.
pub fn normalize_origin(raw: &str) -> Result<String> {
    let uri: Uri = raw
        .trim()
        .parse()
        .map_err(|e| CercisError::bad_request(format!("invalid origin URL '{raw}': {e}")))?;
    let scheme = uri
        .scheme_str()
        .ok_or_else(|| CercisError::bad_request(format!("origin '{raw}' missing scheme")))?
        .to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(CercisError::bad_request(format!(
            "origin '{raw}' must use http or https"
        )));
    }
    let authority = uri
        .authority()
        .ok_or_else(|| CercisError::bad_request(format!("origin '{raw}' missing host authority")))?
        .as_str()
        .to_ascii_lowercase();
    Ok(format!("{scheme}://{authority}"))
}

fn is_prohibited_metadata_origin(origin: &str) -> bool {
    origin.contains("169.254.169.254") || origin.contains("metadata.google.internal")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origin_normalization_and_invalid_wasm_rejection() {
        assert_eq!(
            normalize_origin("http://127.0.0.1:7879/").unwrap(),
            "http://127.0.0.1:7879"
        );
        assert_eq!(
            normalize_origin("HTTPS://Api.Example.com:8443").unwrap(),
            "https://api.example.com:8443"
        );
        assert!(normalize_origin("ftp://example.com").is_err());

        let tmp = tempfile::tempdir().unwrap();
        let pool = WasiHttpPool::new(RuntimeConfig::with_defaults(
            tmp.path(),
            "http://127.0.0.1:7879",
        ))
        .unwrap();
        assert!(
            pool.precompile_and_validate("0".repeat(64).as_str(), b"not-a-wasm")
                .is_err()
        );
        assert_eq!(pool.loaded_count(), 0);
        assert_eq!(pool.active_invocations(), 0);
        assert!(pool.next_eviction_delay().is_none());
        assert_eq!(pool.evict_idle(), 0);
    }
}
