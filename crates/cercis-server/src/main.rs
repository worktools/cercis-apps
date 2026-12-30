use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use cercis_server::{ServerConfig, ServerState, build_router, parse_port_from_listen};
use clap::Parser;

#[derive(Debug, Parser)]
#[command(
    name = "cercis-server",
    version,
    about = "Single-node full-stack snapshot app platform (Static Frontend + WASI 0.2 HTTP + UnionID CoW DB)"
)]
struct Args {
    #[arg(long, default_value = "127.0.0.1:7900")]
    listen: String,
    /// Control-plane base domain (e.g. apps.topix.im). Apps resolve at <slug>.<base-domain> and r<seq>--<slug>.<base-domain>.
    #[arg(long, default_value = "apps.localhost")]
    base_domain: String,
    /// Additional control-plane console domains (comma-separated, e.g. cercis.topix.im,apps.topix.im).
    #[arg(long, value_delimiter = ',')]
    console_hosts: Vec<String>,
    #[arg(long, default_value = "http")]
    public_scheme: String,
    #[arg(long)]
    public_port: Option<u16>,
    #[arg(long, default_value = "./.cercis-dev")]
    data_dir: PathBuf,
    /// Optional path to Cirru EDN (`config.cirru`) or TOML server config (defaults to `<data-dir>/config.cirru`).
    #[arg(long)]
    config_file: Option<PathBuf>,
    #[arg(long)]
    web_dist: Option<PathBuf>,
    #[arg(
        long,
        env = "CERCIS_MASTER_KEY",
        default_value = "cercis-dev-master-key-change-in-production"
    )]
    master_key: String,
    #[arg(long, default_value_t = false)]
    allow_open_registration: bool,
    #[arg(long, default_value = "http://127.0.0.1:7879")]
    unionid_url: String,
    #[arg(long)]
    unionid_admin_token: Option<String>,
    #[arg(long, default_value = "CERCIS_UNIONID_ADMIN_TOKEN")]
    unionid_admin_token_env: String,
    #[arg(long, default_value = "_empty")]
    unionid_seed_db: String,
    #[arg(
        long,
        env = "CERCIS_UNIONID_SEED_TOKEN",
        default_value = "boot_seed_token_replace_me"
    )]
    unionid_seed_token: String,
    /// Optional path to `unionid`'s `--tokens-file` kept in sync across Pod/process restarts.
    #[arg(long)]
    unionid_tokens_file: Option<PathBuf>,
    /// Sync `unionid_tokens_file` from `platform_meta.redb` and exit immediately (for k3s initContainer).
    #[arg(long, default_value_t = false)]
    sync_tokens_only: bool,
    #[arg(long, default_value_t = 300)]
    gc_interval_secs: u64,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    let admin_token = match args.unionid_admin_token {
        Some(tok) => tok,
        None => std::env::var(&args.unionid_admin_token_env).map_err(|_| {
            format!(
                "missing --unionid-admin-token or environment variable '{}'",
                args.unionid_admin_token_env
            )
        })?,
    };

    let mut console_hosts = args.console_hosts;
    if console_hosts.is_empty() {
        console_hosts.push(args.base_domain.clone());
    }

    if args.sync_tokens_only {
        let state = ServerState::new(ServerConfig {
            base_domain: args.base_domain.clone(),
            console_hosts,
            public_scheme: args.public_scheme,
            public_port: args.public_port,
            data_dir: args.data_dir,
            config_file: args.config_file,
            web_dist_dir: args.web_dist,
            master_secret: args.master_key,
            allow_open_registration: args.allow_open_registration,
            unionid_url: args.unionid_url,
            unionid_admin_token: admin_token,
            unionid_seed_db: args.unionid_seed_db,
            unionid_seed_token: args.unionid_seed_token,
            unionid_tokens_file: args.unionid_tokens_file,
            gc_interval: Duration::from_secs(args.gc_interval_secs.max(1)),
        })?;
        let synced = state.sync_unionid_tokens_file()?;
        println!("synced {synced} unionid token(s)");
        return Ok(());
    }

    let listener = tokio::net::TcpListener::bind(&args.listen).await?;
    let local_addr = listener.local_addr()?;
    let public_port = args.public_port.or_else(|| {
        if args.public_scheme.eq_ignore_ascii_case("https") {
            None
        } else {
            parse_port_from_listen(&local_addr.to_string())
        }
    });

    let state = ServerState::new(ServerConfig {
        base_domain: args.base_domain.clone(),
        console_hosts,
        public_scheme: args.public_scheme,
        public_port,
        data_dir: args.data_dir,
        config_file: args.config_file,
        web_dist_dir: args.web_dist,
        master_secret: args.master_key,
        allow_open_registration: args.allow_open_registration,
        unionid_url: args.unionid_url,
        unionid_admin_token: admin_token,
        unionid_seed_db: args.unionid_seed_db,
        unionid_seed_token: args.unionid_seed_token,
        unionid_tokens_file: args.unionid_tokens_file,
        gc_interval: Duration::from_secs(args.gc_interval_secs.max(1)),
    })?;

    let shutdown = Arc::new(AtomicBool::new(false));
    let gc_handle = state.spawn_gc_worker(Arc::clone(&shutdown));
    let cron_handle = state.spawn_cron_worker(Arc::clone(&shutdown));
    let reaper_handle = state.runtime.spawn_idle_reaper(Arc::clone(&shutdown));
    let app = build_router(Arc::clone(&state));

    println!(
        "cercis-server listening on http://{local_addr} (control plane: {})",
        state.format_host_url(None)
    );

    let shutdown_signal = Arc::clone(&shutdown);
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            let _ = tokio::signal::ctrl_c().await;
            shutdown_signal.store(true, Ordering::Release);
        })
        .await?;

    shutdown.store(true, Ordering::Release);
    state.notify_schedules_changed();
    gc_handle.abort();
    cron_handle.abort();
    reaper_handle.abort();
    Ok(())
}
