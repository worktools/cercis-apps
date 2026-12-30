//! End-to-end integration tests for `cercis-apps`:
//! 1. Portable full control-plane + CLI browser-triggered device login (`cercis login`)
//!    + snapshot deploy + CoW fork + `cercis verify` + Promote + Rollback + GC test (runs in CI).
//! 2. Real `unionid v0.16.0` (`--db-dir --admin-token-env`) + Real Calcit `wasi:http/proxy@0.2`
//!    (`examples/calcit-fullstack-notes/build/program.wasm`) full-stack CoW isolation &
//!    production data continuity test (runs automatically whenever `unionid` & `program.wasm` exist).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Path as AxumPath, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use cercis_core::cos::{hmac_sha1_hex, sha1_hex};
use cercis_server::{ServerConfig, ServerState, build_router};
use tokio::net::TcpListener;

/// Lightweight in-memory `unionid v0.16.0` Admin + Query protocol stub so CI runners
/// without a preinstalled `unionid` binary still exercise the full Cercis control-plane,
/// browser-triggered `cercis login` CLI flow, CoW branch lifecycle, Promote, and Rollback.
#[derive(Clone, Default)]
struct MockUnionIdHub {
    admin_token: String,
    dbs: Arc<Mutex<BTreeMap<String, String>>>, // db_name -> token
}

async fn start_mock_unionid_hub(admin_token: &str, seed_token: &str) -> String {
    let mut initial = BTreeMap::new();
    initial.insert("_empty".to_owned(), seed_token.to_owned());
    let hub = MockUnionIdHub {
        admin_token: admin_token.to_owned(),
        dbs: Arc::new(Mutex::new(initial)),
    };

    let app = Router::new()
        .route(
            "/v1/admin/dbs",
            get(
                |State(h): State<MockUnionIdHub>, headers: HeaderMap| async move {
                    if !check_bearer(&headers, &h.admin_token) {
                        return StatusCode::UNAUTHORIZED.into_response();
                    }
                    let map = h.dbs.lock().unwrap();
                    let list: Vec<_> = map
                        .keys()
                        .map(|name| {
                            serde_json::json!({
                                "name": name,
                                "open": false,
                                "dynamic": name != "_empty",
                                "exists": true,
                                "bytes": 4096,
                            })
                        })
                        .collect();
                    Json(serde_json::json!({
                        "version": 1,
                        "ok": true,
                        "dbs": list,
                        "open_dbs": 0,
                        "idle_dbs": list.len(),
                    }))
                    .into_response()
                },
            ),
        )
        .route(
            "/v1/admin/dbs/fork",
            post(
                |State(h): State<MockUnionIdHub>,
                 headers: HeaderMap,
                 Json(body): Json<serde_json::Value>| async move {
                    if !check_bearer(&headers, &h.admin_token) {
                        return StatusCode::UNAUTHORIZED.into_response();
                    }
                    let src = body["source"].as_str().unwrap_or("").to_owned();
                    let dst = body["target"].as_str().unwrap_or("").to_owned();
                    let mut map = h.dbs.lock().unwrap();
                    if !map.contains_key(&src) {
                        return StatusCode::NOT_FOUND.into_response();
                    }
                    if map.contains_key(&dst) {
                        return StatusCode::CONFLICT.into_response();
                    }
                    let tok = format!("uid_fork_mock_{dst}");
                    map.insert(dst.clone(), tok.clone());
                    (
                        StatusCode::CREATED,
                        Json(serde_json::json!({
                            "version": 1,
                            "ok": true,
                            "source": src,
                            "target": dst,
                            "clone_mode": "reflink",
                            "bytes": 4096,
                            "token": tok,
                        })),
                    )
                        .into_response()
                },
            ),
        )
        .route(
            "/v1/admin/dbs/{name}",
            delete(
                |State(h): State<MockUnionIdHub>,
                 headers: HeaderMap,
                 AxumPath(name): AxumPath<String>| async move {
                    if !check_bearer(&headers, &h.admin_token) {
                        return StatusCode::UNAUTHORIZED.into_response();
                    }
                    if name == "_empty" {
                        return StatusCode::FORBIDDEN.into_response();
                    }
                    let removed = h.dbs.lock().unwrap().remove(&name).is_some();
                    if !removed {
                        return StatusCode::NOT_FOUND.into_response();
                    }
                    Json(serde_json::json!({
                        "version": 1,
                        "ok": true,
                        "name": name,
                        "removed_file": true,
                        "revoked_tokens": 1,
                    }))
                    .into_response()
                },
            ),
        )
        .route(
            "/v1/query",
            post(
                |State(h): State<MockUnionIdHub>,
                 headers: HeaderMap,
                 Json(body): Json<serde_json::Value>| async move {
                    let authed = headers
                        .get(header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .and_then(|s| s.strip_prefix("Bearer "))
                        .is_some_and(|tok| h.dbs.lock().unwrap().values().any(|v| v == tok));
                    if !authed {
                        return StatusCode::UNAUTHORIZED.into_response();
                    }
                    Json(serde_json::json!({
                        "version": 1,
                        "request_id": body["request_id"],
                        "ok": true,
                        "message": "ok",
                        "rows": [],
                    }))
                    .into_response()
                },
            ),
        )
        .with_state(hub);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

fn check_bearer(headers: &HeaderMap, expected: &str) -> bool {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .is_some_and(|tok| tok == expected)
}

fn cercis_cli_bin() -> PathBuf {
    static BIN: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    BIN.get_or_init(|| {
        let workspace_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("workspace root")
            .to_path_buf();
        let bin = workspace_root.join("target/debug/cercis");
        if !bin.is_file() {
            let status = Command::new("cargo")
                .args(["build", "-p", "cercis-cli"])
                .current_dir(&workspace_root)
                .status()
                .unwrap();
            assert!(status.success(), "build cercis-cli binary");
        }
        bin
    })
    .clone()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_cli_browser_device_login_deploy_verify_promote_rollback_and_gc() {
    let tmp = tempfile::tempdir().unwrap();
    let admin_tok = "mock_unionid_admin_tok_123456";
    let seed_tok = "mock_unionid_seed_tok_123456";
    let unionid_url = start_mock_unionid_hub(admin_tok, seed_tok).await;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server_url = format!("http://127.0.0.1:{port}");

    let state = ServerState::new(ServerConfig {
        base_domain: "apps.test.local".into(),
        console_hosts: vec!["cercis.test.local".into(), "apps.test.local".into()],
        public_scheme: "http".into(),
        public_port: Some(port),
        data_dir: tmp.path().join("cercis-data"),
        config_file: None,
        web_dist_dir: None,
        master_secret: "test-master-secret-key-at-least-16-chars".into(),
        allow_open_registration: false,
        unionid_url,
        unionid_admin_token: admin_tok.into(),
        unionid_seed_db: "_empty".into(),
        unionid_seed_token: seed_tok.into(),
        unionid_tokens_file: None,
        gc_interval: Duration::from_secs(60),
    })
    .unwrap();
    let router = build_router(Arc::clone(&state));
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    // 1. Bootstrap first Admin via web API (simulating user signing in on the web console).
    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    let reg_resp: serde_json::Value = http
        .post(format!("{server_url}/api/v1/auth/register"))
        .json(&serde_json::json!({
            "username": "alice",
            "email": "alice@example.com",
            "password": "password-12345",
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(reg_resp["ok"], true);
    assert_eq!(reg_resp["user"]["role"], "admin");
    // Ensure password_hash is NEVER leaked in API JSON!
    assert!(reg_resp["user"].get("password_hash").is_none());
    let web_session_token = reg_resp["session_token"].as_str().unwrap().to_owned();

    // 2. Test full `cercis login --no-browser` CLI flow approved from the web session!
    let creds_file = tmp.path().join("cli-credentials.json");
    let cli_bin = cercis_cli_bin();
    let mut login_child = Command::new(&cli_bin)
        .args([
            "--credentials-file",
            creds_file.to_str().unwrap(),
            "--profile",
            "e2e",
            "--format",
            "json",
            "login",
            "--server-url",
            &server_url,
            "--label",
            "e2e-laptop",
            "--no-browser",
            "--timeout-secs",
            "15",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    // Wait briefly for CLI to create the device session, then approve it via web API!
    tokio::time::sleep(Duration::from_millis(400)).await;
    // Discover the pending user_code from meta store and approve via HTTP API as `alice`.
    let approve_http = http.clone();
    let approve_server_url = server_url.clone();
    let state_ref = Arc::clone(&state);
    // Find pending code in redb via public method or query: let's look up via meta store?
    // Wait: CLI writes no stdout in `--format json` until completion, so let's read the single device session!
    // Even simpler: test the HTTP device-start + approve + CLI poll, OR find the user_code!
    // Wait: how can the test read `user_code` when `login_child` is running in `--format json`?
    // If we run `login` in human mode (default), `cercis login` prints `校验码 (Code): XXXX-YYYY` to stderr immediately!
    let _ = login_child.kill();
    let _ = login_child.wait();

    let mut login_child = Command::new(&cli_bin)
        .args([
            "--credentials-file",
            creds_file.to_str().unwrap(),
            "--profile",
            "e2e",
            "login",
            "--server-url",
            &server_url,
            "--label",
            "e2e-laptop",
            "--no-browser",
            "--timeout-secs",
            "15",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let stderr_handle = login_child.stderr.take().unwrap();
    let (code_tx, code_rx) = tokio::sync::oneshot::channel::<String>();
    std::thread::spawn(move || {
        use std::io::{BufRead, BufReader};
        let reader = BufReader::new(stderr_handle);
        let mut tx_opt = Some(code_tx);
        for line in reader.lines().map_while(Result::ok) {
            if let Some(idx) = line.find("(Code):") {
                let code = line[idx + 7..].trim().to_owned();
                if let Some(tx) = tx_opt.take() {
                    let _ = tx.send(code);
                }
            }
        }
    });

    let user_code = tokio::time::timeout(Duration::from_secs(5), code_rx)
        .await
        .expect("CLI printed user_code")
        .unwrap();

    // Web console queries `/api/v1/auth/cli-device/{user_code}` and clicks Approve!
    let info_resp: serde_json::Value = approve_http
        .get(format!(
            "{approve_server_url}/api/v1/auth/cli-device/{user_code}"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(info_resp["client_label"], "e2e-laptop");
    assert_eq!(info_resp["status"], "pending");

    let approved_resp: serde_json::Value = approve_http
        .post(format!(
            "{approve_server_url}/api/v1/auth/cli-device/approve"
        ))
        .bearer_auth(&web_session_token)
        .json(&serde_json::json!({ "user_code": user_code }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(approved_resp["ok"], true);
    assert_eq!(approved_resp["approved_username"], "alice");

    // Trigger local loopback callback URL so CLI wakes immediately (<50ms)!
    if let Some(cb) = approved_resp["callback_url"].as_str() {
        let _ = approve_http.get(cb).send().await;
    }

    let login_out = tokio::task::spawn_blocking(move || login_child.wait_with_output().unwrap())
        .await
        .unwrap();
    assert!(
        login_out.status.success(),
        "cercis login failed: {}",
        String::from_utf8_lossy(&login_out.stdout)
    );
    assert!(creds_file.is_file());

    // 3. Use `cercis` CLI (authenticated solely via `creds_file` profile `e2e`, ZERO env vars!)
    //    to run `whoami`, deploy r1 + r2, verify preview & prod, promote, and rollback!
    let run_cli = |args: &[&str]| -> serde_json::Value {
        let out = Command::new(&cli_bin)
            .args([
                "--credentials-file",
                creds_file.to_str().unwrap(),
                "--profile",
                "e2e",
                "--format",
                "json",
            ])
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "cercis {:?} failed: stdout={}, stderr={}",
            args,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap()
    };

    let who = run_cli(&["whoami"]);
    assert_eq!(who["me"]["user"]["username"], "alice");

    // Verify dual console host routing: both `cercis.test.local` and `apps.test.local` hit Control Plane.
    let console_health: serde_json::Value = http
        .get(format!("{server_url}/api/v1/health"))
        .header("x-cercis-host", "cercis.test.local")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(console_health["ok"], true);
    assert_eq!(
        console_health["console_hosts"],
        serde_json::json!(["cercis.test.local", "apps.test.local"])
    );

    // Prepare v1 & v2 frontend directories.
    let fe_v1 = tmp.path().join("fe-v1");
    std::fs::create_dir_all(&fe_v1).unwrap();
    std::fs::write(fe_v1.join("index.html"), "<h1>Snapshot v1</h1>").unwrap();

    let fe_v2 = tmp.path().join("fe-v2");
    std::fs::create_dir_all(&fe_v2).unwrap();
    std::fs::write(fe_v2.join("index.html"), "<h1>Snapshot v2</h1>").unwrap();

    // Deploy r1 with `--create-if-missing --promote`.
    let dep1 = run_cli(&[
        "deploy",
        "--slug",
        "portal",
        "--frontend-dir",
        fe_v1.to_str().unwrap(),
        "--create-if-missing",
        "--promote",
        "--summary",
        "v1 release",
    ]);
    assert_eq!(dep1["promoted"], true);
    assert_eq!(dep1["revision"]["seq"], 1);

    let ver_prod_v1 = run_cli(&["verify", "portal", "--path", "/"]);
    assert_eq!(ver_prod_v1["served_revision"], "r1");
    assert!(
        ver_prod_v1["body_preview"]
            .as_str()
            .unwrap()
            .contains("Snapshot v1")
    );

    // Verify Caddy on-demand TLS ask gate: approves console & deployed app, rejects unknown slugs.
    assert_eq!(
        http.get(format!(
            "{server_url}/api/v1/tls-ask?domain=cercis.test.local"
        ))
        .send()
        .await
        .unwrap()
        .status(),
        StatusCode::OK
    );
    assert_eq!(
        http.get(format!(
            "{server_url}/api/v1/tls-ask?domain=portal.apps.test.local"
        ))
        .send()
        .await
        .unwrap()
        .status(),
        StatusCode::OK
    );
    assert_eq!(
        http.get(format!(
            "{server_url}/api/v1/tls-ask?domain=nonexistent.apps.test.local"
        ))
        .send()
        .await
        .unwrap()
        .status(),
        StatusCode::FORBIDDEN
    );

    // Deploy r2 as a preview (WITHOUT promoting yet).
    let dep2 = run_cli(&[
        "deploy",
        "--slug",
        "portal",
        "--frontend-dir",
        fe_v2.to_str().unwrap(),
        "--summary",
        "v2 preview",
    ]);
    assert_eq!(dep2["promoted"], false);
    assert_eq!(dep2["revision"]["seq"], 2);
    assert_eq!(dep2["revision"]["clone_mode"], "reflink");

    // Production still serves r1, while preview `r2--portal` serves r2 simultaneously!
    let ver_prod_still_v1 = run_cli(&["verify", "portal", "--path", "/"]);
    assert_eq!(ver_prod_still_v1["served_revision"], "r1");

    let ver_preview_v2 = run_cli(&["verify", "portal", "--revision", "2", "--path", "/"]);
    assert_eq!(ver_preview_v2["served_revision"], "r2");
    assert!(
        ver_preview_v2["body_preview"]
            .as_str()
            .unwrap()
            .contains("Snapshot v2")
    );

    // Promote r2 -> production now serves r2!
    let prom2 = run_cli(&["promote", "portal", "2"]);
    assert_eq!(prom2["promoted"], true);
    let ver_prod_v2 = run_cli(&["verify", "portal", "--path", "/"]);
    assert_eq!(ver_prod_v2["served_revision"], "r2");

    // Rollback -> production switches back to r1!
    let rb = run_cli(&["rollback", "portal"]);
    assert_eq!(rb["revision"]["seq"], 1);
    let ver_after_rb = run_cli(&["verify", "portal", "--path", "/"]);
    assert_eq!(ver_after_rb["served_revision"], "r1");

    // Test `require_verified` Promote gate:
    // 1. Create an app with `--require-verified`, deploy r1 (unverified)
    let _ = run_cli(&["app", "create", "gated", "--require-verified"]);
    let _ = run_cli(&[
        "deploy",
        "--slug",
        "gated",
        "--frontend-dir",
        fe_v1.to_str().unwrap(),
        "--summary",
        "gated v1",
    ]);
    // 2. Promote BEFORE verify must fail with HTTP 409 Conflict!
    let unverified_promote = Command::new(&cli_bin)
        .args([
            "--credentials-file",
            creds_file.to_str().unwrap(),
            "--profile",
            "e2e",
            "--format",
            "json",
            "promote",
            "gated",
            "1",
        ])
        .output()
        .unwrap();
    assert!(
        !unverified_promote.status.success(),
        "promoting unverified revision on require_verified app should fail"
    );
    // 3. Run `cercis verify gated --revision 1 --path / --smoke-cmd 'test "$CERCIS_APP_SLUG" = "gated"'`
    let ver_gated = run_cli(&[
        "verify",
        "gated",
        "--revision",
        "1",
        "--path",
        "/",
        "--smoke-cmd",
        "test \"$CERCIS_APP_SLUG\" = \"gated\" && test \"$CERCIS_REVISION\" = \"1\"",
    ]);
    assert_eq!(ver_gated["smoke_ran"], true);
    assert_eq!(ver_gated["verified_recorded"], true);
    // 4. Promote AFTER verify now succeeds!
    let prom_gated = run_cli(&["promote", "gated", "1"]);
    assert_eq!(prom_gated["promoted"], true);

    // 5. Verify `cercis init --template static-spa` and `--template calcit-fullstack` scaffolding!
    let spa_dir = tmp.path().join("init-spa");
    let init_spa = run_cli(&[
        "init",
        spa_dir.to_str().unwrap(),
        "--slug",
        "spa-demo",
        "--template",
        "static-spa",
    ]);
    assert_eq!(init_spa["ok"], true);
    assert_eq!(init_spa["template"], "static-spa");
    assert!(spa_dir.join("cercis.cirru").is_file());
    assert!(spa_dir.join("dist/index.html").is_file());

    let fs_dir = tmp.path().join("init-fullstack");
    let init_fs = run_cli(&[
        "init",
        fs_dir.to_str().unwrap(),
        "--slug",
        "fs-demo",
        "--template",
        "calcit-fullstack",
    ]);
    assert_eq!(init_fs["ok"], true);
    assert_eq!(init_fs["template"], "calcit-fullstack");
    assert!(fs_dir.join("cercis.cirru").is_file());
    assert!(fs_dir.join("calcit.cirru").is_file());
    assert!(fs_dir.join("migrations/001_init.unid").is_file());
    assert!(fs_dir.join("tests/01-notes-crud.cirru").is_file());

    // 6. Verify Tencent COS (`/cercis/`) presign + CLI upload + `cercis deploy` CDN offload + HTML asset rewrite!
    // 6a. Before filling secrets in `config.cirru`, `cercis cdn status` shows `ready == false` and default `tiye-cn-1306748783`.
    let cdn_before = run_cli(&["cdn", "status"]);
    assert_eq!(cdn_before["ready"], false);
    assert_eq!(cdn_before["bucket"], "tiye-cn-1306748783");
    assert_eq!(cdn_before["prefix"], "cercis/");
    assert_eq!(cdn_before["subaccount"], "100057088201(cercis)");
    let cfg_file_path = PathBuf::from(cdn_before["config_file"].as_str().unwrap());
    assert!(
        cfg_file_path.is_file(),
        "server should auto-seed config.cirru"
    );

    // 6b. Spin up a real signature-verifying Mock Tencent COS v5 server enforcing `/cercis/` sub-account policy!
    type MockCosObjectMap = BTreeMap<String, (String, Vec<u8>)>;
    #[derive(Clone)]
    struct MockCosBucket {
        secret_id: String,
        secret_key: String,
        objects: Arc<Mutex<MockCosObjectMap>>,
    }
    let cos_objects = Arc::new(Mutex::new(MockCosObjectMap::new()));
    let mock_cos = MockCosBucket {
        secret_id: "AKID_SUB_100057088201".into(),
        secret_key: "COS_SECRET_KEY_SUB_CERCIS_999".into(),
        objects: Arc::clone(&cos_objects),
    };
    let cos_app = Router::new()
        .route(
            "/{*object_key}",
            put(
                |State(cos): State<MockCosBucket>,
                 AxumPath(object_key): AxumPath<String>,
                 headers: HeaderMap,
                 uri: axum::http::Uri,
                 body: axum::body::Bytes| async move {
                    // Enforce sub-account `100057088201(cercis)` prefix policy: ONLY `cercis/*` is allowed!
                    if !object_key.starts_with("cercis/") {
                        return (StatusCode::FORBIDDEN, "AccessDenied: outside /cercis/")
                            .into_response();
                    }
                    let q = uri.query().unwrap_or("");
                    let mut params = BTreeMap::new();
                    for pair in q.split('&') {
                        if let Some((k, v)) = pair.split_once('=') {
                            params.insert(k, v);
                        }
                    }
                    if params.get("q-sign-algorithm") != Some(&"sha1")
                        || params.get("q-ak") != Some(&cos.secret_id.as_str())
                        || params.get("q-header-list") != Some(&"host")
                    {
                        return (StatusCode::FORBIDDEN, "SignatureDoesNotMatch: bad params")
                            .into_response();
                    }
                    let key_time = params.get("q-key-time").copied().unwrap_or("");
                    let given_sig = params.get("q-signature").copied().unwrap_or("");
                    let host_hdr = headers
                        .get(header::HOST)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    let encoded_host: String = host_hdr
                        .bytes()
                        .map(|b| {
                            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
                                (b as char).to_string()
                            } else {
                                format!("%{b:02x}")
                            }
                        })
                        .collect();
                    let sign_key = hmac_sha1_hex(cos.secret_key.as_bytes(), key_time.as_bytes());
                    let http_str = format!("put\n/{object_key}\n\nhost={encoded_host}\n");
                    let str_to_sign =
                        format!("sha1\n{key_time}\n{}\n", sha1_hex(http_str.as_bytes()));
                    let expected_sig = hmac_sha1_hex(sign_key.as_bytes(), str_to_sign.as_bytes());
                    if given_sig != expected_sig {
                        return (
                            StatusCode::FORBIDDEN,
                            format!(
                                "SignatureDoesNotMatch: expected {expected_sig}, got {given_sig}"
                            ),
                        )
                            .into_response();
                    }
                    let ctype = headers
                        .get(header::CONTENT_TYPE)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("application/octet-stream")
                        .to_owned();
                    cos.objects
                        .lock()
                        .unwrap()
                        .insert(object_key, (ctype, body.to_vec()));
                    StatusCode::OK.into_response()
                },
            ),
        )
        .with_state(mock_cos);
    let cos_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cos_addr = cos_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(cos_listener, cos_app).await;
    });

    // 6c. Edit `config.cirru` on disk while server is running (zero restart required!).
    let updated_cfg = format!(
        r#"{{}}
  :cos $ {{}}
    :bucket |tiye-cn-1306748783
    :region |ap-shanghai
    :prefix |cercis/
    :subaccount "|100057088201(cercis)"
    :upload-endpoint |http://{cos_addr}
    :cdn-base-url |https://cdn.tiye.test
    :secret-id |AKID_SUB_100057088201
    :secret-key |COS_SECRET_KEY_SUB_CERCIS_999
    :presign-ttl-secs 900
"#
    );
    std::fs::write(&cfg_file_path, updated_cfg).unwrap();

    let cdn_after = run_cli(&["cdn", "status", "--slug", "portal"]);
    assert_eq!(cdn_after["ready"], true);
    assert_eq!(cdn_after["cdn_base_url"], "https://cdn.tiye.test");
    assert_eq!(cdn_after["app_prefix"], "cercis/portal/");
    assert_eq!(
        cdn_after["app_cdn_base_url"],
        "https://cdn.tiye.test/cercis/portal/"
    );

    // 6c-guide. `cercis cdn guide portal` outputs per-app CDN base URL & VITE_BASE_URL snippet!
    let cdn_guide = run_cli(&["cdn", "guide", "portal"]);
    assert_eq!(cdn_guide["ok"], true);
    assert_eq!(
        cdn_guide["app_cdn_base_url"],
        "https://cdn.tiye.test/cercis/portal/"
    );
    assert_eq!(
        cdn_guide["vite_base_url_env"],
        "VITE_BASE_URL=https://cdn.tiye.test/cercis/portal/"
    );

    // 6d. Test explicit two-step flow: `cercis cdn presign` -> `cercis cdn put <upload_url> <file>`
    //     using the canonical per-app path `cercis/<slug>/...`!
    let single_asset = tmp.path().join("logo.svg");
    std::fs::write(&single_asset, "<svg>cercis</svg>").unwrap();
    let presigned_json = run_cli(&["cdn", "presign", "portal", single_asset.to_str().unwrap()]);
    let item0 = &presigned_json["items"][0];
    assert_eq!(item0["object_key"], "cercis/portal/logo.svg");
    assert_eq!(
        item0["cdn_url"],
        "https://cdn.tiye.test/cercis/portal/logo.svg"
    );
    let upload_url = item0["upload_url"].as_str().unwrap();
    let put_out = run_cli(&["cdn", "put", upload_url, single_asset.to_str().unwrap()]);
    assert_eq!(put_out["ok"], true);
    assert_eq!(put_out["status"], 200);
    assert!(
        cos_objects
            .lock()
            .unwrap()
            .contains_key("cercis/portal/logo.svg")
    );

    // 6e-1. Pre-upload HTML path check MUST catch & block local unrewritten paths, wrong app slugs,
    //       and missing dist files BEFORE uploading broken HTML!
    let fe_bad = tmp.path().join("fe-bad");
    std::fs::create_dir_all(fe_bad.join("assets")).unwrap();
    std::fs::write(fe_bad.join("assets/app-1a2b3c4d.js"), "console.log('ok');").unwrap();

    // Case A: Local relative path `/assets/...` instead of `https://cdn.tiye.test/cercis/portal/...` -> rejected with guidance!
    std::fs::write(
        fe_bad.join("index.html"),
        r#"<!doctype html><html><head><script type="module" src="/assets/app-1a2b3c4d.js"></script></head></html>"#,
    )
    .unwrap();
    let bad_local_check = Command::new(&cli_bin)
        .args([
            "--credentials-file",
            creds_file.to_str().unwrap(),
            "--profile",
            "e2e",
            "--format",
            "json",
            "cdn",
            "check",
            "portal",
            "--frontend-dir",
            fe_bad.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        !bad_local_check.status.success(),
        "unrewritten local HTML asset path must be rejected by cercis cdn check"
    );
    assert!(
        String::from_utf8_lossy(&bad_local_check.stdout)
            .contains("VITE_BASE_URL=\\\"https://cdn.tiye.test/cercis/portal/\\\""),
        "expected VITE_BASE_URL guidance in error: {}",
        String::from_utf8_lossy(&bad_local_check.stdout)
    );

    // Case B: Wrong app slug (`cercis/wrong-app/...`) -> rejected by `cercis deploy` before upload!
    std::fs::write(
        fe_bad.join("index.html"),
        r#"<!doctype html><html><head><script type="module" src="https://cdn.tiye.test/cercis/wrong-app/assets/app-1a2b3c4d.js"></script></head></html>"#,
    )
    .unwrap();
    let bad_slug_deploy = Command::new(&cli_bin)
        .args([
            "--credentials-file",
            creds_file.to_str().unwrap(),
            "--profile",
            "e2e",
            "--format",
            "json",
            "deploy",
            "--slug",
            "portal",
            "--frontend-dir",
            fe_bad.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        !bad_slug_deploy.status.success(),
        "wrong CDN app path in index.html must block deploy"
    );

    // 6e-2. Canonical flow: local `dist/index.html` references `https://cdn.tiye.test/cercis/portal/assets/...`,
    //       passes `cercis cdn check`, and deploys cleanly to `cercis/portal/assets/...`!
    let fe_cdn = tmp.path().join("fe-cdn");
    std::fs::create_dir_all(fe_cdn.join("assets")).unwrap();
    std::fs::write(
        fe_cdn.join("index.html"),
        r#"<!doctype html><html><head><link rel="stylesheet" crossorigin href="https://cdn.tiye.test/cercis/portal/assets/app-9f8e7d6c.css"><script type="module" crossorigin src="https://cdn.tiye.test/cercis/portal/assets/app-9f8e7d6c.js"></script></head><body><h1>CDN App</h1></body></html>"#,
    )
    .unwrap();
    std::fs::write(
        fe_cdn.join("assets/app-9f8e7d6c.js"),
        "console.log('from-cdn');",
    )
    .unwrap();
    std::fs::write(fe_cdn.join("assets/app-9f8e7d6c.css"), "body{margin:0}").unwrap();

    let check_ok = run_cli(&[
        "cdn",
        "check",
        "portal",
        "--frontend-dir",
        fe_cdn.to_str().unwrap(),
    ]);
    assert_eq!(check_ok["ok"], true);
    assert_eq!(check_ok["verified_cdn_refs"].as_array().unwrap().len(), 2);

    let dep_cdn = run_cli(&[
        "deploy",
        "--slug",
        "portal",
        "--frontend-dir",
        fe_cdn.to_str().unwrap(),
        "--summary",
        "v3 with per-app /cercis/portal/ COS CDN offload",
    ]);
    assert_eq!(dep_cdn["revision"]["seq"], 3);
    assert_eq!(dep_cdn["revision"]["cdn_assets_count"], 2);
    assert!(
        cos_objects
            .lock()
            .unwrap()
            .contains_key("cercis/portal/assets/app-9f8e7d6c.js")
    );

    // Verify `index.html` served on `rev3--portal.apps.test.local` loads directly from `https://cdn.tiye.test/cercis/portal/assets/...`!
    let rev3_html = http
        .get(format!("{server_url}/"))
        .header("x-cercis-host", "rev3--portal.apps.test.local")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(
        rev3_html.contains("https://cdn.tiye.test/cercis/portal/assets/app-9f8e7d6c.js"),
        "expected per-app CDN URL in served HTML, got: {rev3_html}"
    );

    // Verify direct hit to `/assets/app-9f8e7d6c.js` on `rev3--portal.apps.test.local` also 307-redirects to CDN!
    let no_redir_http = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let redir_resp = no_redir_http
        .get(format!("{server_url}/assets/app-9f8e7d6c.js"))
        .header("x-cercis-host", "rev3--portal.apps.test.local")
        .send()
        .await
        .unwrap();
    assert_eq!(redir_resp.status(), StatusCode::TEMPORARY_REDIRECT);
    assert_eq!(
        redir_resp
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap(),
        "https://cdn.tiye.test/cercis/portal/assets/app-9f8e7d6c.js"
    );

    // 6f. Pushing the exact same directory via `cercis cdn push` deduplicates (`cached_count == 2`, `uploaded_count == 0`)!
    let push_cached = run_cli(&["cdn", "push", "portal", fe_cdn.to_str().unwrap()]);
    assert_eq!(push_cached["ok"], true);
    assert_eq!(push_cached["uploaded_count"], 0);
    assert_eq!(push_cached["cached_count"], 2);

    // 6g. Managed end-user file upload presign (`POST /_cercis/files/presign`) -> real PUT to Mock COS under `cercis/portal/uploads/public/...`!
    let file_presign: serde_json::Value = http
        .post(format!("{server_url}/_cercis/files/presign"))
        .header("x-cercis-host", "portal.apps.test.local")
        .json(&serde_json::json!({
            "filename": "note photo.png",
            "content_type": "image/png",
            "size": 128,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(file_presign["ok"], true, "file_presign: {file_presign}");
    let up_key = file_presign["object_key"].as_str().unwrap().to_owned();
    assert!(up_key.starts_with("cercis/portal/uploads/public/"));
    assert!(up_key.ends_with("note_photo.png"));
    let put_file_res = http
        .put(file_presign["upload_url"].as_str().unwrap())
        .header(header::CONTENT_TYPE, "image/png")
        .body(vec![0x89, b'P', b'N', b'G'])
        .send()
        .await
        .unwrap();
    assert_eq!(put_file_res.status(), StatusCode::OK);
    assert!(cos_objects.lock().unwrap().contains_key(&up_key));

    // 6h. `cercis rev prune portal --keep 1` prunes old unpinned revisions cleanly, and `cercis docs --contract` works offline!
    let prune_res = run_cli(&["rev", "prune", "portal", "--keep", "1"]);
    assert_eq!(prune_res["ok"], true);
    assert_eq!(prune_res["pruned_count"], 1);

    let docs_res = run_cli(&["docs", "--contract"]);
    assert_eq!(docs_res["ok"], true);
    assert!(docs_res["docs"].as_str().unwrap().contains("cercis doctor"));
    assert!(fs_dir.join("AGENTS.md").is_file());

    let _ = state_ref.run_gc_pass().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_real_unionid_cow_and_calcit_wasi_http_component_when_available() {
    // Locate real `unionid` v0.16.0+ binary and `examples/calcit-fullstack-notes/build/program.wasm`.
    let workspace_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .unwrap()
        .to_path_buf();
    let example_dir = workspace_root.join("examples/calcit-fullstack-notes");
    let wasm_path = example_dir.join("build/program.wasm");

    let sibling_unionid = workspace_root
        .parent()
        .map(|p| p.join("unionid/target/debug/unionid"))
        .filter(|p| p.is_file());
    let unionid_bin = sibling_unionid.or_else(|| {
        Command::new("which")
            .arg("unionid")
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| PathBuf::from(String::from_utf8_lossy(&o.stdout).trim()))
            .filter(|p| p.is_file())
    });

    let (Some(unionid_bin), true) = (unionid_bin, wasm_path.is_file()) else {
        eprintln!(
            "skipping real unionid + Calcit WASI E2E test (unionid binary or build/program.wasm not present on this runner)"
        );
        return;
    };

    let tmp = tempfile::tempdir().unwrap();
    let db_dir = tmp.path().join("unionid-dbs");
    std::fs::create_dir_all(&db_dir).unwrap();
    let tokens_file = tmp.path().join("tokens.txt");
    let seed_tok = "real_seed_token_empty_db_1234";
    let admin_tok = "real_unionid_admin_token_9876";
    std::fs::write(&tokens_file, format!("_empty={seed_tok}\n")).unwrap();

    // Pick a free port for unionid server.
    let probe_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let unionid_port = probe_listener.local_addr().unwrap().port();
    drop(probe_listener);
    let unionid_addr = format!("127.0.0.1:{unionid_port}");
    let unionid_url = format!("http://{unionid_addr}");

    let mut unionid_child = Command::new(&unionid_bin)
        .args([
            "server",
            "--db-dir",
            db_dir.to_str().unwrap(),
            "--tokens-file",
            tokens_file.to_str().unwrap(),
            "--admin-token-env",
            "TEST_CERCIS_UID_ADMIN",
            "--no-tcp",
            "--http-addr",
            &unionid_addr,
            "--idle-close-secs",
            "30",
        ])
        .env("TEST_CERCIS_UID_ADMIN", admin_tok)
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();

    // Wait until unionid HTTP server is ready.
    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    for _ in 0..40 {
        if http
            .get(format!("{unionid_url}/v1/admin/dbs"))
            .bearer_auth(admin_tok)
            .send()
            .await
            .is_ok_and(|r| r.status().is_success())
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let cercis_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cercis_port = cercis_listener.local_addr().unwrap().port();
    let cercis_url = format!("http://127.0.0.1:{cercis_port}");

    let state = ServerState::new(ServerConfig {
        base_domain: "apps.topix.test".into(),
        console_hosts: vec!["cercis.topix.test".into(), "apps.topix.test".into()],
        public_scheme: "http".into(),
        public_port: Some(cercis_port),
        data_dir: tmp.path().join("cercis-data"),
        config_file: None,
        web_dist_dir: Some(workspace_root.join("web/dist")),
        master_secret: "real-e2e-master-secret-key-2026-cercis".into(),
        allow_open_registration: false,
        unionid_url: unionid_url.clone(),
        unionid_admin_token: admin_tok.into(),
        unionid_seed_db: "_empty".into(),
        unionid_seed_token: seed_tok.into(),
        unionid_tokens_file: None,
        gc_interval: Duration::from_secs(60),
    })
    .unwrap();
    let router = build_router(Arc::clone(&state));
    tokio::spawn(async move {
        let _ = axum::serve(cercis_listener, router).await;
    });

    let cli_bin = cercis_cli_bin();
    let creds_file = tmp.path().join("real-creds.json");

    // 1. Register via `cercis register` and deploy `examples/calcit-fullstack-notes` r1 (promoted)!
    let reg_out = Command::new(&cli_bin)
        .args([
            "--credentials-file",
            creds_file.to_str().unwrap(),
            "--server",
            &cercis_url,
            "--format",
            "json",
            "register",
            "--username",
            "tiye",
            "--email",
            "tiye@topix.im",
            "--password",
            "strong-pass-2026",
        ])
        .output()
        .unwrap();
    assert!(reg_out.status.success());

    let deploy_r1 = Command::new(&cli_bin)
        .args([
            "--credentials-file",
            creds_file.to_str().unwrap(),
            "--format",
            "json",
            "deploy",
            "--dir",
            example_dir.to_str().unwrap(),
            "--skip-build",
            "--create-if-missing",
            "--promote",
            "--summary",
            "Initial full-stack Calcit WASI + Respo notes",
        ])
        .output()
        .unwrap();
    assert!(
        deploy_r1.status.success(),
        "deploy r1 failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&deploy_r1.stdout),
        String::from_utf8_lossy(&deploy_r1.stderr)
    );
    let dep1_json: serde_json::Value = serde_json::from_slice(&deploy_r1.stdout).unwrap();
    assert_eq!(dep1_json["promoted"], true);
    #[cfg(target_os = "macos")]
    assert_eq!(dep1_json["revision"]["clone_mode"], "reflink");

    // 2. Verify `/api/health` on live production WASI 0.2 HTTP Component via `cercis verify`!
    let verify_health = Command::new(&cli_bin)
        .args([
            "--credentials-file",
            creds_file.to_str().unwrap(),
            "--format",
            "json",
            "verify",
            "notes",
            "--path",
            "/api/health",
        ])
        .output()
        .unwrap();
    assert!(
        verify_health.status.success(),
        "verify /api/health failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&verify_health.stdout),
        String::from_utf8_lossy(&verify_health.stderr)
    );

    // 3. Register a production end-user via `/_cercis/auth/register` and insert a production note
    //    via the Calcit WASI 0.2 HTTP Component -> UnionID prod DB!
    let prod_reg: serde_json::Value = http
        .post(format!("{cercis_url}/_cercis/auth/register"))
        .header("x-cercis-host", "notes.apps.topix.test")
        .json(&serde_json::json!({
            "username": "prod_owner",
            "email": "owner@example.com",
            "password": "prod-owner-pass-123",
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(prod_reg["ok"], true, "prod_reg: {prod_reg}");
    let prod_user_tok = prod_reg["token"].as_str().unwrap().to_owned();

    let prod_post: serde_json::Value = http
        .post(format!("{cercis_url}/api/notes"))
        .header("x-cercis-host", "notes.apps.topix.test")
        .bearer_auth(&prod_user_tok)
        .json(&serde_json::json!({ "title": "Prod Note 1", "tag": "work" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(prod_post["ok"], true, "prod_post: {prod_post}");
    assert_eq!(prod_post["note"]["title"], "Prod Note 1");

    // 4a. Destructive migration (`drop table notes`) must be blocked by default!
    let bad_mig_dir = tmp.path().join("bad-migrations");
    std::fs::create_dir_all(&bad_mig_dir).unwrap();
    std::fs::write(bad_mig_dir.join("002_drop.unid"), "drop table notes\n").unwrap();
    let blocked_deploy = Command::new(&cli_bin)
        .args([
            "--credentials-file",
            creds_file.to_str().unwrap(),
            "--format",
            "json",
            "deploy",
            "--slug",
            "notes",
            "--frontend-dir",
            example_dir.join("dist").to_str().unwrap(),
            "--migrations-dir",
            bad_mig_dir.to_str().unwrap(),
            "--skip-build",
            "--skip-test",
        ])
        .output()
        .unwrap();
    assert!(
        !blocked_deploy.status.success(),
        "destructive migration should be blocked without --allow-destructive"
    );
    assert!(
        String::from_utf8_lossy(&blocked_deploy.stdout).contains("destructive migration blocked"),
        "expected destructive guard message, got: {}",
        String::from_utf8_lossy(&blocked_deploy.stdout)
    );

    // 4b. Deploy r2 as a CoW Preview Revision with ordered migrations directory:
    //    `001_init.unid` (already applied on prod_db -> MUST be skipped idempotently!)
    //    + `002_add_archive.unid` (new table -> MUST be applied cleanly on CoW fork and later on Promote!).
    let r2_migs_dir = tmp.path().join("r2-migrations");
    std::fs::create_dir_all(&r2_migs_dir).unwrap();
    std::fs::copy(
        example_dir.join("migrations/001_init.unid"),
        r2_migs_dir.join("001_init.unid"),
    )
    .unwrap();
    std::fs::copy(
        example_dir.join("migrations/002_note_details.unid"),
        r2_migs_dir.join("002_note_details.unid"),
    )
    .unwrap();
    std::fs::write(
        r2_migs_dir.join("003_add_archive.unid"),
        "type ArchiveNote =\n  id int\n  title text\n\ntable archive_notes ArchiveNote\n  key id\n",
    )
    .unwrap();

    let deploy_r2 = Command::new(&cli_bin)
        .args([
            "--credentials-file",
            creds_file.to_str().unwrap(),
            "--format",
            "json",
            "deploy",
            "--slug",
            "notes",
            "--frontend-dir",
            example_dir.join("dist").to_str().unwrap(),
            "--wasm-file",
            wasm_path.to_str().unwrap(),
            "--migrations-dir",
            r2_migs_dir.to_str().unwrap(),
            "--skip-build",
            "--skip-test",
            "--summary",
            "r2 isolated CoW preview with incremental 002 migration",
        ])
        .output()
        .unwrap();
    assert!(
        deploy_r2.status.success(),
        "deploy r2 failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&deploy_r2.stdout),
        String::from_utf8_lossy(&deploy_r2.stderr)
    );
    let dep2_json: serde_json::Value = serde_json::from_slice(&deploy_r2.stdout).unwrap();
    assert_eq!(
        dep2_json["migrations_skipped"],
        serde_json::json!(["001_init.unid", "002_note_details.unid"])
    );
    assert_eq!(
        dep2_json["migrations_applied"],
        serde_json::json!(["003_add_archive.unid"])
    );
    assert_eq!(
        dep2_json["migration_diff"]["tables_added"],
        serde_json::json!(["archive_notes"])
    );
    assert_eq!(
        dep2_json["migration_diff"]["destructive_warnings"],
        serde_json::json!([])
    );

    // 4c. Running mutating `tests/*.cirru` against live production (without `--revision`) MUST be refused!
    let prod_mut_refused = Command::new(&cli_bin)
        .args([
            "--credentials-file",
            creds_file.to_str().unwrap(),
            "--format",
            "json",
            "verify",
            "notes",
            "--dir",
            example_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        !prod_mut_refused.status.success(),
        "mutating scenarios must be refused on live production without --allow-prod-mutations"
    );

    // 4d. Replay `examples/calcit-fullstack-notes/tests/01-notes-crud.cirru` against isolated CoW preview `r2`!
    let verify_r2_scenarios = Command::new(&cli_bin)
        .args([
            "--credentials-file",
            creds_file.to_str().unwrap(),
            "--format",
            "json",
            "verify",
            "notes",
            "--revision",
            "2",
            "--dir",
            example_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        verify_r2_scenarios.status.success(),
        "verify r2 scenarios failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&verify_r2_scenarios.stdout),
        String::from_utf8_lossy(&verify_r2_scenarios.stderr)
    );
    let ver2_json: serde_json::Value = serde_json::from_slice(&verify_r2_scenarios.stdout).unwrap();
    assert_eq!(ver2_json["verified_recorded"], true);
    assert_eq!(ver2_json["scenarios"].as_array().unwrap().len(), 1);
    assert_eq!(ver2_json["scenarios"][0]["ok"], true);

    // 5. Preview `r2--notes.apps.topix.test` ALREADY sees `Prod Note 1` via CoW fork,
    //    and inserting `Preview Dirty Note` into `r2--notes` does NOT pollute production `notes`!
    let preview_post: serde_json::Value = http
        .post(format!("{cercis_url}/api/notes"))
        .header("x-cercis-host", "r2--notes.apps.topix.test")
        .bearer_auth(&prod_user_tok)
        .json(&serde_json::json!({ "title": "Preview Dirty Note", "tag": "experiment" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(preview_post["ok"], true);

    let preview_list: serde_json::Value = http
        .get(format!("{cercis_url}/api/notes"))
        .header("x-cercis-host", "r2--notes.apps.topix.test")
        .bearer_auth(&prod_user_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(preview_list["env"], "preview");
    assert_eq!(preview_list["revision"], "r2");
    // CoW preview r2 has: 1 inherited Prod Note + 1 Preview Dirty Note = 2 (01-notes-crud.cirru cleans up its own probe via DELETE)!
    assert_eq!(preview_list["notes"].as_array().unwrap().len(), 2);

    let prod_list_before_promote: serde_json::Value = http
        .get(format!("{cercis_url}/api/notes"))
        .header("x-cercis-host", "notes.apps.topix.test")
        .bearer_auth(&prod_user_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(prod_list_before_promote["env"], "production");
    assert_eq!(prod_list_before_promote["revision"], "r1");
    assert_eq!(
        prod_list_before_promote["notes"].as_array().unwrap().len(),
        1
    );

    // 6. Promote r2 -> production now runs `r2`, skips `001_init.unid`, applies ONLY `002_add_archive.unid`,
    //    AND preserves clean production data (`1` note, NOT polluted by preview)!
    let prom_r2 = Command::new(&cli_bin)
        .args([
            "--credentials-file",
            creds_file.to_str().unwrap(),
            "--format",
            "json",
            "promote",
            "notes",
            "2",
        ])
        .output()
        .unwrap();
    assert!(
        prom_r2.status.success(),
        "promote r2 failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&prom_r2.stdout),
        String::from_utf8_lossy(&prom_r2.stderr)
    );
    let prom2_json: serde_json::Value = serde_json::from_slice(&prom_r2.stdout).unwrap();
    assert_eq!(
        prom2_json["migrations_skipped"],
        serde_json::json!(["001_init.unid", "002_note_details.unid"])
    );
    assert_eq!(
        prom2_json["migrations_applied"],
        serde_json::json!(["003_add_archive.unid"])
    );

    let prod_list_after_promote: serde_json::Value = http
        .get(format!("{cercis_url}/api/notes"))
        .header("x-cercis-host", "notes.apps.topix.test")
        .bearer_auth(&prod_user_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(prod_list_after_promote["env"], "production");
    assert_eq!(prod_list_after_promote["revision"], "r2");
    assert_eq!(
        prod_list_after_promote["notes"].as_array().unwrap().len(),
        1
    );
    assert_eq!(prod_list_after_promote["notes"][0]["title"], "Prod Note 1");

    // 7. Verify per-app isolated `/_cercis/auth/*` backed by `_cercis_auth_users` & `_cercis_auth_sessions`
    //    inside the app's own UnionID database (isolated from platform admin credentials!).
    let creds_raw: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&creds_file).unwrap()).unwrap();
    let platform_pat = creds_raw["profiles"]["default"]["token"]
        .as_str()
        .unwrap()
        .to_owned();
    let patch_auth: serde_json::Value = http
        .patch(format!("{cercis_url}/api/v1/apps/notes"))
        .bearer_auth(&platform_pat)
        .json(&serde_json::json!({
            "auth_mode": "cercis_users",
            "auth_allow_signup": true,
            "auth_protect_api": "required",
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(patch_auth["ok"], true);
    assert_eq!(patch_auth["app"]["auth_mode"], "cercis_users");

    // 7a. Anonymous `/api/notes` MUST be 401, while `/api/health` stays 200 and `/_cercis/auth/ui` serves HTML.
    assert_eq!(
        http.get(format!("{cercis_url}/api/notes"))
            .header("x-cercis-host", "notes.apps.topix.test")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        http.get(format!("{cercis_url}/api/health"))
            .header("x-cercis-host", "notes.apps.topix.test")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        http.get(format!("{cercis_url}/_cercis/auth/ui"))
            .header("x-cercis-host", "notes.apps.topix.test")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    // 7b. Platform admin PAT (`cercis_pat_...`) MUST NOT be accepted on published app endpoints!
    assert_eq!(
        http.get(format!("{cercis_url}/api/notes"))
            .header("x-cercis-host", "notes.apps.topix.test")
            .bearer_auth(&platform_pat)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );

    // 7c. Register end-user via `/_cercis/auth/register` -> returns `cercis_u_...` token.
    let app_reg: serde_json::Value = http
        .post(format!("{cercis_url}/_cercis/auth/register"))
        .header("x-cercis-host", "notes.apps.topix.test")
        .json(&serde_json::json!({
            "username": "enduser1",
            "email": "enduser1@example.com",
            "password": "app-user-pass-123",
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(app_reg["ok"], true, "app_reg: {app_reg}");
    let app_user_tok = app_reg["token"].as_str().unwrap().to_owned();
    assert!(app_user_tok.starts_with("cercis_u_"));
    assert_eq!(app_reg["user"]["role"], "member");

    // 7d. `/_cercis/auth/me` and `/api/notes` succeed with `cercis_u_...` Bearer token!
    let app_me: serde_json::Value = http
        .get(format!("{cercis_url}/_cercis/auth/me"))
        .header("x-cercis-host", "notes.apps.topix.test")
        .bearer_auth(&app_user_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(app_me["ok"], true);
    assert_eq!(app_me["user"]["username"], "enduser1");

    let authed_notes: serde_json::Value = http
        .get(format!("{cercis_url}/api/notes"))
        .header("x-cercis-host", "notes.apps.topix.test")
        .bearer_auth(&app_user_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(authed_notes["ok"], true);
    assert_eq!(authed_notes["notes"].as_array().unwrap().len(), 1);

    // 7d-qr. Cross-device QR login handoff (`/_cercis/auth/qr/issue` -> single-use `/_cercis/auth/qr/claim`)!
    let qr_issue: serde_json::Value = http
        .post(format!("{cercis_url}/_cercis/auth/qr/issue"))
        .header("x-cercis-host", "notes.apps.topix.test")
        .bearer_auth(&app_user_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(qr_issue["ok"], true, "qr_issue: {qr_issue}");
    let qr_ticket = qr_issue["ticket"].as_str().unwrap().to_owned();
    assert!(qr_ticket.starts_with("qr_"));
    assert!(qr_issue["qr_svg"].as_str().unwrap().contains("<svg"));

    let qr_claim: serde_json::Value = http
        .get(format!(
            "{cercis_url}/_cercis/auth/qr/claim?ticket={qr_ticket}&format=json"
        ))
        .header("x-cercis-host", "notes.apps.topix.test")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(qr_claim["ok"], true, "qr_claim: {qr_claim}");
    assert_eq!(qr_claim["username"], "enduser1");
    let mobile_tok = qr_claim["token"].as_str().unwrap().to_owned();
    assert!(mobile_tok.starts_with("cercis_u_"));
    assert_ne!(mobile_tok, app_user_tok);

    // Replaying the same single-use QR ticket MUST fail with 401 Unauthorized!
    assert_eq!(
        http.get(format!(
            "{cercis_url}/_cercis/auth/qr/claim?ticket={qr_ticket}&format=json"
        ))
        .header("x-cercis-host", "notes.apps.topix.test")
        .send()
        .await
        .unwrap()
        .status(),
        StatusCode::UNAUTHORIZED
    );

    // 7e. Logout revokes the `cercis_u_...` token immediately.
    let logout_resp: serde_json::Value = http
        .post(format!("{cercis_url}/_cercis/auth/logout"))
        .header("x-cercis-host", "notes.apps.topix.test")
        .bearer_auth(&app_user_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(logout_resp["ok"], true);
    assert_eq!(
        http.get(format!("{cercis_url}/api/notes"))
            .header("x-cercis-host", "notes.apps.topix.test")
            .bearer_auth(&app_user_tok)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );

    // 8. Verify `cercis db tables|query|users` and `/_cercis/telemetry/error` -> `cercis errors`!
    let run_real_cli = |args: &[&str]| -> serde_json::Value {
        let out = Command::new(&cli_bin)
            .args([
                "--credentials-file",
                creds_file.to_str().unwrap(),
                "--format",
                "json",
            ])
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "cercis {:?} failed: stdout={}, stderr={}",
            args,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap()
    };

    let db_tables = run_real_cli(&["db", "tables", "notes"]);
    assert_eq!(db_tables["ok"], true);
    assert!(
        db_tables["tables"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["name"] == "notes" && t["rows"] == 1)
    );

    let db_query_ro = run_real_cli(&["db", "query", "notes", "from notes"]);
    assert_eq!(db_query_ro["ok"], true);
    assert_eq!(db_query_ro["read_only"], true);
    assert_eq!(db_query_ro["result"]["rows"].as_array().unwrap().len(), 1);

    // Write query without `--write` MUST be rejected by default!
    let blocked_write = Command::new(&cli_bin)
        .args([
            "--credentials-file",
            creds_file.to_str().unwrap(),
            "--format",
            "json",
            "db",
            "query",
            "notes",
            "delete notes",
        ])
        .output()
        .unwrap();
    assert!(
        !blocked_write.status.success(),
        "mutating UnionID query without --write must be blocked"
    );

    let db_users = run_real_cli(&["db", "users", "notes"]);
    assert_eq!(db_users["ok"], true);
    assert!(
        db_users["users"]
            .as_array()
            .unwrap()
            .iter()
            .any(|u| u["username"] == "enduser1")
    );

    // Frontend JS telemetry posts an uncaught error -> retrievable via `cercis errors notes`!
    let telem_resp: serde_json::Value = http
        .post(format!("{cercis_url}/_cercis/telemetry/error"))
        .header("x-cercis-host", "notes.apps.topix.test")
        .json(&serde_json::json!({
            "message": "TypeError: simulated uncaught frontend failure",
            "path": "/notes/42",
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(telem_resp["ok"], true);

    let errs_json = run_real_cli(&["errors", "notes"]);
    assert_eq!(errs_json["ok"], true);
    assert!(
        errs_json["errors"].as_array().unwrap().iter().any(|e| {
            e["source"] == "client_js"
                && e["path"] == "/notes/42"
                && e["message"]
                    .as_str()
                    .unwrap_or("")
                    .contains("simulated uncaught frontend failure")
        }),
        "expected client_js error in cercis errors output: {errs_json}"
    );

    // 9. Verify `cercis auth` owner user management + `/_cercis/auth/change-password`!
    let created_u = run_real_cli(&[
        "auth",
        "create-user",
        "notes",
        "--username",
        "invited_bob",
        "--password",
        "bob-init-pass-123",
        "--email",
        "bob@example.com",
        "--role",
        "member",
    ]);
    assert_eq!(created_u["ok"], true);
    let role_up = run_real_cli(&[
        "auth",
        "set-role",
        "notes",
        "invited_bob",
        "--role",
        "admin",
    ]);
    assert_eq!(role_up["role"], "admin");
    let reset_pw = run_real_cli(&[
        "auth",
        "reset-password",
        "notes",
        "invited_bob",
        "--password",
        "bob-reset-pass-456",
    ]);
    assert_eq!(reset_pw["password_updated"], true);

    // Login with reset password -> self-service change-password -> verify new password works!
    let bob_login: serde_json::Value = http
        .post(format!("{cercis_url}/_cercis/auth/login"))
        .header("x-cercis-host", "notes.apps.topix.test")
        .json(&serde_json::json!({
            "username": "invited_bob",
            "password": "bob-reset-pass-456",
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(bob_login["ok"], true, "bob_login: {bob_login}");
    assert_eq!(bob_login["user"]["role"], "admin");
    let bob_tok = bob_login["token"].as_str().unwrap().to_owned();

    let chg_pw: serde_json::Value = http
        .post(format!("{cercis_url}/_cercis/auth/change-password"))
        .header("x-cercis-host", "notes.apps.topix.test")
        .bearer_auth(&bob_tok)
        .json(&serde_json::json!({
            "current_password": "bob-reset-pass-456",
            "new_password": "bob-self-new-789",
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(chg_pw["ok"], true, "chg_pw: {chg_pw}");

    let del_bob = run_real_cli(&["auth", "delete-user", "notes", "invited_bob"]);
    assert_eq!(del_bob["ok"], true);

    // 10. Verify per-app CoW DB snapshot, export, and zero-downtime point-in-time restore!
    let snap_create = run_real_cli(&["db", "snapshot-create", "notes", "--label", "before_test"]);
    assert_eq!(snap_create["ok"], true);
    let snap_name = snap_create["snapshot_name"].as_str().unwrap().to_owned();
    let snaps_list = run_real_cli(&["db", "snapshots", "notes"]);
    assert!(
        snaps_list["snapshots"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["name"] == snap_name)
    );
    let exported = run_real_cli(&["db", "export", "notes", "notes"]);
    assert_eq!(exported["rows"].as_array().unwrap().len(), 1);

    let restored = run_real_cli(&["db", "restore", "notes", &snap_name]);
    assert_eq!(restored["ok"], true);
    assert_eq!(restored["restored_from"], snap_name);

    // 11. Verify lightweight troubleshooting: `cercis doctor notes` and `cercis trace notes /api/health`!
    let doc_json = run_real_cli(&["doctor", "notes"]);
    assert!(
        doc_json["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["check"] == "wasi_health" && c["ok"] == true),
        "expected wasi_health ok in doctor output: {doc_json}"
    );
    assert!(
        doc_json["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["check"] == "database" && c["ok"] == true)
    );

    let trace_json = run_real_cli(&["trace", "notes", "/api/health"]);
    assert_eq!(trace_json["ok"], true);
    assert_eq!(trace_json["status"], 200);
    assert!(
        trace_json["request_id"]
            .as_str()
            .unwrap()
            .starts_with("trc_")
    );
    assert_eq!(
        trace_json["runtime_logs"].as_array().unwrap().len(),
        1,
        "expected matched WASI runtime log by x-cercis-request-id: {trace_json}"
    );

    // 12. Verify Account Center UI (`/_cercis/auth/ui`) & Browser HTML Error Pages!
    let auth_ui_html = http
        .get(format!("{cercis_url}/_cercis/auth/ui"))
        .header("x-cercis-host", "notes.apps.topix.test")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(auth_ui_html.contains("/_cercis/auth/change-password"));
    assert!(auth_ui_html.contains("logout-btn"));
    assert!(auth_ui_html.contains("gen-qr-btn"));

    let html_404_resp = http
        .get(format!("{cercis_url}/"))
        .header("x-cercis-host", "ghost-app.apps.topix.test")
        .header("accept", "text/html")
        .send()
        .await
        .unwrap();
    assert_eq!(html_404_resp.status(), StatusCode::NOT_FOUND);
    assert!(
        html_404_resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .contains("text/html")
    );
    let html_404_body = html_404_resp.text().await.unwrap();
    assert!(html_404_body.contains("cercis logs"));

    // 13. Verify `cercis open --no-browser`, `cercis completions zsh`, and `cercis template list|status|upgrade`!
    let open_json = run_real_cli(&["open", "notes", "--no-browser"]);
    assert_eq!(open_json["ok"], true);
    assert!(
        open_json["url"]
            .as_str()
            .unwrap()
            .contains("notes.apps.topix.test")
    );

    let comp_out = Command::new(&cli_bin)
        .args(["completions", "zsh"])
        .output()
        .unwrap();
    assert!(comp_out.status.success());
    assert!(String::from_utf8_lossy(&comp_out.stdout).contains("#compdef cercis"));

    let tpl_list = run_real_cli(&["template", "list"]);
    assert_eq!(tpl_list["ok"], true);
    assert_eq!(tpl_list["latest_version"], "0.2.0");

    let tpl_dir = tmp.path().join("tpl_upgrade_demo");
    let init_tpl = run_real_cli(&[
        "init",
        tpl_dir.to_str().unwrap(),
        "--slug",
        "tpldemo",
        "--template",
        "calcit-fullstack",
    ]);
    assert_eq!(init_tpl["ok"], true);
    assert!(tpl_dir.join(".cercis-template.cirru").is_file());

    // Simulate an older template version (0.1.0):
    // - AGENTS.md matches recorded old base hash -> safe_to_update
    // - index.html was customized by the user -> modified_by_user (MUST be preserved!)
    // - main.mjs was deleted -> missing_new_file (MUST be restored!)
    let old_agents = "# old agents guide\n";
    std::fs::write(tpl_dir.join("AGENTS.md"), old_agents).unwrap();
    let old_agents_hash = cercis_core::sha256_hex(old_agents.as_bytes());
    let custom_html = "<!doctype html><html><body>CUSTOM USER HTML</body></html>";
    std::fs::write(tpl_dir.join("index.html"), custom_html).unwrap();
    std::fs::remove_file(tpl_dir.join("main.mjs")).unwrap();
    let meta_path = tpl_dir.join(".cercis-template.cirru");
    let meta_raw = std::fs::read_to_string(&meta_path).unwrap();
    let updated_meta = meta_raw
        .replace(":version |0.2.0", ":version |0.1.0")
        .replace(
            &cercis_core::sha256_hex(
                b"# tpldemo \xe2\x80\x94 Cercis Apps Agent Guide\n\n\
                  - Run `cercis docs --contract` before modifying manifests, migrations, CDN paths, or auth flows.\n\
                  - Build, deploy & verify on an isolated CoW preview in one step: `cercis deploy --dir . --verify`\n\
                  - Check template & hygiene drift: `cercis template status --dir .` (apply safe boilerplate updates with `cercis template upgrade --dir . --apply`)\n\
                  - Verify HTML CDN URLs before push: `cercis cdn check tpldemo --dir .`\n\
                  - Live troubleshooting: `cercis doctor tpldemo` and `cercis trace tpldemo /api/health`\n",
            ),
            &old_agents_hash,
        );
    std::fs::write(&meta_path, updated_meta).unwrap();

    let tpl_status = run_real_cli(&["template", "status", "--dir", tpl_dir.to_str().unwrap()]);
    assert_eq!(tpl_status["ok"], true);
    assert_eq!(tpl_status["safe_updates"], 1, "tpl_status: {tpl_status}");
    assert_eq!(tpl_status["missing_files"], 1, "tpl_status: {tpl_status}");
    assert_eq!(tpl_status["modified_files"], 1, "tpl_status: {tpl_status}");

    let tpl_upgrade = run_real_cli(&[
        "template",
        "upgrade",
        "--dir",
        tpl_dir.to_str().unwrap(),
        "--apply",
    ]);
    assert_eq!(tpl_upgrade["ok"], true);
    assert_eq!(tpl_upgrade["applied"], true);
    assert!(
        tpl_upgrade["updated"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "AGENTS.md")
    );
    assert!(
        tpl_upgrade["created"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "main.mjs")
    );
    assert!(
        tpl_upgrade["preserved"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "index.html")
    );
    assert_eq!(
        std::fs::read_to_string(tpl_dir.join("index.html")).unwrap(),
        custom_html,
        "user-modified file must NEVER be overwritten by template upgrade"
    );
    assert!(tpl_dir.join("main.mjs").is_file());
    assert!(
        std::fs::read_to_string(tpl_dir.join("AGENTS.md"))
            .unwrap()
            .contains("cercis docs --contract")
    );

    // 14. Verify WASI Scheduled Tasks (`/_cercis/cron/*` external block + `cercis cron list|run`)!
    let ext_cron = http
        .post(format!("{cercis_url}/_cercis/cron/health_ping"))
        .header("x-cercis-host", "notes.apps.topix.test")
        .send()
        .await
        .unwrap();
    assert_eq!(
        ext_cron.status(),
        StatusCode::FORBIDDEN,
        "external callers must be blocked from /_cercis/cron/*"
    );

    let put_sched: serde_json::Value = http
        .put(format!("{cercis_url}/api/v1/apps/notes/schedules"))
        .bearer_auth(&platform_pat)
        .json(&serde_json::json!({
            "schedules": [{
                "name": "health_ping",
                "every": "1h",
                "path": "/api/health",
                "method": "GET",
                "enabled": true,
            }]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(put_sched["ok"], true, "put_sched: {put_sched}");

    let cron_list = run_real_cli(&["cron", "list", "notes"]);
    assert_eq!(cron_list["ok"], true);
    assert_eq!(cron_list["schedules"].as_array().unwrap().len(), 1);
    assert_eq!(cron_list["schedules"][0]["every_secs"], 3600);

    let cron_run = run_real_cli(&["cron", "run", "notes", "health_ping"]);
    assert_eq!(cron_run["ok"], true, "cron_run: {cron_run}");
    assert_eq!(cron_run["status"], 200);
    assert!(
        cron_run["request_id"]
            .as_str()
            .unwrap()
            .starts_with("cron_")
    );

    // Confirm `last_status = 200` was persisted on the schedule record!
    let cron_list_after = run_real_cli(&["cron", "list", "notes"]);
    assert_eq!(cron_list_after["schedules"][0]["last_status"], 200);

    // 15. Verify `cercis dev` local full-stack gateway (mock auth + local WASI `/api/health`)!
    let dev_port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let mut dev_child = Command::new(&cli_bin)
        .args([
            "dev",
            "--dir",
            example_dir.to_str().unwrap(),
            "--port",
            &dev_port.to_string(),
            "--skip-frontend",
            "--skip-build",
            "--no-db",
            "--dev-user",
            "localtester",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let dev_base = format!("http://127.0.0.1:{dev_port}");
    let mut dev_ready = false;
    for _ in 0..40 {
        if let Ok(r) = http.get(format!("{dev_base}/_cercis/auth/me")).send().await
            && r.status().is_success()
        {
            let body: serde_json::Value = r.json().await.unwrap();
            assert_eq!(body["ok"], true);
            assert_eq!(body["user"]["username"], "localtester");
            dev_ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(dev_ready, "cercis dev failed to start on {dev_base}");

    let dev_health = http
        .get(format!("{dev_base}/api/health"))
        .send()
        .await
        .unwrap();
    assert_eq!(dev_health.status(), StatusCode::OK);
    assert_eq!(
        dev_health
            .headers()
            .get("x-cercis-dev")
            .and_then(|v| v.to_str().ok()),
        Some("true")
    );
    let _ = dev_child.kill();
    let _ = dev_child.wait();

    let _ = unionid_child.kill();
    let _ = unionid_child.wait();
}
