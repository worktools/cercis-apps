//! HTTP client for `unionid server --db-dir --admin-token-env` (`>= v0.16.0`).
//!
//! Handles Copy-on-Write database forking (`POST /v1/admin/dbs/fork`),
//! dynamic preview branch deletion & token revocation (`DELETE /v1/admin/dbs/{name}`),
//! database listing (`GET /v1/admin/dbs`), and schema migration execution (`POST /v1/query`).

use std::collections::BTreeMap;

use cercis_core::{CercisError, MigrationDiffReport, MigrationScript, Result, now_ms, sha256_hex};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AppliedMigrationsReport {
    pub applied: Vec<String>,
    pub skipped: Vec<String>,
    #[serde(default)]
    pub diff: MigrationDiffReport,
}

/// End-user account stored inside a published app's own UnionID database (`_cercis_auth_users`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CercisAppEndUser {
    pub id: String,
    pub username: String,
    pub email: String,
    pub password_hash: String,
    pub role: String,
    pub created_at_ms: i64,
}

/// End-user session stored inside a published app's own UnionID database (`_cercis_auth_sessions`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CercisAppEndUserSession {
    pub token_hmac: String,
    pub user_id: String,
    pub username: String,
    pub role: String,
    pub expires_at_ms: i64,
    pub created_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteDbInfo {
    pub name: String,
    pub open: bool,
    pub dynamic: bool,
    pub exists: bool,
    pub bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteListDbsResponse {
    pub version: u32,
    pub ok: bool,
    pub dbs: Vec<RemoteDbInfo>,
    pub open_dbs: usize,
    pub idle_dbs: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteForkRequest<'a> {
    pub source: &'a str,
    pub target: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token: Option<&'a str>,
    pub require_reflink: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteForkResponse {
    pub version: u32,
    pub ok: bool,
    pub source: String,
    pub target: String,
    pub clone_mode: String,
    pub bytes: u64,
    pub token: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteDeleteResponse {
    pub version: u32,
    pub ok: bool,
    pub name: String,
    pub removed_file: bool,
    pub revoked_tokens: usize,
}

/// Client for communicating with a local or controlled-network `unionid v0.16.0+` multi-DB hub.
#[derive(Clone)]
pub struct UnionIdClient {
    base_url: String,
    admin_token: String,
    seed_db_name: String,
    seed_db_token: String,
    http: reqwest::Client,
}

impl UnionIdClient {
    pub fn new(
        base_url: impl Into<String>,
        admin_token: impl Into<String>,
        seed_db_name: impl Into<String>,
        seed_db_token: impl Into<String>,
    ) -> Result<Self> {
        let base_url = base_url.into().trim_end_matches('/').to_owned();
        let mut builder = reqwest::Client::builder().timeout(std::time::Duration::from_secs(15));
        if base_url.contains("127.0.0.1") || base_url.contains("localhost") {
            builder = builder.no_proxy();
        }
        let http = builder
            .build()
            .map_err(|e| CercisError::internal(format!("build unionid HTTP client: {e}")))?;
        Ok(Self {
            base_url,
            admin_token: admin_token.into(),
            seed_db_name: seed_db_name.into(),
            seed_db_token: seed_db_token.into(),
            http,
        })
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub fn seed_db_name(&self) -> &str {
        &self.seed_db_name
    }

    /// Ensure the seed template database (`_empty.redb`) is materialized on disk so new
    /// applications can fork a fresh, valid empty database from it via CoW reflink.
    pub async fn ensure_seed_initialized(&self) -> Result<()> {
        let payload = serde_json::json!({
            "version": 1,
            "request_id": "cercis-seed-probe",
            "query": "",
            "introspect": "tables",
        });
        let resp = self
            .http
            .post(format!("{}/v1/query", self.base_url))
            .bearer_auth(&self.seed_db_token)
            .json(&payload)
            .send()
            .await
            .map_err(|e| CercisError::internal(format!("unionid seed probe failed: {e}")))?;
        let status = resp.status();
        let value: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| CercisError::internal(format!("decode seed probe response: {e}")))?;
        if !status.is_success()
            || value.get("ok").and_then(serde_json::Value::as_bool) != Some(true)
        {
            return Err(CercisError::internal(format!(
                "initialize seed database '{}' failed: {value}",
                self.seed_db_name
            )));
        }
        Ok(())
    }

    pub async fn list_dbs(&self) -> Result<RemoteListDbsResponse> {
        let resp = self
            .http
            .get(format!("{}/v1/admin/dbs", self.base_url))
            .bearer_auth(&self.admin_token)
            .send()
            .await
            .map_err(|e| CercisError::internal(format!("unionid list_dbs request failed: {e}")))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(CercisError::internal(format!(
                "unionid list_dbs failed ({status}): {text}"
            )));
        }
        resp.json::<RemoteListDbsResponse>()
            .await
            .map_err(|e| CercisError::internal(format!("decode unionid list_dbs: {e}")))
    }

    pub async fn fork_from_seed(&self, target_db_name: &str) -> Result<RemoteForkResponse> {
        self.ensure_seed_initialized().await?;
        self.fork_db(&self.seed_db_name, target_db_name, None, false)
            .await
    }

    pub async fn fork_db(
        &self,
        source: &str,
        target: &str,
        explicit_token: Option<&str>,
        require_reflink: bool,
    ) -> Result<RemoteForkResponse> {
        let body = RemoteForkRequest {
            source,
            target,
            token: explicit_token,
            require_reflink,
        };
        let resp = self
            .http
            .post(format!("{}/v1/admin/dbs/fork", self.base_url))
            .bearer_auth(&self.admin_token)
            .json(&body)
            .send()
            .await
            .map_err(|e| CercisError::internal(format!("unionid fork_db request failed: {e}")))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(CercisError::internal(format!(
                "unionid fork_db '{source}' -> '{target}' failed ({status}): {text}"
            )));
        }
        resp.json::<RemoteForkResponse>()
            .await
            .map_err(|e| CercisError::internal(format!("decode unionid fork_db response: {e}")))
    }

    pub async fn delete_db(&self, name: &str) -> Result<RemoteDeleteResponse> {
        let resp = self
            .http
            .delete(format!("{}/v1/admin/dbs/{name}", self.base_url))
            .bearer_auth(&self.admin_token)
            .send()
            .await
            .map_err(|e| CercisError::internal(format!("unionid delete_db request failed: {e}")))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            return Err(CercisError::internal(format!(
                "unionid delete_db '{name}' failed ({status}): {text}"
            )));
        }
        resp.json::<RemoteDeleteResponse>()
            .await
            .map_err(|e| CercisError::internal(format!("decode unionid delete_db response: {e}")))
    }

    /// Execute a UnionID protocol v1 query or DDL migration script against a specific database token.
    pub async fn execute_query(
        &self,
        db_token: &str,
        request_id: &str,
        query: &str,
    ) -> Result<serde_json::Value> {
        self.execute_query_with_params(db_token, request_id, query, None)
            .await
    }

    async fn execute_query_with_params(
        &self,
        db_token: &str,
        request_id: &str,
        query: &str,
        params: Option<serde_json::Value>,
    ) -> Result<serde_json::Value> {
        let mut payload = serde_json::json!({
            "version": 1,
            "request_id": request_id,
            "query": query,
        });
        if let Some(p) = params {
            payload["params"] = p;
        }
        let resp = self
            .http
            .post(format!("{}/v1/query", self.base_url))
            .bearer_auth(db_token)
            .json(&payload)
            .send()
            .await
            .map_err(|e| CercisError::internal(format!("unionid query request failed: {e}")))?;
        let status = resp.status();
        let value: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| CercisError::internal(format!("decode unionid query response: {e}")))?;
        if !status.is_success()
            || value.get("ok").and_then(serde_json::Value::as_bool) != Some(true)
        {
            let err_msg = value
                .pointer("/error/message")
                .and_then(serde_json::Value::as_str)
                .or_else(|| value.get("message").and_then(serde_json::Value::as_str))
                .unwrap_or("unionid query failed");
            return Err(CercisError::bad_request(format!(
                "database script failed: {err_msg}"
            )));
        }
        Ok(value)
    }

    /// Snapshot user table names and row counts (excluding internal `_` tables such as `_cercis_migrations`).
    pub async fn snapshot_table_counts(
        &self,
        db_token: &str,
        req_prefix: &str,
    ) -> BTreeMap<String, usize> {
        let mut counts = BTreeMap::new();
        let payload = serde_json::json!({
            "version": 1,
            "request_id": format!("{req_prefix}-introspect-tables"),
            "query": "",
            "introspect": "tables",
        });
        let Ok(resp) = self
            .http
            .post(format!("{}/v1/query", self.base_url))
            .bearer_auth(db_token)
            .json(&payload)
            .send()
            .await
        else {
            return counts;
        };
        let Ok(val) = resp.json::<serde_json::Value>().await else {
            return counts;
        };
        let table_names = extract_introspected_table_names(&val);
        for table in table_names {
            if table.starts_with('_') {
                continue;
            }
            if let Ok(q_resp) = self
                .execute_query(
                    db_token,
                    &format!("{req_prefix}-count-{table}"),
                    &format!("from {table}"),
                )
                .await
            {
                let row_count = q_resp
                    .get("rows")
                    .and_then(serde_json::Value::as_array)
                    .map_or(0, Vec::len);
                counts.insert(table, row_count);
            }
        }
        counts
    }

    /// Incrementally apply ordered, checksummed [`MigrationScript`]s using an in-DB
    /// `_cercis_migrations` ledger table, capturing pre/post table & row-count diff.
    pub async fn apply_incremental_migrations(
        &self,
        db_token: &str,
        req_prefix: &str,
        migrations: &[MigrationScript],
    ) -> Result<AppliedMigrationsReport> {
        if migrations.is_empty() {
            return Ok(AppliedMigrationsReport::default());
        }

        let before_counts = self
            .snapshot_table_counts(db_token, &format!("{req_prefix}-before"))
            .await;

        let applied_map = match self
            .execute_query(
                db_token,
                &format!("{req_prefix}-ledger-read"),
                "from _cercis_migrations",
            )
            .await
        {
            Ok(resp) => parse_migration_ledger_rows(&resp),
            Err(_) => {
                self.execute_query(
                    db_token,
                    &format!("{req_prefix}-ledger-init"),
                    "type CercisMigration =\n  name text\n  sha256 text\n  applied_at_ms int\ntable _cercis_migrations CercisMigration\n  key name",
                )
                .await?;
                BTreeMap::new()
            }
        };

        let mut report = AppliedMigrationsReport::default();
        for (idx, mig) in migrations.iter().enumerate() {
            let name = mig.name.trim();
            if name.is_empty()
                || name.len() > 128
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
            {
                return Err(CercisError::bad_request(format!(
                    "invalid migration name '{name}'"
                )));
            }
            let actual_sha = sha256_hex(mig.source.as_bytes());
            if !mig.sha256.is_empty() && mig.sha256 != actual_sha {
                return Err(CercisError::bad_request(format!(
                    "migration '{name}' sha256 mismatch (declared {}, computed {actual_sha})",
                    mig.sha256
                )));
            }

            if let Some(prev_sha) = applied_map.get(name) {
                if prev_sha == &actual_sha {
                    report.skipped.push(name.to_owned());
                    continue;
                }
                return Err(CercisError::conflict(format!(
                    "migration '{name}' was already applied with checksum {prev_sha} (got {actual_sha}); add a new numbered migration instead of editing history"
                )));
            }

            self.execute_query(db_token, &format!("{req_prefix}-apply-{idx}"), &mig.source)
                .await
                .map_err(|e| {
                    CercisError::bad_request(format!("migration '{name}' failed: {}", e.message))
                })?;

            let now = now_ms();
            let params = serde_json::json!({
                "row": {
                    "type": "record",
                    "fields": {
                        "name": { "type": "text", "value": name },
                        "sha256": { "type": "text", "value": actual_sha },
                        "applied_at_ms": { "type": "int", "value": now.to_string() },
                    }
                }
            });
            self.execute_query_with_params(
                db_token,
                &format!("{req_prefix}-ledger-write-{idx}"),
                "insert _cercis_migrations $row",
                Some(params),
            )
            .await?;

            report.applied.push(name.to_owned());
        }

        let after_counts = self
            .snapshot_table_counts(db_token, &format!("{req_prefix}-after"))
            .await;
        report.diff = MigrationDiffReport::from_counts(&before_counts, &after_counts);

        Ok(report)
    }

    /// Lazily create `_cercis_auth_users` and `_cercis_auth_sessions` in the app's own UnionID DB.
    pub async fn ensure_cercis_auth_tables(&self, db_token: &str, req_prefix: &str) -> Result<()> {
        if self
            .execute_query(
                db_token,
                &format!("{req_prefix}-auth-users-probe"),
                "from _cercis_auth_users",
            )
            .await
            .is_err()
        {
            self.execute_query(
                db_token,
                &format!("{req_prefix}-auth-users-init"),
                "type CercisAuthUser =\n  id text\n  username text\n  email text\n  password_hash text\n  role text\n  created_at_ms int\ntable _cercis_auth_users CercisAuthUser\n  key id",
            )
            .await?;
        }
        if self
            .execute_query(
                db_token,
                &format!("{req_prefix}-auth-sessions-probe"),
                "from _cercis_auth_sessions",
            )
            .await
            .is_err()
        {
            self.execute_query(
                db_token,
                &format!("{req_prefix}-auth-sessions-init"),
                "type CercisAuthSession =\n  token_hmac text\n  user_id text\n  username text\n  role text\n  expires_at_ms int\n  created_at_ms int\ntable _cercis_auth_sessions CercisAuthSession\n  key token_hmac",
            )
            .await?;
        }
        Ok(())
    }

    pub async fn cercis_auth_list_users(
        &self,
        db_token: &str,
        req_prefix: &str,
    ) -> Result<Vec<CercisAppEndUser>> {
        self.ensure_cercis_auth_tables(db_token, req_prefix).await?;
        let resp = self
            .execute_query(
                db_token,
                &format!("{req_prefix}-auth-users-list"),
                "from _cercis_auth_users",
            )
            .await?;
        let mut out = Vec::new();
        if let Some(rows) = resp.get("rows").and_then(serde_json::Value::as_array) {
            for row in rows {
                if let (Some(id), Some(username), Some(email), Some(password_hash), Some(role)) = (
                    extract_unid_text(row, "id"),
                    extract_unid_text(row, "username"),
                    extract_unid_text(row, "email"),
                    extract_unid_text(row, "password_hash"),
                    extract_unid_text(row, "role"),
                ) {
                    let created_at_ms = extract_unid_i64(row, "created_at_ms").unwrap_or(0);
                    out.push(CercisAppEndUser {
                        id: id.to_owned(),
                        username: username.to_owned(),
                        email: email.to_owned(),
                        password_hash: password_hash.to_owned(),
                        role: role.to_owned(),
                        created_at_ms,
                    });
                }
            }
        }
        Ok(out)
    }

    pub async fn cercis_auth_insert_user(
        &self,
        db_token: &str,
        req_prefix: &str,
        user: &CercisAppEndUser,
    ) -> Result<()> {
        let params = serde_json::json!({
            "row": {
                "type": "record",
                "fields": {
                    "id": { "type": "text", "value": user.id },
                    "username": { "type": "text", "value": user.username },
                    "email": { "type": "text", "value": user.email },
                    "password_hash": { "type": "text", "value": user.password_hash },
                    "role": { "type": "text", "value": user.role },
                    "created_at_ms": { "type": "int", "value": user.created_at_ms.to_string() },
                }
            }
        });
        self.execute_query_with_params(
            db_token,
            &format!("{req_prefix}-auth-user-insert"),
            "insert _cercis_auth_users $row",
            Some(params),
        )
        .await?;
        Ok(())
    }

    pub async fn cercis_auth_insert_session(
        &self,
        db_token: &str,
        req_prefix: &str,
        session: &CercisAppEndUserSession,
    ) -> Result<()> {
        self.ensure_cercis_auth_tables(db_token, req_prefix).await?;
        let params = serde_json::json!({
            "row": {
                "type": "record",
                "fields": {
                    "token_hmac": { "type": "text", "value": session.token_hmac },
                    "user_id": { "type": "text", "value": session.user_id },
                    "username": { "type": "text", "value": session.username },
                    "role": { "type": "text", "value": session.role },
                    "expires_at_ms": { "type": "int", "value": session.expires_at_ms.to_string() },
                    "created_at_ms": { "type": "int", "value": session.created_at_ms.to_string() },
                }
            }
        });
        self.execute_query_with_params(
            db_token,
            &format!("{req_prefix}-auth-sess-insert"),
            "insert _cercis_auth_sessions $row",
            Some(params),
        )
        .await?;
        Ok(())
    }

    pub async fn cercis_auth_lookup_session(
        &self,
        db_token: &str,
        req_prefix: &str,
        token_hmac: &str,
    ) -> Result<Option<CercisAppEndUserSession>> {
        let Ok(resp) = self
            .execute_query(
                db_token,
                &format!("{req_prefix}-auth-sess-list"),
                "from _cercis_auth_sessions",
            )
            .await
        else {
            return Ok(None);
        };
        let now = now_ms();
        if let Some(rows) = resp.get("rows").and_then(serde_json::Value::as_array) {
            for row in rows {
                if extract_unid_text(row, "token_hmac") == Some(token_hmac)
                    && let (Some(user_id), Some(username), Some(role)) = (
                        extract_unid_text(row, "user_id"),
                        extract_unid_text(row, "username"),
                        extract_unid_text(row, "role"),
                    )
                {
                    let expires_at_ms = extract_unid_i64(row, "expires_at_ms").unwrap_or(0);
                    let created_at_ms = extract_unid_i64(row, "created_at_ms").unwrap_or(0);
                    if expires_at_ms > now {
                        return Ok(Some(CercisAppEndUserSession {
                            token_hmac: token_hmac.to_owned(),
                            user_id: user_id.to_owned(),
                            username: username.to_owned(),
                            role: role.to_owned(),
                            expires_at_ms,
                            created_at_ms,
                        }));
                    }
                }
            }
        }
        Ok(None)
    }

    pub async fn cercis_auth_delete_session(
        &self,
        db_token: &str,
        req_prefix: &str,
        token_hmac: &str,
    ) -> Result<()> {
        let params = serde_json::json!({
            "tok": { "type": "text", "value": token_hmac }
        });
        let _ = self
            .execute_query_with_params(
                db_token,
                &format!("{req_prefix}-auth-sess-del"),
                "delete _cercis_auth_sessions | filter token_hmac == $tok",
                Some(params),
            )
            .await;
        Ok(())
    }

    pub async fn cercis_auth_update_user_password(
        &self,
        db_token: &str,
        req_prefix: &str,
        user_id: &str,
        new_password_hash: &str,
    ) -> Result<()> {
        self.ensure_cercis_auth_tables(db_token, req_prefix).await?;
        let params = serde_json::json!({
            "uid": { "type": "text", "value": user_id },
            "phc": { "type": "text", "value": new_password_hash },
        });
        self.execute_query_with_params(
            db_token,
            &format!("{req_prefix}-auth-user-pass"),
            "update _cercis_auth_users | filter id == $uid | set { password_hash = $phc }",
            Some(params),
        )
        .await?;
        Ok(())
    }

    pub async fn cercis_auth_update_user_role(
        &self,
        db_token: &str,
        req_prefix: &str,
        user_id: &str,
        new_role: &str,
    ) -> Result<()> {
        self.ensure_cercis_auth_tables(db_token, req_prefix).await?;
        let params = serde_json::json!({
            "uid": { "type": "text", "value": user_id },
            "r": { "type": "text", "value": new_role },
        });
        self.execute_query_with_params(
            db_token,
            &format!("{req_prefix}-auth-user-role"),
            "update _cercis_auth_users | filter id == $uid | set { role = $r }",
            Some(params),
        )
        .await?;
        let _ = self
            .execute_query_with_params(
                db_token,
                &format!("{req_prefix}-auth-sess-role"),
                "update _cercis_auth_sessions | filter user_id == $uid | set { role = $r }",
                Some(serde_json::json!({
                    "uid": { "type": "text", "value": user_id },
                    "r": { "type": "text", "value": new_role },
                })),
            )
            .await;
        Ok(())
    }

    pub async fn cercis_auth_delete_user(
        &self,
        db_token: &str,
        req_prefix: &str,
        user_id: &str,
    ) -> Result<()> {
        self.ensure_cercis_auth_tables(db_token, req_prefix).await?;
        let params = serde_json::json!({
            "uid": { "type": "text", "value": user_id },
        });
        let _ = self
            .execute_query_with_params(
                db_token,
                &format!("{req_prefix}-auth-user-sess-del"),
                "delete _cercis_auth_sessions | filter user_id == $uid",
                Some(params.clone()),
            )
            .await;
        self.execute_query_with_params(
            db_token,
            &format!("{req_prefix}-auth-user-del"),
            "delete _cercis_auth_users | filter id == $uid",
            Some(params),
        )
        .await?;
        Ok(())
    }
}

fn extract_unid_i64(row: &serde_json::Value, field: &str) -> Option<i64> {
    let parse_val = |v: &serde_json::Value| -> Option<i64> {
        v.as_i64()
            .or_else(|| v.as_str().and_then(|s| s.parse::<i64>().ok()))
            .or_else(|| {
                v.get("value").and_then(|inner| {
                    inner
                        .as_i64()
                        .or_else(|| inner.as_str().and_then(|s| s.parse().ok()))
                })
            })
    };
    row.get(field).and_then(parse_val).or_else(|| {
        row.get("fields")
            .and_then(|f| f.get(field))
            .and_then(parse_val)
    })
}

fn extract_introspected_table_names(resp: &serde_json::Value) -> Vec<String> {
    let mut names = Vec::new();
    let candidates = resp
        .pointer("/introspection/tables")
        .or_else(|| resp.get("tables"))
        .or_else(|| resp.pointer("/introspect/tables"))
        .or_else(|| resp.get("rows"))
        .and_then(serde_json::Value::as_array);
    if let Some(arr) = candidates {
        for item in arr {
            if let Some(s) = item.as_str() {
                names.push(s.to_owned());
            } else if let Some(s) = item.get("name").and_then(serde_json::Value::as_str) {
                names.push(s.to_owned());
            } else if let Some(s) = extract_unid_text(item, "name") {
                names.push(s.to_owned());
            }
        }
    }
    names.sort();
    names.dedup();
    names
}

fn parse_migration_ledger_rows(resp: &serde_json::Value) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let Some(rows) = resp.get("rows").and_then(serde_json::Value::as_array) else {
        return map;
    };
    for row in rows {
        let name = extract_unid_text(row, "name");
        let sha = extract_unid_text(row, "sha256");
        if let (Some(n), Some(s)) = (name, sha) {
            map.insert(n.to_owned(), s.to_owned());
        }
    }
    map
}

fn extract_unid_text<'a>(row: &'a serde_json::Value, field: &str) -> Option<&'a str> {
    // Standard UnionID v1 row object: `{ "name": { "type": "text", "value": "..." } }`
    if let Some(val) = row.get(field) {
        if let Some(s) = val.as_str() {
            return Some(s);
        }
        if let Some(s) = val.get("value").and_then(serde_json::Value::as_str) {
            return Some(s);
        }
    }
    // Tagged record wrapper: `{ "type": "record", "fields": { "name": { "type": "text", "value": "..." } } }`
    if let Some(val) = row.get("fields").and_then(|f| f.get(field)) {
        if let Some(s) = val.as_str() {
            return Some(s);
        }
        if let Some(s) = val.get("value").and_then(serde_json::Value::as_str) {
            return Some(s);
        }
    }
    None
}
