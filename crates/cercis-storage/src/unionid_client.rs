//! HTTP client for `unionid server --db-dir --admin-token-env` (`>= v0.16.0`).
//!
//! Handles Copy-on-Write database forking (`POST /v1/admin/dbs/fork`),
//! dynamic preview branch deletion & token revocation (`DELETE /v1/admin/dbs/{name}`),
//! database listing (`GET /v1/admin/dbs`), and schema migration execution (`POST /v1/query`).

use cercis_core::{CercisError, Result};
use serde::{Deserialize, Serialize};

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
        let payload = serde_json::json!({
            "version": 1,
            "request_id": request_id,
            "query": query,
        });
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
}
