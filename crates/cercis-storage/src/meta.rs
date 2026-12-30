//! Durable ACID platform metadata store backed by embedded `redb`.
//!
//! Stores users, web sessions, CLI device-authorization flows, Personal Access Tokens,
//! apps, per-app RBAC members, snapshot revisions, promote approvals, audit logs,
//! and bounded in-memory runtime request/stderr logs.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};

use cercis_core::{
    ApiTokenRecord, AppApiProtect, AppAuthMode, AppErrorLogEntry, AppMemberRecord, AppMemberRole,
    AppRecord, AppRuntimeLogEntry, AppSchedule, ApprovalRequestRecord, ApprovalStatus,
    AuditLogRecord, CercisError, CliDeviceAuthStatus, CliDeviceSessionRecord, Result,
    RevisionRecord, RevisionStatus, UserRecord, UserRole, now_ms,
};
use redb::{Database, ReadableDatabase, ReadableTable, ReadableTableMetadata, TableDefinition};
use serde::Serialize;
use serde::de::DeserializeOwned;

const COUNTERS_TABLE: TableDefinition<&str, u64> = TableDefinition::new("counters");
const USERS_TABLE: TableDefinition<u64, &[u8]> = TableDefinition::new("users");
const SESSIONS_TABLE: TableDefinition<&str, u64> = TableDefinition::new("web_sessions");
const API_TOKENS_TABLE: TableDefinition<u64, &[u8]> = TableDefinition::new("api_tokens");
const DEVICE_AUTH_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("cli_device_auth");
const APPS_TABLE: TableDefinition<u64, &[u8]> = TableDefinition::new("apps");
const APP_MEMBERS_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("app_members");
const REVISIONS_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("revisions");
const APPROVALS_TABLE: TableDefinition<u64, &[u8]> = TableDefinition::new("approvals");
const AUDIT_LOGS_TABLE: TableDefinition<u64, &[u8]> = TableDefinition::new("audit_logs");
const CDN_OBJECTS_TABLE: TableDefinition<&str, &str> = TableDefinition::new("cdn_uploaded_objects");

const MAX_RUNTIME_LOGS_PER_APP: usize = 200;

/// Embedded `redb`-backed metadata repository for the single-node Cercis control plane.
#[derive(Clone)]
pub struct PlatformMetaStore {
    db: Arc<Database>,
    runtime_logs: Arc<Mutex<BTreeMap<String, VecDeque<AppRuntimeLogEntry>>>>,
    error_logs: Arc<Mutex<VecDeque<AppErrorLogEntry>>>,
}

pub struct NewAppInput<'a> {
    pub slug: &'a str,
    pub name: &'a str,
    pub owner: &'a UserRecord,
    pub prod_db_name: String,
    pub prod_db_token_enc: String,
    pub api_prefix: String,
    pub require_approval: bool,
    pub require_verified: bool,
    pub auth_mode: AppAuthMode,
    pub auth_allow_signup: bool,
    pub auth_protect_api: AppApiProtect,
}

impl PlatformMetaStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| {
                CercisError::internal(format!("create meta dir '{}': {e}", parent.display()))
            })?;
        }
        let db = Database::create(path).map_err(|e| {
            CercisError::internal(format!("open platform_meta.redb '{}': {e}", path.display()))
        })?;

        let txn = db
            .begin_write()
            .map_err(|e| CercisError::internal(format!("begin init txn: {e}")))?;
        {
            let _ = txn.open_table(COUNTERS_TABLE).map_err(map_storage_err)?;
            let _ = txn.open_table(USERS_TABLE).map_err(map_storage_err)?;
            let _ = txn.open_table(SESSIONS_TABLE).map_err(map_storage_err)?;
            let _ = txn.open_table(API_TOKENS_TABLE).map_err(map_storage_err)?;
            let _ = txn.open_table(DEVICE_AUTH_TABLE).map_err(map_storage_err)?;
            let _ = txn.open_table(APPS_TABLE).map_err(map_storage_err)?;
            let _ = txn.open_table(APP_MEMBERS_TABLE).map_err(map_storage_err)?;
            let _ = txn.open_table(REVISIONS_TABLE).map_err(map_storage_err)?;
            let _ = txn.open_table(APPROVALS_TABLE).map_err(map_storage_err)?;
            let _ = txn.open_table(AUDIT_LOGS_TABLE).map_err(map_storage_err)?;
            let _ = txn.open_table(CDN_OBJECTS_TABLE).map_err(map_storage_err)?;
        }
        txn.commit().map_err(map_commit_err)?;

        Ok(Self {
            db: Arc::new(db),
            runtime_logs: Arc::new(Mutex::new(BTreeMap::new())),
            error_logs: Arc::new(Mutex::new(VecDeque::new())),
        })
    }

    fn next_seq(txn: &redb::WriteTransaction, key: &str) -> Result<u64> {
        let mut table = txn.open_table(COUNTERS_TABLE).map_err(map_storage_err)?;
        let next = table
            .get(key)
            .map_err(map_storage_err)?
            .map_or(1, |v| v.value() + 1);
        table.insert(key, next).map_err(map_storage_err)?;
        Ok(next)
    }

    pub fn user_count(&self) -> Result<usize> {
        let txn = self.db.begin_read().map_err(map_txn_err)?;
        let table = txn.open_table(USERS_TABLE).map_err(map_storage_err)?;
        Ok(table.len().map_err(map_storage_err)? as usize)
    }

    /// Create a user. If this is the very first user in the database, automatically grant `UserRole::Admin`.
    pub fn create_user(
        &self,
        username: &str,
        email: &str,
        password_hash: String,
    ) -> Result<UserRecord> {
        let username = username.trim().to_ascii_lowercase();
        let email = email.trim().to_ascii_lowercase();
        if username.len() < 2
            || username.len() > 32
            || !username
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
        {
            return Err(CercisError::bad_request(
                "username must be 2..=32 lowercase alphanumeric/underscore/hyphen chars",
            ));
        }
        if !email.contains('@') {
            return Err(CercisError::bad_request("invalid email address"));
        }

        let txn = self.db.begin_write().map_err(map_txn_err)?;
        let is_first;
        {
            let table = txn.open_table(USERS_TABLE).map_err(map_storage_err)?;
            is_first = table.len().map_err(map_storage_err)? == 0;
            for item in table.iter().map_err(map_storage_err)? {
                let (_, val) = item.map_err(map_storage_err)?;
                let existing: UserRecord = decode_json(val.value())?;
                if existing.username == username {
                    return Err(CercisError::conflict(format!(
                        "username '{username}' already exists"
                    )));
                }
                if existing.email == email {
                    return Err(CercisError::conflict(format!(
                        "email '{email}' already exists"
                    )));
                }
            }
        }
        let id = Self::next_seq(&txn, "user_id")?;
        let user = UserRecord {
            id,
            username,
            email,
            password_hash,
            role: if is_first {
                UserRole::Admin
            } else {
                UserRole::Member
            },
            sso_provider: None,
            sso_subject: None,
            disabled: false,
            created_at_ms: now_ms(),
        };
        {
            let mut table = txn.open_table(USERS_TABLE).map_err(map_storage_err)?;
            let encoded = encode_json(&user)?;
            table
                .insert(id, encoded.as_slice())
                .map_err(map_storage_err)?;
        }
        txn.commit().map_err(map_commit_err)?;
        Ok(user)
    }

    pub fn get_user_by_id(&self, user_id: u64) -> Result<Option<UserRecord>> {
        let txn = self.db.begin_read().map_err(map_txn_err)?;
        let table = txn.open_table(USERS_TABLE).map_err(map_storage_err)?;
        match table.get(user_id).map_err(map_storage_err)? {
            Some(val) => Ok(Some(decode_json(val.value())?)),
            None => Ok(None),
        }
    }

    pub fn get_user_by_username(&self, username: &str) -> Result<Option<UserRecord>> {
        let target = username.trim().to_ascii_lowercase();
        let txn = self.db.begin_read().map_err(map_txn_err)?;
        let table = txn.open_table(USERS_TABLE).map_err(map_storage_err)?;
        for item in table.iter().map_err(map_storage_err)? {
            let (_, val) = item.map_err(map_storage_err)?;
            let user: UserRecord = decode_json(val.value())?;
            if user.username == target {
                return Ok(Some(user));
            }
        }
        Ok(None)
    }

    pub fn put_web_session(&self, session_token_hmac: &str, user_id: u64) -> Result<()> {
        let txn = self.db.begin_write().map_err(map_txn_err)?;
        {
            let mut table = txn.open_table(SESSIONS_TABLE).map_err(map_storage_err)?;
            table
                .insert(session_token_hmac, user_id)
                .map_err(map_storage_err)?;
        }
        txn.commit().map_err(map_commit_err)?;
        Ok(())
    }

    pub fn delete_web_session(&self, session_token_hmac: &str) -> Result<()> {
        let txn = self.db.begin_write().map_err(map_txn_err)?;
        {
            let mut table = txn.open_table(SESSIONS_TABLE).map_err(map_storage_err)?;
            let _ = table.remove(session_token_hmac).map_err(map_storage_err)?;
        }
        txn.commit().map_err(map_commit_err)?;
        Ok(())
    }

    pub fn resolve_web_session(&self, session_token_hmac: &str) -> Result<Option<UserRecord>> {
        let user_id = {
            let txn = self.db.begin_read().map_err(map_txn_err)?;
            let table = txn.open_table(SESSIONS_TABLE).map_err(map_storage_err)?;
            table
                .get(session_token_hmac)
                .map_err(map_storage_err)?
                .map(|v| v.value())
        };
        match user_id {
            Some(uid) => self.get_user_by_id(uid),
            None => Ok(None),
        }
    }

    pub fn create_api_token(
        &self,
        user_id: u64,
        name: &str,
        token_prefix: String,
        token_hmac: String,
        expires_at_ms: Option<i64>,
    ) -> Result<ApiTokenRecord> {
        let txn = self.db.begin_write().map_err(map_txn_err)?;
        let id = Self::next_seq(&txn, "token_id")?;
        let rec = ApiTokenRecord {
            id,
            user_id,
            name: name.trim().to_owned(),
            token_prefix,
            token_hmac,
            expires_at_ms,
            created_at_ms: now_ms(),
        };
        {
            let mut table = txn.open_table(API_TOKENS_TABLE).map_err(map_storage_err)?;
            let encoded = encode_json(&rec)?;
            table
                .insert(id, encoded.as_slice())
                .map_err(map_storage_err)?;
        }
        txn.commit().map_err(map_commit_err)?;
        Ok(rec)
    }

    pub fn list_api_tokens_for_user(&self, user_id: u64) -> Result<Vec<ApiTokenRecord>> {
        let txn = self.db.begin_read().map_err(map_txn_err)?;
        let table = txn.open_table(API_TOKENS_TABLE).map_err(map_storage_err)?;
        let mut out = Vec::new();
        for item in table.iter().map_err(map_storage_err)? {
            let (_, val) = item.map_err(map_storage_err)?;
            let rec: ApiTokenRecord = decode_json(val.value())?;
            if rec.user_id == user_id {
                out.push(rec);
            }
        }
        Ok(out)
    }

    pub fn delete_api_token(&self, user_id: u64, token_id: u64, is_admin: bool) -> Result<bool> {
        let txn = self.db.begin_write().map_err(map_txn_err)?;
        let removed = {
            let mut table = txn.open_table(API_TOKENS_TABLE).map_err(map_storage_err)?;
            let existing: Option<ApiTokenRecord> = table
                .get(token_id)
                .map_err(map_storage_err)?
                .map(|v| decode_json(v.value()))
                .transpose()?;
            match existing {
                Some(rec) if rec.user_id == user_id || is_admin => {
                    let _ = table.remove(token_id).map_err(map_storage_err)?;
                    true
                }
                Some(_) => {
                    return Err(CercisError::forbidden("cannot revoke another user's token"));
                }
                None => false,
            }
        };
        txn.commit().map_err(map_commit_err)?;
        Ok(removed)
    }

    pub fn resolve_api_token(&self, token_hmac: &str) -> Result<Option<UserRecord>> {
        let now = now_ms();
        let matched_user = {
            let txn = self.db.begin_read().map_err(map_txn_err)?;
            let table = txn.open_table(API_TOKENS_TABLE).map_err(map_storage_err)?;
            let mut uid = None;
            for item in table.iter().map_err(map_storage_err)? {
                let (_, val) = item.map_err(map_storage_err)?;
                let rec: ApiTokenRecord = decode_json(val.value())?;
                if rec.token_hmac == token_hmac && rec.expires_at_ms.is_none_or(|exp| exp > now) {
                    uid = Some(rec.user_id);
                    break;
                }
            }
            uid
        };
        match matched_user {
            Some(uid) => self.get_user_by_id(uid),
            None => Ok(None),
        }
    }

    // --- CLI Browser-Authorized Device Login Sessions ---

    pub fn save_cli_device_session(&self, session: &CliDeviceSessionRecord) -> Result<()> {
        let txn = self.db.begin_write().map_err(map_txn_err)?;
        {
            let mut table = txn.open_table(DEVICE_AUTH_TABLE).map_err(map_storage_err)?;
            let encoded = encode_json(session)?;
            table
                .insert(session.device_code.as_str(), encoded.as_slice())
                .map_err(map_storage_err)?;
        }
        txn.commit().map_err(map_commit_err)?;
        Ok(())
    }

    pub fn get_cli_device_by_device_code(
        &self,
        device_code: &str,
    ) -> Result<Option<CliDeviceSessionRecord>> {
        let txn = self.db.begin_read().map_err(map_txn_err)?;
        let table = txn.open_table(DEVICE_AUTH_TABLE).map_err(map_storage_err)?;
        match table.get(device_code).map_err(map_storage_err)? {
            Some(val) => Ok(Some(decode_json(val.value())?)),
            None => Ok(None),
        }
    }

    pub fn get_cli_device_by_user_code(
        &self,
        user_code: &str,
    ) -> Result<Option<CliDeviceSessionRecord>> {
        let normalized = user_code.trim().to_ascii_uppercase();
        let txn = self.db.begin_read().map_err(map_txn_err)?;
        let table = txn.open_table(DEVICE_AUTH_TABLE).map_err(map_storage_err)?;
        for item in table.iter().map_err(map_storage_err)? {
            let (_, val) = item.map_err(map_storage_err)?;
            let rec: CliDeviceSessionRecord = decode_json(val.value())?;
            if rec.user_code == normalized {
                return Ok(Some(rec));
            }
        }
        Ok(None)
    }

    pub fn approve_cli_device_session(
        &self,
        user_code: &str,
        user_id: u64,
        username: &str,
        issued_token_enc: String,
    ) -> Result<CliDeviceSessionRecord> {
        let normalized = user_code.trim().to_ascii_uppercase();
        let now = now_ms();
        let txn = self.db.begin_write().map_err(map_txn_err)?;
        let updated = {
            let mut table = txn.open_table(DEVICE_AUTH_TABLE).map_err(map_storage_err)?;
            let mut found: Option<CliDeviceSessionRecord> = None;
            for item in table.iter().map_err(map_storage_err)? {
                let (_, val) = item.map_err(map_storage_err)?;
                let rec: CliDeviceSessionRecord = decode_json(val.value())?;
                if rec.user_code == normalized {
                    found = Some(rec);
                    break;
                }
            }
            let mut rec = found.ok_or_else(|| {
                CercisError::not_found(format!("unknown CLI code '{normalized}'"))
            })?;
            if rec.expires_at_ms <= now {
                rec.status = CliDeviceAuthStatus::Expired;
                let encoded = encode_json(&rec)?;
                table
                    .insert(rec.device_code.as_str(), encoded.as_slice())
                    .map_err(map_storage_err)?;
                return Err(CercisError::bad_request(
                    "CLI authorization code has expired",
                ));
            }
            if rec.status != CliDeviceAuthStatus::Pending {
                return Err(CercisError::conflict(
                    "CLI authorization code was already processed",
                ));
            }
            rec.status = CliDeviceAuthStatus::Approved;
            rec.approved_user_id = Some(user_id);
            rec.approved_username = Some(username.to_owned());
            rec.issued_token_enc = Some(issued_token_enc);
            let encoded = encode_json(&rec)?;
            table
                .insert(rec.device_code.as_str(), encoded.as_slice())
                .map_err(map_storage_err)?;
            rec
        };
        txn.commit().map_err(map_commit_err)?;
        Ok(updated)
    }

    pub fn consume_cli_device_session(
        &self,
        device_code: &str,
    ) -> Result<Option<CliDeviceSessionRecord>> {
        let now = now_ms();
        let txn = self.db.begin_write().map_err(map_txn_err)?;
        let out = {
            let mut table = txn.open_table(DEVICE_AUTH_TABLE).map_err(map_storage_err)?;
            let existing: Option<CliDeviceSessionRecord> = table
                .get(device_code)
                .map_err(map_storage_err)?
                .map(|v| decode_json(v.value()))
                .transpose()?;
            let Some(mut rec) = existing else {
                return Ok(None);
            };
            if rec.expires_at_ms <= now && rec.status == CliDeviceAuthStatus::Pending {
                rec.status = CliDeviceAuthStatus::Expired;
                let encoded = encode_json(&rec)?;
                table
                    .insert(device_code, encoded.as_slice())
                    .map_err(map_storage_err)?;
                Some(rec)
            } else if rec.status == CliDeviceAuthStatus::Approved {
                let snapshot = rec.clone();
                rec.status = CliDeviceAuthStatus::Consumed;
                rec.issued_token_enc = None;
                let encoded = encode_json(&rec)?;
                table
                    .insert(device_code, encoded.as_slice())
                    .map_err(map_storage_err)?;
                Some(snapshot)
            } else {
                Some(rec)
            }
        };
        txn.commit().map_err(map_commit_err)?;
        Ok(out)
    }

    // --- Apps & Project-Level RBAC ---

    pub fn create_app(&self, input: NewAppInput<'_>) -> Result<AppRecord> {
        let NewAppInput {
            slug,
            name,
            owner,
            prod_db_name,
            prod_db_token_enc,
            api_prefix,
            require_approval,
            require_verified,
            auth_mode,
            auth_allow_signup,
            auth_protect_api,
        } = input;
        cercis_core::validate_app_slug(slug)?;
        let txn = self.db.begin_write().map_err(map_txn_err)?;
        {
            let table = txn.open_table(APPS_TABLE).map_err(map_storage_err)?;
            for item in table.iter().map_err(map_storage_err)? {
                let (_, val) = item.map_err(map_storage_err)?;
                let existing: AppRecord = decode_json(val.value())?;
                if existing.slug == slug {
                    return Err(CercisError::conflict(format!(
                        "app '{slug}' already exists"
                    )));
                }
            }
        }
        let id = Self::next_seq(&txn, "app_id")?;
        let now = now_ms();
        let app = AppRecord {
            id,
            slug: slug.to_owned(),
            name: if name.trim().is_empty() {
                slug.to_owned()
            } else {
                name.trim().to_owned()
            },
            owner_id: owner.id,
            active_revision_seq: None,
            prod_db_name,
            prod_db_token_enc,
            api_prefix: if api_prefix.trim().is_empty() {
                "/api/".to_owned()
            } else {
                api_prefix
            },
            allowed_egress_origins: Vec::new(),
            env_vars_enc: BTreeMap::new(),
            require_approval,
            require_verified,
            auth_mode,
            auth_allow_signup,
            auth_protect_api,
            schedules: Vec::new(),
            created_at_ms: now,
            updated_at_ms: now,
        };
        let member = AppMemberRecord {
            app_id: id,
            user_id: owner.id,
            username: owner.username.clone(),
            role: AppMemberRole::Owner,
            created_at_ms: now,
        };
        {
            let mut apps = txn.open_table(APPS_TABLE).map_err(map_storage_err)?;
            let enc_app = encode_json(&app)?;
            apps.insert(id, enc_app.as_slice())
                .map_err(map_storage_err)?;

            let mut members = txn.open_table(APP_MEMBERS_TABLE).map_err(map_storage_err)?;
            let mkey = member_key(id, owner.id);
            let enc_mem = encode_json(&member)?;
            members
                .insert(mkey.as_str(), enc_mem.as_slice())
                .map_err(map_storage_err)?;
        }
        txn.commit().map_err(map_commit_err)?;
        Ok(app)
    }

    pub fn get_app_by_slug(&self, slug: &str) -> Result<Option<AppRecord>> {
        let txn = self.db.begin_read().map_err(map_txn_err)?;
        let table = txn.open_table(APPS_TABLE).map_err(map_storage_err)?;
        for item in table.iter().map_err(map_storage_err)? {
            let (_, val) = item.map_err(map_storage_err)?;
            let app: AppRecord = decode_json(val.value())?;
            if app.slug == slug {
                return Ok(Some(app));
            }
        }
        Ok(None)
    }

    pub fn update_app(&self, mut app: AppRecord) -> Result<AppRecord> {
        app.updated_at_ms = now_ms();
        let txn = self.db.begin_write().map_err(map_txn_err)?;
        {
            let mut table = txn.open_table(APPS_TABLE).map_err(map_storage_err)?;
            let encoded = encode_json(&app)?;
            table
                .insert(app.id, encoded.as_slice())
                .map_err(map_storage_err)?;
        }
        txn.commit().map_err(map_commit_err)?;
        Ok(app)
    }

    /// Replace an app's schedule definitions while preserving `last_run_at_ms` / `last_status` / `last_error`
    /// for schedules with matching names.
    pub fn update_app_schedules(
        &self,
        app_id: u64,
        mut incoming: Vec<AppSchedule>,
    ) -> Result<AppRecord> {
        let txn = self.db.begin_write().map_err(map_txn_err)?;
        let updated = {
            let mut table = txn.open_table(APPS_TABLE).map_err(map_storage_err)?;
            let mut app = table
                .get(app_id)
                .map_err(map_storage_err)?
                .map(|v| decode_json::<AppRecord>(v.value()))
                .transpose()?
                .ok_or_else(|| CercisError::not_found(format!("unknown app id {app_id}")))?;
            let prev_by_name: BTreeMap<String, AppSchedule> = app
                .schedules
                .iter()
                .map(|s| (s.name.clone(), s.clone()))
                .collect();
            for sched in &mut incoming {
                if let Some(prev) = prev_by_name.get(&sched.name) {
                    sched.last_run_at_ms = prev.last_run_at_ms;
                    sched.last_status = prev.last_status;
                    sched.last_error = prev.last_error.clone();
                }
            }
            app.schedules = incoming;
            app.updated_at_ms = now_ms();
            let encoded = encode_json(&app)?;
            table
                .insert(app_id, encoded.as_slice())
                .map_err(map_storage_err)?;
            app
        };
        txn.commit().map_err(map_commit_err)?;
        Ok(updated)
    }

    /// Record the outcome of a scheduled WASI trigger run.
    pub fn record_schedule_run(
        &self,
        app_id: u64,
        schedule_name: &str,
        status: Option<u16>,
        error: Option<String>,
    ) -> Result<()> {
        let txn = self.db.begin_write().map_err(map_txn_err)?;
        {
            let mut table = txn.open_table(APPS_TABLE).map_err(map_storage_err)?;
            let existing_opt = table
                .get(app_id)
                .map_err(map_storage_err)?
                .map(|v| decode_json::<AppRecord>(v.value()))
                .transpose()?;
            if let Some(mut app) = existing_opt
                && let Some(sched) = app.schedules.iter_mut().find(|s| s.name == schedule_name)
            {
                sched.last_run_at_ms = Some(now_ms());
                sched.last_status = status;
                sched.last_error = error;
                let encoded = encode_json(&app)?;
                table
                    .insert(app_id, encoded.as_slice())
                    .map_err(map_storage_err)?;
            }
        }
        txn.commit().map_err(map_commit_err)?;
        Ok(())
    }

    pub fn delete_app_metadata(&self, app_id: u64) -> Result<Vec<RevisionRecord>> {
        let revs = self.list_revisions(app_id)?;
        let txn = self.db.begin_write().map_err(map_txn_err)?;
        {
            let mut apps = txn.open_table(APPS_TABLE).map_err(map_storage_err)?;
            let _ = apps.remove(app_id).map_err(map_storage_err)?;

            let mut rev_table = txn.open_table(REVISIONS_TABLE).map_err(map_storage_err)?;
            for rev in &revs {
                let rkey = revision_key(app_id, rev.seq);
                let _ = rev_table.remove(rkey.as_str()).map_err(map_storage_err)?;
            }

            let mut mem_table = txn.open_table(APP_MEMBERS_TABLE).map_err(map_storage_err)?;
            let prefix = format!("{app_id:016x}:");
            let keys: Vec<String> = mem_table
                .iter()
                .map_err(map_storage_err)?
                .filter_map(|item| {
                    let (k, _) = item.ok()?;
                    let ks = k.value().to_owned();
                    ks.starts_with(&prefix).then_some(ks)
                })
                .collect();
            for k in keys {
                let _ = mem_table.remove(k.as_str()).map_err(map_storage_err)?;
            }
        }
        txn.commit().map_err(map_commit_err)?;
        Ok(revs)
    }

    pub fn list_all_apps(&self) -> Result<Vec<AppRecord>> {
        let txn = self.db.begin_read().map_err(map_txn_err)?;
        let apps_table = txn.open_table(APPS_TABLE).map_err(map_storage_err)?;
        let mut out: Vec<AppRecord> = Vec::new();
        for item in apps_table.iter().map_err(map_storage_err)? {
            let (_, val) = item.map_err(map_storage_err)?;
            out.push(decode_json(val.value())?);
        }
        out.sort_by(|a, b| a.slug.cmp(&b.slug));
        Ok(out)
    }

    pub fn list_apps_for_user(&self, user: &UserRecord) -> Result<Vec<AppRecord>> {
        let txn = self.db.begin_read().map_err(map_txn_err)?;
        let apps_table = txn.open_table(APPS_TABLE).map_err(map_storage_err)?;
        let members_table = txn.open_table(APP_MEMBERS_TABLE).map_err(map_storage_err)?;

        let mut out = Vec::new();
        for item in apps_table.iter().map_err(map_storage_err)? {
            let (_, val) = item.map_err(map_storage_err)?;
            let app: AppRecord = decode_json(val.value())?;
            if user.role == UserRole::Admin {
                out.push(app);
            } else {
                let mkey = member_key(app.id, user.id);
                if members_table
                    .get(mkey.as_str())
                    .map_err(map_storage_err)?
                    .is_some()
                {
                    out.push(app);
                }
            }
        }
        out.sort_by(|a, b| a.slug.cmp(&b.slug));
        Ok(out)
    }

    pub fn get_member_role(&self, app_id: u64, user: &UserRecord) -> Result<Option<AppMemberRole>> {
        if user.role == UserRole::Admin {
            return Ok(Some(AppMemberRole::Owner));
        }
        let txn = self.db.begin_read().map_err(map_txn_err)?;
        let table = txn.open_table(APP_MEMBERS_TABLE).map_err(map_storage_err)?;
        let mkey = member_key(app_id, user.id);
        match table.get(mkey.as_str()).map_err(map_storage_err)? {
            Some(val) => {
                let rec: AppMemberRecord = decode_json(val.value())?;
                Ok(Some(rec.role))
            }
            None => Ok(None),
        }
    }

    pub fn upsert_app_member(
        &self,
        app_id: u64,
        target_user: &UserRecord,
        role: AppMemberRole,
    ) -> Result<AppMemberRecord> {
        let rec = AppMemberRecord {
            app_id,
            user_id: target_user.id,
            username: target_user.username.clone(),
            role,
            created_at_ms: now_ms(),
        };
        let txn = self.db.begin_write().map_err(map_txn_err)?;
        {
            let mut table = txn.open_table(APP_MEMBERS_TABLE).map_err(map_storage_err)?;
            let mkey = member_key(app_id, target_user.id);
            let encoded = encode_json(&rec)?;
            table
                .insert(mkey.as_str(), encoded.as_slice())
                .map_err(map_storage_err)?;
        }
        txn.commit().map_err(map_commit_err)?;
        Ok(rec)
    }

    pub fn list_app_members(&self, app_id: u64) -> Result<Vec<AppMemberRecord>> {
        let prefix = format!("{app_id:016x}:");
        let txn = self.db.begin_read().map_err(map_txn_err)?;
        let table = txn.open_table(APP_MEMBERS_TABLE).map_err(map_storage_err)?;
        let mut out = Vec::new();
        for item in table.iter().map_err(map_storage_err)? {
            let (k, val) = item.map_err(map_storage_err)?;
            if k.value().starts_with(&prefix) {
                out.push(decode_json(val.value())?);
            }
        }
        Ok(out)
    }

    // --- Snapshot Revisions ---

    pub fn allocate_revision_seq(&self, app_id: u64) -> Result<u64> {
        let txn = self.db.begin_write().map_err(map_txn_err)?;
        let key = format!("app_rev_seq:{app_id}");
        let seq = Self::next_seq(&txn, &key)?;
        txn.commit().map_err(map_commit_err)?;
        Ok(seq)
    }

    pub fn insert_revision(&self, mut rev: RevisionRecord) -> Result<RevisionRecord> {
        let txn = self.db.begin_write().map_err(map_txn_err)?;
        rev.id = Self::next_seq(&txn, "revision_id")?;
        {
            let mut table = txn.open_table(REVISIONS_TABLE).map_err(map_storage_err)?;
            let rkey = revision_key(rev.app_id, rev.seq);
            let encoded = encode_json(&rev)?;
            table
                .insert(rkey.as_str(), encoded.as_slice())
                .map_err(map_storage_err)?;
        }
        txn.commit().map_err(map_commit_err)?;
        Ok(rev)
    }

    pub fn update_revision(&self, rev: &RevisionRecord) -> Result<()> {
        let txn = self.db.begin_write().map_err(map_txn_err)?;
        {
            let mut table = txn.open_table(REVISIONS_TABLE).map_err(map_storage_err)?;
            let rkey = revision_key(rev.app_id, rev.seq);
            let encoded = encode_json(rev)?;
            table
                .insert(rkey.as_str(), encoded.as_slice())
                .map_err(map_storage_err)?;
        }
        txn.commit().map_err(map_commit_err)?;
        Ok(())
    }

    pub fn delete_revision(&self, app_id: u64, seq: u64) -> Result<bool> {
        let txn = self.db.begin_write().map_err(map_txn_err)?;
        let removed = {
            let mut table = txn.open_table(REVISIONS_TABLE).map_err(map_storage_err)?;
            let rkey = revision_key(app_id, seq);
            table
                .remove(rkey.as_str())
                .map_err(map_storage_err)?
                .is_some()
        };
        txn.commit().map_err(map_commit_err)?;
        Ok(removed)
    }

    pub fn get_revision(&self, app_id: u64, seq: u64) -> Result<Option<RevisionRecord>> {
        let txn = self.db.begin_read().map_err(map_txn_err)?;
        let table = txn.open_table(REVISIONS_TABLE).map_err(map_storage_err)?;
        let rkey = revision_key(app_id, seq);
        match table.get(rkey.as_str()).map_err(map_storage_err)? {
            Some(val) => Ok(Some(decode_json(val.value())?)),
            None => Ok(None),
        }
    }

    pub fn list_revisions(&self, app_id: u64) -> Result<Vec<RevisionRecord>> {
        let prefix = format!("{app_id:016x}:");
        let txn = self.db.begin_read().map_err(map_txn_err)?;
        let table = txn.open_table(REVISIONS_TABLE).map_err(map_storage_err)?;
        let mut out: Vec<RevisionRecord> = Vec::new();
        for item in table.iter().map_err(map_storage_err)? {
            let (k, val) = item.map_err(map_storage_err)?;
            if k.value().starts_with(&prefix) {
                out.push(decode_json(val.value())?);
            }
        }
        out.sort_by_key(|a| std::cmp::Reverse(a.seq));
        Ok(out)
    }

    /// Find all non-active, non-pinned preview revisions whose `expires_at_ms <= now`.
    pub fn find_expired_revisions(&self, now: i64) -> Result<Vec<RevisionRecord>> {
        let txn = self.db.begin_read().map_err(map_txn_err)?;
        let table = txn.open_table(REVISIONS_TABLE).map_err(map_storage_err)?;
        let mut expired = Vec::new();
        for item in table.iter().map_err(map_storage_err)? {
            let (_, val) = item.map_err(map_storage_err)?;
            let rev: RevisionRecord = decode_json(val.value())?;
            if rev.status != RevisionStatus::Active
                && rev.status != RevisionStatus::Expired
                && !rev.pinned
                && rev.expires_at_ms.is_some_and(|exp| exp <= now)
            {
                expired.push(rev);
            }
        }
        Ok(expired)
    }

    /// Return the sets of `(live_frontend_sha256s, live_wasm_sha256s)` referenced by non-expired revisions.
    pub fn live_blob_digests(&self) -> Result<(BTreeSet<String>, BTreeSet<String>)> {
        let txn = self.db.begin_read().map_err(map_txn_err)?;
        let table = txn.open_table(REVISIONS_TABLE).map_err(map_storage_err)?;
        let mut fe = BTreeSet::new();
        let mut wasm = BTreeSet::new();
        for item in table.iter().map_err(map_storage_err)? {
            let (_, val) = item.map_err(map_storage_err)?;
            let rev: RevisionRecord = decode_json(val.value())?;
            if rev.status != RevisionStatus::Expired {
                if let Some(d) = rev.frontend_sha256 {
                    fe.insert(d);
                }
                if let Some(d) = rev.wasm_sha256 {
                    wasm.insert(d);
                }
            }
        }
        Ok((fe, wasm))
    }

    // --- Approvals & Audit Logs ---

    pub fn create_approval_request(
        &self,
        app_id: u64,
        app_slug: &str,
        revision_seq: u64,
        requester_id: u64,
        comment: &str,
    ) -> Result<ApprovalRequestRecord> {
        let txn = self.db.begin_write().map_err(map_txn_err)?;
        let id = Self::next_seq(&txn, "approval_id")?;
        let rec = ApprovalRequestRecord {
            id,
            app_id,
            app_slug: app_slug.to_owned(),
            revision_seq,
            requester_id,
            reviewer_id: None,
            status: ApprovalStatus::Pending,
            comment: comment.to_owned(),
            created_at_ms: now_ms(),
            decided_at_ms: None,
        };
        {
            let mut table = txn.open_table(APPROVALS_TABLE).map_err(map_storage_err)?;
            let encoded = encode_json(&rec)?;
            table
                .insert(id, encoded.as_slice())
                .map_err(map_storage_err)?;
        }
        txn.commit().map_err(map_commit_err)?;
        Ok(rec)
    }

    pub fn get_approval(&self, id: u64) -> Result<Option<ApprovalRequestRecord>> {
        let txn = self.db.begin_read().map_err(map_txn_err)?;
        let table = txn.open_table(APPROVALS_TABLE).map_err(map_storage_err)?;
        match table.get(id).map_err(map_storage_err)? {
            Some(v) => Ok(Some(decode_json(v.value())?)),
            None => Ok(None),
        }
    }

    pub fn update_approval(&self, rec: &ApprovalRequestRecord) -> Result<()> {
        let txn = self.db.begin_write().map_err(map_txn_err)?;
        {
            let mut table = txn.open_table(APPROVALS_TABLE).map_err(map_storage_err)?;
            let encoded = encode_json(rec)?;
            table
                .insert(rec.id, encoded.as_slice())
                .map_err(map_storage_err)?;
        }
        txn.commit().map_err(map_commit_err)?;
        Ok(())
    }

    pub fn list_approvals(&self, app_id: Option<u64>) -> Result<Vec<ApprovalRequestRecord>> {
        let txn = self.db.begin_read().map_err(map_txn_err)?;
        let table = txn.open_table(APPROVALS_TABLE).map_err(map_storage_err)?;
        let mut out = Vec::new();
        for item in table.iter().map_err(map_storage_err)? {
            let (_, val) = item.map_err(map_storage_err)?;
            let rec: ApprovalRequestRecord = decode_json(val.value())?;
            if app_id.is_none_or(|aid| rec.app_id == aid) {
                out.push(rec);
            }
        }
        out.sort_by_key(|a| std::cmp::Reverse(a.id));
        Ok(out)
    }

    pub fn append_audit_log(
        &self,
        actor_id: u64,
        app_slug: Option<&str>,
        action: &str,
        target: &str,
        detail: impl Into<String>,
    ) -> Result<()> {
        let txn = self.db.begin_write().map_err(map_txn_err)?;
        let id = Self::next_seq(&txn, "audit_id")?;
        let rec = AuditLogRecord {
            id,
            actor_id,
            app_slug: app_slug.map(str::to_owned),
            action: action.to_owned(),
            target: target.to_owned(),
            detail: detail.into(),
            created_at_ms: now_ms(),
        };
        {
            let mut table = txn.open_table(AUDIT_LOGS_TABLE).map_err(map_storage_err)?;
            let encoded = encode_json(&rec)?;
            table
                .insert(id, encoded.as_slice())
                .map_err(map_storage_err)?;
        }
        txn.commit().map_err(map_commit_err)?;
        Ok(())
    }

    pub fn list_audit_logs(&self, limit: usize) -> Result<Vec<AuditLogRecord>> {
        let txn = self.db.begin_read().map_err(map_txn_err)?;
        let table = txn.open_table(AUDIT_LOGS_TABLE).map_err(map_storage_err)?;
        let mut out = Vec::new();
        for item in table
            .iter()
            .map_err(map_storage_err)?
            .rev()
            .take(limit.min(500))
        {
            let (_, val) = item.map_err(map_storage_err)?;
            out.push(decode_json(val.value())?);
        }
        Ok(out)
    }

    // --- Bounded Runtime Request/Stderr Logs ---

    pub fn push_runtime_log(&self, app_slug: &str, entry: AppRuntimeLogEntry) {
        let mut map = self
            .runtime_logs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let ring = map.entry(app_slug.to_owned()).or_default();
        if ring.len() >= MAX_RUNTIME_LOGS_PER_APP {
            ring.pop_front();
        }
        ring.push_back(entry);
    }

    pub fn list_runtime_logs(
        &self,
        app_slug: &str,
        revision_seq: Option<u64>,
        request_id: Option<&str>,
        limit: usize,
    ) -> Vec<AppRuntimeLogEntry> {
        let map = self
            .runtime_logs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(ring) = map.get(app_slug) else {
            return Vec::new();
        };
        ring.iter()
            .rev()
            .filter(|e| revision_seq.is_none_or(|seq| e.revision_seq == seq))
            .filter(|e| request_id.is_none_or(|rid| e.request_id.as_deref() == Some(rid)))
            .take(limit.min(MAX_RUNTIME_LOGS_PER_APP))
            .cloned()
            .collect()
    }

    pub fn push_error_log(&self, entry: AppErrorLogEntry) {
        let mut ring = self
            .error_logs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if ring.len() >= 500 {
            ring.pop_front();
        }
        ring.push_back(entry);
    }

    pub fn list_error_logs(
        &self,
        app_slug: Option<&str>,
        request_id: Option<&str>,
        limit: usize,
    ) -> Vec<AppErrorLogEntry> {
        let ring = self
            .error_logs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        ring.iter()
            .rev()
            .filter(|e| app_slug.is_none_or(|slug| e.app_slug == slug))
            .filter(|e| request_id.is_none_or(|rid| e.request_id.as_deref() == Some(rid)))
            .take(limit.min(500))
            .cloned()
            .collect()
    }

    // --- COS / CDN Uploaded Object Deduplication Ledger ---

    pub fn record_cdn_uploads(&self, items: &[(String, String)]) -> Result<usize> {
        if items.is_empty() {
            return Ok(0);
        }
        let txn = self.db.begin_write().map_err(map_txn_err)?;
        let mut count = 0_usize;
        {
            let mut table = txn.open_table(CDN_OBJECTS_TABLE).map_err(map_storage_err)?;
            for (obj_key, sha256) in items {
                if !obj_key.is_empty() && !sha256.is_empty() {
                    table
                        .insert(obj_key.as_str(), sha256.as_str())
                        .map_err(map_storage_err)?;
                    count += 1;
                }
            }
        }
        txn.commit().map_err(map_commit_err)?;
        Ok(count)
    }

    pub fn is_cdn_object_uploaded(&self, object_key: &str, expected_sha256: &str) -> Result<bool> {
        if object_key.is_empty() || expected_sha256.is_empty() {
            return Ok(false);
        }
        let txn = self.db.begin_read().map_err(map_txn_err)?;
        let table = txn.open_table(CDN_OBJECTS_TABLE).map_err(map_storage_err)?;
        Ok(table
            .get(object_key)
            .map_err(map_storage_err)?
            .is_some_and(|v| v.value() == expected_sha256))
    }
}

fn member_key(app_id: u64, user_id: u64) -> String {
    format!("{app_id:016x}:{user_id:016x}")
}

fn revision_key(app_id: u64, seq: u64) -> String {
    format!("{app_id:016x}:{seq:016x}")
}

fn encode_json<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    serde_json::to_vec(value).map_err(|e| CercisError::internal(format!("serialize record: {e}")))
}

fn decode_json<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    serde_json::from_slice(bytes)
        .map_err(|e| CercisError::internal(format!("deserialize record: {e}")))
}

fn map_txn_err(err: redb::TransactionError) -> CercisError {
    CercisError::internal(format!("meta transaction error: {err}"))
}

fn map_storage_err<E: std::fmt::Display>(err: E) -> CercisError {
    CercisError::internal(format!("meta storage error: {err}"))
}

fn map_commit_err(err: redb::CommitError) -> CercisError {
    CercisError::internal(format!("meta commit error: {err}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn meta_store_bootstraps_first_admin_and_completes_cli_device_flow() {
        let tmp = tempfile::tempdir().unwrap();
        let store = PlatformMetaStore::open(tmp.path().join("meta.redb")).unwrap();

        let admin = store
            .create_user("alice", "alice@example.com", "phc_1".into())
            .unwrap();
        assert_eq!(admin.role, UserRole::Admin);

        let bob = store
            .create_user("bob", "bob@example.com", "phc_2".into())
            .unwrap();
        assert_eq!(bob.role, UserRole::Member);

        let (dev_code, usr_code) = cercis_core::generate_cli_device_codes().unwrap();
        store
            .save_cli_device_session(&CliDeviceSessionRecord {
                device_code: dev_code.clone(),
                user_code: usr_code.clone(),
                client_label: "macbook-local".into(),
                callback_url: None,
                status: CliDeviceAuthStatus::Pending,
                approved_user_id: None,
                approved_username: None,
                issued_token_enc: None,
                created_at_ms: now_ms(),
                expires_at_ms: now_ms() + 60_000,
            })
            .unwrap();

        store
            .approve_cli_device_session(&usr_code, admin.id, &admin.username, "v1.sealed".into())
            .unwrap();

        let consumed = store
            .consume_cli_device_session(&dev_code)
            .unwrap()
            .unwrap();
        assert_eq!(consumed.status, CliDeviceAuthStatus::Approved);
        assert_eq!(consumed.issued_token_enc.as_deref(), Some("v1.sealed"));

        // Second poll must see Consumed with cleared secret.
        let second = store
            .consume_cli_device_session(&dev_code)
            .unwrap()
            .unwrap();
        assert_eq!(second.status, CliDeviceAuthStatus::Consumed);
        assert!(second.issued_token_enc.is_none());
    }
}
