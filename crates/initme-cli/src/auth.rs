use std::collections::{HashMap, VecDeque};
use std::path::Path;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use argon2::Argon2;
use argon2::password_hash::phc::PasswordHash;
use argon2::password_hash::{PasswordHasher, PasswordVerifier};
use axum::Json;
use axum::extract::rejection::{FormRejection, JsonRejection};
use axum::extract::{Form, Query, Request, State};
use axum::http::header::{
    ACCESS_CONTROL_ALLOW_ORIGIN, AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, LOCATION, ORIGIN,
    PRAGMA, RETRY_AFTER, WWW_AUTHENTICATE,
};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{Html, IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD as B64_STANDARD, URL_SAFE_NO_PAD};
pub use initme_core::oauth::sha256_b64;
use initme_core::oauth::{
    self, is_valid_pkce_token, normalize_resource, validate_generic_redirect_uri, verify_pkce_s256,
};
use rand::Rng;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Url;

use crate::index::{configure_connection, ensure_private_state_dir, set_private_file_perms};

const ACCESS_TOKEN_TTL_SECS: i64 = 3600;
const REFRESH_TOKEN_TTL_SECS: i64 = 90 * 24 * 3600;
const REFRESH_REPLAY_GRACE_SECS: i64 = 15;
const AUTH_CODE_TTL_SECS: i64 = 60;
const PENDING_AUTH_TTL_SECS: i64 = 600;
const MIN_PASSPHRASE_LEN: usize = 8;
const MAX_AUTH_FAILURES: i64 = 5;
const AUTH_FAILURE_WINDOW_SECS: i64 = 15 * 60;
const TOKEN_CACHE_TTL: Duration = Duration::from_secs(15);
const MAX_DCR_PER_HOUR: usize = 10;
const DCR_WINDOW: Duration = Duration::from_secs(3600);
const MAX_UNAPPROVED_CLIENTS: i64 = 20;
const UNAPPROVED_CLIENT_TTL_SECS: i64 = 24 * 3600;
const MAX_PENDING_AUTHS: i64 = 50;
const MAX_STATE_LEN: usize = 4096;

#[derive(Debug, Error)]
pub enum AuthError {
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error("password hashing failed: {0}")]
    PasswordHash(String),
    #[error("passphrase must be at least {MIN_PASSPHRASE_LEN} characters")]
    PassphraseTooShort,
    #[error("owner passphrase not initialized; run `initme init` first")]
    NotInitialized,
    #[error("invalid client registration: {0}")]
    InvalidClient(String),
    #[error("too many client registrations; try again later")]
    TooManyRegistrations,
    #[error("dynamic client registration is disabled")]
    DcrDisabled,
    #[error("invalid public URL: {0}")]
    InvalidPublicUrl(String),
    #[error("token label cannot be empty")]
    EmptyLabel,
    #[error("auth lock poisoned")]
    LockPoisoned,
}

#[derive(Debug, Clone)]
pub struct CallerIdentity {
    pub label: String,
    pub kind: TokenKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenKind {
    Static,
    OAuth,
}

impl TokenKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Static => "static",
            Self::OAuth => "oauth",
        }
    }

    fn from_db(s: &str) -> Self {
        match s {
            "oauth" => Self::OAuth,
            _ => Self::Static,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct TokenInfo {
    pub label: String,
    pub kind: String,
    pub created_at: i64,
    pub expires_at: Option<i64>,
    pub revoked: bool,
}

impl TokenInfo {
    pub fn is_expired(&self) -> bool {
        self.expires_at.is_some_and(|exp| exp <= unix_now())
    }

    pub fn is_active(&self) -> bool {
        !self.revoked && !self.is_expired()
    }

    pub fn status(&self) -> &'static str {
        if self.revoked {
            "revoked"
        } else if self.is_expired() {
            "expired"
        } else {
            "active"
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct RegisteredClient {
    pub client_id: String,
    pub client_name: String,
    pub redirect_uris: Vec<String>,
    pub grant_types: Vec<String>,
    pub response_types: Vec<String>,
    pub token_endpoint_auth_method: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct OAuthClientInfo {
    pub client_id: String,
    pub client_name: String,
    pub redirect_uris: Vec<String>,
    pub created_at: i64,
    pub approved: bool,
}

#[derive(Debug, Clone)]
struct CachedToken {
    identity: CallerIdentity,
    expires_at: Option<i64>,
    cached_at: Instant,
}

#[derive(Clone)]
pub struct AuthStore {
    conn: Arc<Mutex<Connection>>,
    public_url: String,
    public_origin: Option<String>,
    dcr_enabled: bool,
    read_only: bool,
    token_cache: Arc<RwLock<HashMap<String, CachedToken>>>,
    dcr_hits: Arc<Mutex<VecDeque<Instant>>>,
}

impl AuthStore {
    pub fn open(db_path: &Path, public_url: &str) -> Result<Self, AuthError> {
        Self::open_with_options(db_path, public_url, true)
    }

    pub fn open_with_options(
        db_path: &Path,
        public_url: &str,
        dcr_enabled: bool,
    ) -> Result<Self, AuthError> {
        Self::open_with_mode(db_path, public_url, dcr_enabled, false)
    }

    pub fn open_with_mode(
        db_path: &Path,
        public_url: &str,
        dcr_enabled: bool,
        read_only: bool,
    ) -> Result<Self, AuthError> {
        let trimmed_url = validate_public_url(public_url)?;
        ensure_private_state_dir(db_path)?;
        let conn = Connection::open(db_path)?;
        configure_connection(&conn)?;
        init_schema(&conn)?;
        prune_expired_rows(&conn, unix_now())?;
        set_private_file_perms(db_path);

        let public_origin = extract_origin(&trimmed_url);

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            public_url: trimmed_url,
            public_origin,
            dcr_enabled,
            read_only,
            token_cache: Arc::new(RwLock::new(HashMap::new())),
            dcr_hits: Arc::new(Mutex::new(VecDeque::new())),
        })
    }

    pub fn public_url(&self) -> &str {
        &self.public_url
    }

    pub fn dcr_enabled(&self) -> bool {
        self.dcr_enabled
    }

    pub fn is_read_only(&self) -> bool {
        self.read_only
    }

    pub fn set_owner_passphrase(&self, passphrase: &str) -> Result<(), AuthError> {
        if passphrase.chars().count() < MIN_PASSPHRASE_LEN {
            return Err(AuthError::PassphraseTooShort);
        }
        let hash = Argon2::default()
            .hash_password(passphrase.as_bytes())
            .map_err(|e| AuthError::PasswordHash(e.to_string()))?
            .to_string();
        let now = unix_now();
        let conn = self.conn.lock().map_err(|_| AuthError::LockPoisoned)?;
        conn.execute(
            "INSERT INTO owner (id, password_hash, updated_at) VALUES (1, ?1, ?2)
             ON CONFLICT(id) DO UPDATE SET password_hash = excluded.password_hash, updated_at = excluded.updated_at",
            params![hash, now],
        )?;
        Ok(())
    }

    pub fn is_owner_initialized(&self) -> Result<bool, AuthError> {
        let conn = self.conn.lock().map_err(|_| AuthError::LockPoisoned)?;
        let count: i64 =
            conn.query_row("SELECT COUNT(*) FROM owner WHERE id = 1", [], |r| r.get(0))?;
        Ok(count > 0)
    }

    pub fn approved_client_count(&self) -> Result<usize, AuthError> {
        let conn = self.conn.lock().map_err(|_| AuthError::LockPoisoned)?;
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM oauth_clients WHERE approved = 1",
            [],
            |r| r.get(0),
        )?;
        Ok(usize::try_from(count).unwrap_or(0))
    }

    pub fn list_oauth_clients(&self) -> Result<Vec<OAuthClientInfo>, AuthError> {
        let conn = self.conn.lock().map_err(|_| AuthError::LockPoisoned)?;
        let mut stmt = conn.prepare(
            "SELECT client_id, client_name, redirect_uris, created_at, approved
             FROM oauth_clients
             ORDER BY approved DESC, created_at DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            let uris_json: String = row.get(2)?;
            let redirect_uris: Vec<String> = serde_json::from_str(&uris_json).unwrap_or_default();
            Ok(OAuthClientInfo {
                client_id: row.get(0)?,
                client_name: row.get(1)?,
                redirect_uris,
                created_at: row.get(3)?,
                approved: row.get::<_, i64>(4)? != 0,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn revoke_oauth_client(&self, client_id: &str) -> Result<bool, AuthError> {
        let clean = client_id.trim();
        let mut conn = self.conn.lock().map_err(|_| AuthError::LockPoisoned)?;
        let tx = conn.transaction()?;
        tx.execute(
            "UPDATE tokens SET revoked = 1 WHERE client_id = ?1 AND revoked = 0",
            params![clean],
        )?;
        tx.execute(
            "UPDATE refresh_tokens SET revoked = 1 WHERE client_id = ?1 AND revoked = 0",
            params![clean],
        )?;
        tx.execute(
            "DELETE FROM oauth_codes WHERE client_id = ?1",
            params![clean],
        )?;
        tx.execute(
            "DELETE FROM oauth_pending WHERE client_id = ?1",
            params![clean],
        )?;
        let removed = tx.execute(
            "DELETE FROM oauth_clients WHERE client_id = ?1",
            params![clean],
        )?;
        tx.commit()?;
        self.invalidate_token_cache();
        Ok(removed > 0)
    }

    fn owner_hash(&self) -> Result<Option<String>, AuthError> {
        let conn = self.conn.lock().map_err(|_| AuthError::LockPoisoned)?;
        let hash: Option<String> = conn
            .query_row("SELECT password_hash FROM owner WHERE id = 1", [], |row| {
                row.get(0)
            })
            .optional()?;
        Ok(hash)
    }

    pub fn create_static_token(&self, label: &str) -> Result<String, AuthError> {
        let clean = label.trim();
        if clean.is_empty() {
            return Err(AuthError::EmptyLabel);
        }
        let plaintext = format!("inm_{}", random_b64url(32));
        let token_hash = sha256_b64(&plaintext);
        let now = unix_now();

        let conn = self.conn.lock().map_err(|_| AuthError::LockPoisoned)?;
        conn.execute(
            "INSERT INTO tokens (token_hash, kind, label, client_id, scope, created_at, expires_at, revoked)
             VALUES (?1, ?2, ?3, NULL, 'brain', ?4, NULL, 0)",
            params![token_hash, TokenKind::Static.as_str(), clean, now],
        )?;
        Ok(plaintext)
    }

    pub fn list_tokens(&self) -> Result<Vec<TokenInfo>, AuthError> {
        let conn = self.conn.lock().map_err(|_| AuthError::LockPoisoned)?;
        let mut stmt = conn.prepare(
            "SELECT label, kind, created_at, expires_at, revoked
             FROM tokens
             ORDER BY created_at DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(TokenInfo {
                label: row.get(0)?,
                kind: row.get(1)?,
                created_at: row.get(2)?,
                expires_at: row.get(3)?,
                revoked: row.get::<_, i64>(4)? != 0,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn revoke_by_label(&self, label: &str) -> Result<usize, AuthError> {
        let clean = label.trim();
        let conn = self.conn.lock().map_err(|_| AuthError::LockPoisoned)?;
        let n1 = conn.execute(
            "UPDATE tokens SET revoked = 1 WHERE label = ?1 AND revoked = 0",
            params![clean],
        )?;
        let n2 = conn.execute(
            "UPDATE refresh_tokens SET revoked = 1 WHERE label = ?1 AND revoked = 0",
            params![clean],
        )?;
        self.invalidate_token_cache();
        Ok(n1 + n2)
    }

    pub fn revoke_token(&self, raw_token: &str) -> Result<usize, AuthError> {
        let token_hash = sha256_b64(raw_token);
        let conn = self.conn.lock().map_err(|_| AuthError::LockPoisoned)?;
        let n1 = conn.execute(
            "UPDATE tokens SET revoked = 1 WHERE token_hash = ?1 AND revoked = 0",
            params![token_hash],
        )?;
        let n2 = conn.execute(
            "UPDATE refresh_tokens SET revoked = 1 WHERE token_hash = ?1 AND revoked = 0",
            params![token_hash],
        )?;
        let changed = n1 + n2;
        if changed > 0 {
            self.invalidate_token_cache();
        }
        Ok(changed)
    }

    fn invalidate_token_cache(&self) {
        if let Ok(mut cache) = self.token_cache.write() {
            cache.clear();
        }
    }

    /// Fast read-only Bearer verification using a short-TTL in-memory cache (zero SQLite writes).
    pub fn verify_bearer(&self, raw_token: &str) -> Result<Option<CallerIdentity>, AuthError> {
        let token_hash = sha256_b64(raw_token);
        let now = unix_now();

        if let Ok(cache) = self.token_cache.read()
            && let Some(entry) = cache.get(&token_hash)
            && entry.cached_at.elapsed() < TOKEN_CACHE_TTL
        {
            if entry.expires_at.is_some_and(|exp| exp <= now) {
                return Ok(None);
            }
            return Ok(Some(entry.identity.clone()));
        }

        let conn = self.conn.lock().map_err(|_| AuthError::LockPoisoned)?;
        let row: Option<(String, String, Option<i64>, i64)> = conn
            .query_row(
                "SELECT label, kind, expires_at, revoked FROM tokens WHERE token_hash = ?1",
                params![token_hash],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;
        drop(conn);

        let Some((label, kind, expires_at, revoked)) = row else {
            return Ok(None);
        };
        if revoked != 0 || expires_at.is_some_and(|exp| exp <= now) {
            return Ok(None);
        }

        let identity = CallerIdentity {
            label,
            kind: TokenKind::from_db(&kind),
        };
        if let Ok(mut cache) = self.token_cache.write() {
            if cache.len() >= 256 {
                cache.clear();
            }
            cache.insert(
                token_hash,
                CachedToken {
                    identity: identity.clone(),
                    expires_at,
                    cached_at: Instant::now(),
                },
            );
        }
        Ok(Some(identity))
    }

    pub fn register_client_manual(
        &self,
        client_name: Option<&str>,
        redirect_uris: &[String],
    ) -> Result<RegisteredClient, AuthError> {
        self.insert_client(client_name, redirect_uris, true)
    }

    pub fn register_client_dcr(
        &self,
        client_name: Option<&str>,
        redirect_uris: &[String],
    ) -> Result<RegisteredClient, AuthError> {
        if !self.dcr_enabled {
            return Err(AuthError::DcrDisabled);
        }
        {
            let mut hits = self.dcr_hits.lock().map_err(|_| AuthError::LockPoisoned)?;
            let now_inst = Instant::now();
            while let Some(&front) = hits.front() {
                if now_inst.duration_since(front) > DCR_WINDOW {
                    hits.pop_front();
                } else {
                    break;
                }
            }
            if hits.len() >= MAX_DCR_PER_HOUR {
                return Err(AuthError::TooManyRegistrations);
            }
            hits.push_back(now_inst);
        }
        self.insert_client(client_name, redirect_uris, false)
    }

    fn insert_client(
        &self,
        client_name: Option<&str>,
        redirect_uris: &[String],
        approved: bool,
    ) -> Result<RegisteredClient, AuthError> {
        if redirect_uris.is_empty() || redirect_uris.len() > 10 {
            return Err(AuthError::InvalidClient(
                "redirect_uris must contain between 1 and 10 URIs".into(),
            ));
        }
        let mut validated = Vec::with_capacity(redirect_uris.len());
        for raw in redirect_uris {
            let trimmed = raw.trim();
            validate_generic_redirect_uri(trimmed).map_err(AuthError::InvalidClient)?;
            validated.push(trimmed.to_string());
        }
        let name = client_name
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("MCP Client")
            .chars()
            .take(80)
            .collect::<String>();
        let client_id = format!("cli_{}", random_hex(16));
        let uris_json = serde_json::to_string(&validated)
            .map_err(|e| AuthError::InvalidClient(e.to_string()))?;
        let now = unix_now();

        let conn = self.conn.lock().map_err(|_| AuthError::LockPoisoned)?;
        if !approved {
            // Prune stale unapproved clients, never touching approved ones.
            let _ = conn.execute(
                "DELETE FROM oauth_clients WHERE approved = 0 AND created_at < ?1",
                params![now - UNAPPROVED_CLIENT_TTL_SECS],
            );
            let pending_clients: i64 = conn.query_row(
                "SELECT COUNT(*) FROM oauth_clients WHERE approved = 0",
                [],
                |r| r.get(0),
            )?;
            if pending_clients >= MAX_UNAPPROVED_CLIENTS {
                return Err(AuthError::TooManyRegistrations);
            }
        }

        conn.execute(
            "INSERT INTO oauth_clients (client_id, client_name, redirect_uris, created_at, approved)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![client_id, name, uris_json, now, i64::from(approved)],
        )?;

        Ok(RegisteredClient {
            client_id,
            client_name: name,
            redirect_uris: validated,
            grant_types: vec!["authorization_code".into(), "refresh_token".into()],
            response_types: vec!["code".into()],
            token_endpoint_auth_method: "none".into(),
        })
    }

    fn lookup_client(&self, client_id: &str) -> Result<Option<(String, Vec<String>)>, AuthError> {
        let conn = self.conn.lock().map_err(|_| AuthError::LockPoisoned)?;
        let row: Option<(String, String)> = conn
            .query_row(
                "SELECT client_name, redirect_uris FROM oauth_clients WHERE client_id = ?1",
                params![client_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        match row {
            Some((name, json)) => {
                let uris: Vec<String> = serde_json::from_str(&json).unwrap_or_default();
                Ok(Some((name, uris)))
            }
            None => Ok(None),
        }
    }

    fn create_pending_auth(&self, pending: &PendingAuth) -> Result<String, AuthError> {
        let csrf = random_b64url(24);
        let csrf_hash = sha256_b64(&csrf);
        let now = unix_now();
        let expires = now + PENDING_AUTH_TTL_SECS;
        let conn = self.conn.lock().map_err(|_| AuthError::LockPoisoned)?;
        let _ = conn.execute(
            "DELETE FROM oauth_pending WHERE expires_at < ?1",
            params![now],
        );
        // Bound pending auth table against GET floods (evict oldest beyond cap).
        let _ = conn.execute(
            "DELETE FROM oauth_pending WHERE csrf_hash IN (
                SELECT csrf_hash FROM oauth_pending ORDER BY expires_at DESC LIMIT -1 OFFSET ?1
            )",
            params![MAX_PENDING_AUTHS - 1],
        );
        conn.execute(
            "INSERT INTO oauth_pending
             (csrf_hash, client_id, client_name, redirect_uri, code_challenge, state, scope, resource, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                csrf_hash,
                pending.client_id,
                pending.client_name,
                pending.redirect_uri,
                pending.code_challenge,
                pending.state,
                pending.scope,
                pending.resource,
                expires,
            ],
        )?;
        Ok(csrf)
    }

    fn take_pending_auth(&self, csrf: &str) -> Result<Option<PendingAuth>, AuthError> {
        let csrf_hash = sha256_b64(csrf);
        let now = unix_now();
        let mut conn = self.conn.lock().map_err(|_| AuthError::LockPoisoned)?;
        let tx = conn.transaction()?;
        let row: Option<PendingAuth> = tx
            .query_row(
                "SELECT client_id, client_name, redirect_uri, code_challenge, state, scope, resource, expires_at
                 FROM oauth_pending WHERE csrf_hash = ?1",
                params![csrf_hash],
                |r| {
                    Ok(PendingAuth {
                        client_id: r.get(0)?,
                        client_name: r.get(1)?,
                        redirect_uri: r.get(2)?,
                        code_challenge: r.get(3)?,
                        state: r.get(4)?,
                        scope: r.get(5)?,
                        resource: r.get(6)?,
                        expires_at: r.get(7)?,
                    })
                },
            )
            .optional()?;
        tx.execute(
            "DELETE FROM oauth_pending WHERE csrf_hash = ?1",
            params![csrf_hash],
        )?;
        tx.commit()?;
        Ok(row.filter(|p| p.expires_at > now))
    }

    fn issue_auth_code(&self, pending: &PendingAuth) -> Result<String, AuthError> {
        let code = random_b64url(32);
        let code_hash = sha256_b64(&code);
        let now = unix_now();
        let expires = now + AUTH_CODE_TTL_SECS;
        let conn = self.conn.lock().map_err(|_| AuthError::LockPoisoned)?;
        let _ = conn.execute(
            "DELETE FROM oauth_codes WHERE expires_at < ?1",
            params![now],
        );
        let _ = conn.execute(
            "UPDATE oauth_clients SET approved = 1 WHERE client_id = ?1",
            params![pending.client_id],
        );
        conn.execute(
            "INSERT INTO oauth_codes
             (code_hash, client_id, client_name, redirect_uri, code_challenge, scope, resource, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                code_hash,
                pending.client_id,
                pending.client_name,
                pending.redirect_uri,
                pending.code_challenge,
                pending.scope,
                pending.resource,
                expires,
            ],
        )?;
        Ok(code)
    }

    fn exchange_auth_code(
        &self,
        code: &str,
        client_id: &str,
        redirect_uri: &str,
        code_verifier: &str,
        resource: Option<&str>,
    ) -> Result<Result<TokenResponse, (&'static str, &'static str)>, AuthError> {
        if let Some(res) = resource
            && !self.is_valid_resource(res)
        {
            return Ok(Err((
                "invalid_target",
                "resource indicator does not match server",
            )));
        }

        let code_hash = sha256_b64(code);
        let now = unix_now();
        let mut conn = self.conn.lock().map_err(|_| AuthError::LockPoisoned)?;
        let tx = conn.transaction()?;

        #[allow(clippy::type_complexity)]
        let row: Option<(String, String, String, String, String, Option<String>, i64)> = tx
            .query_row(
                "SELECT client_id, client_name, redirect_uri, code_challenge, scope, resource, expires_at
                 FROM oauth_codes WHERE code_hash = ?1",
                params![code_hash],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                    ))
                },
            )
            .optional()?;

        tx.execute(
            "DELETE FROM oauth_codes WHERE code_hash = ?1",
            params![code_hash],
        )?;

        let Some((
            stored_client,
            client_name,
            stored_redirect,
            stored_challenge,
            scope,
            stored_resource,
            expires_at,
        )) = row
        else {
            tx.commit()?;
            return Ok(Err((
                "invalid_grant",
                "authorization code is invalid or used",
            )));
        };

        if expires_at <= now || stored_client != client_id || stored_redirect != redirect_uri {
            tx.commit()?;
            return Ok(Err((
                "invalid_grant",
                "authorization code expired or mismatched",
            )));
        }

        if let (Some(req_res), Some(code_res)) = (resource, stored_resource.as_deref())
            && normalize_resource(req_res) != normalize_resource(code_res)
        {
            tx.commit()?;
            return Ok(Err((
                "invalid_target",
                "resource mismatch with authorization request",
            )));
        }

        if !verify_pkce_s256(code_verifier, &stored_challenge) {
            tx.commit()?;
            return Ok(Err(("invalid_grant", "PKCE code_verifier mismatch")));
        }

        let response = issue_token_pair_tx(&tx, &stored_client, &client_name, &scope, now)?;
        let _ = prune_expired_rows(&tx, now);
        tx.commit()?;
        tracing::info!(client = %client_name, "oauth authorization_code exchanged");
        Ok(Ok(response))
    }

    fn exchange_refresh_token(
        &self,
        refresh_token: &str,
        client_id: Option<&str>,
    ) -> Result<Result<TokenResponse, (&'static str, &'static str)>, AuthError> {
        self.exchange_refresh_token_at(refresh_token, client_id, unix_now())
    }

    fn exchange_refresh_token_at(
        &self,
        refresh_token: &str,
        client_id: Option<&str>,
        now: i64,
    ) -> Result<Result<TokenResponse, (&'static str, &'static str)>, AuthError> {
        let refresh_hash = sha256_b64(refresh_token);
        let mut conn = self.conn.lock().map_err(|_| AuthError::LockPoisoned)?;
        let tx = conn.transaction()?;

        #[allow(clippy::type_complexity)]
        let row: Option<(String, String, String, i64, i64, Option<i64>, i64)> = tx
            .query_row(
                "SELECT client_id, label, scope, expires_at, used, used_at, revoked
                 FROM refresh_tokens WHERE token_hash = ?1",
                params![refresh_hash],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                    ))
                },
            )
            .optional()?;

        let Some((stored_client, label, scope, expires_at, used, used_at, revoked)) = row else {
            tx.commit()?;
            return Ok(Err(("invalid_grant", "unknown refresh token")));
        };

        if let Some(cid) = client_id
            && !cid.is_empty()
            && cid != stored_client
        {
            tx.commit()?;
            return Ok(Err(("invalid_grant", "client_id mismatch")));
        }

        if used != 0 {
            if used_at.is_some_and(|t| now.saturating_sub(t) <= REFRESH_REPLAY_GRACE_SECS) {
                tx.commit()?;
                tracing::info!(
                    client = %label,
                    "ignored concurrent refresh retry within grace window"
                );
                return Ok(Err(("invalid_grant", "refresh token already rotated")));
            }
            tx.execute(
                "UPDATE refresh_tokens SET revoked = 1 WHERE client_id = ?1",
                params![stored_client],
            )?;
            tx.execute(
                "UPDATE tokens SET revoked = 1 WHERE client_id = ?1",
                params![stored_client],
            )?;
            tx.commit()?;
            self.invalidate_token_cache();
            tracing::warn!(client = %label, "refresh token replay detected; revoked client token family");
            return Ok(Err(("invalid_grant", "refresh token replay detected")));
        }

        if revoked != 0 || expires_at <= now {
            tx.commit()?;
            return Ok(Err(("invalid_grant", "refresh token expired or revoked")));
        }

        tx.execute(
            "UPDATE refresh_tokens SET used = 1, used_at = ?2 WHERE token_hash = ?1",
            params![refresh_hash, now],
        )?;

        let response = issue_token_pair_tx(&tx, &stored_client, &label, &scope, now)?;
        let _ = prune_expired_rows(&tx, now);
        tx.commit()?;
        Ok(Ok(response))
    }

    fn is_valid_resource(&self, raw: &str) -> bool {
        oauth::is_valid_resource(&self.public_url, raw)
    }

    fn check_same_origin(&self, headers: &HeaderMap) -> bool {
        let sec_fetch = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok());
        if let Some(sfs) = sec_fetch
            && !matches!(sfs, "same-origin" | "none")
        {
            return false;
        }
        if let Some(origin) = headers.get(ORIGIN).and_then(|v| v.to_str().ok()) {
            let trimmed = origin.trim_end_matches('/');
            // Browsers/privacy extensions can send `Origin: null` on same-origin form POSTs
            // (cross-site requests are already blocked by Sec-Fetch-Site above plus the one-time CSRF token).
            if trimmed == "null" {
                return true;
            }
            if let Some(expected) = &self.public_origin {
                return trimmed.eq_ignore_ascii_case(expected);
            }
            return false;
        }
        true
    }

    fn is_rate_limited(&self) -> bool {
        let Ok(conn) = self.conn.lock() else {
            return true;
        };
        let cutoff = unix_now() - AUTH_FAILURE_WINDOW_SECS;
        let _ = conn.execute(
            "DELETE FROM auth_failures WHERE occurred_at < ?1",
            params![cutoff],
        );
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM auth_failures", [], |r| r.get(0))
            .unwrap_or(MAX_AUTH_FAILURES);
        count >= MAX_AUTH_FAILURES
    }

    fn record_failure(&self) {
        if let Ok(conn) = self.conn.lock() {
            let now = unix_now();
            let _ = conn.execute(
                "INSERT INTO auth_failures (occurred_at) VALUES (?1)",
                params![now],
            );
        }
    }

    fn clear_failures(&self) {
        if let Ok(conn) = self.conn.lock() {
            let _ = conn.execute("DELETE FROM auth_failures", []);
        }
    }
}

#[derive(Debug, Clone)]
struct PendingAuth {
    client_id: String,
    client_name: String,
    redirect_uri: String,
    code_challenge: String,
    state: Option<String>,
    scope: String,
    resource: Option<String>,
    expires_at: i64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct TokenResponse {
    pub access_token: String,
    pub token_type: String,
    pub expires_in: i64,
    pub refresh_token: String,
    pub scope: String,
}

#[derive(Debug, Serialize)]
struct OAuthErrorBody {
    error: &'static str,
    error_description: &'static str,
}

#[derive(Debug, Deserialize)]
pub struct RegisterRequest {
    pub client_name: Option<String>,
    pub redirect_uris: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct AuthorizeQuery {
    pub response_type: Option<String>,
    pub client_id: Option<String>,
    pub redirect_uri: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub state: Option<String>,
    pub scope: Option<String>,
    pub resource: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct AuthorizeForm {
    pub csrf_token: String,
    pub passphrase: Option<String>,
    pub decision: String,
}

#[derive(Debug, Deserialize)]
pub struct TokenForm {
    pub grant_type: String,
    pub code: Option<String>,
    pub redirect_uri: Option<String>,
    pub code_verifier: Option<String>,
    pub client_id: Option<String>,
    pub refresh_token: Option<String>,
    pub resource: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct RevokeForm {
    pub token: String,
}

/// Axum middleware enforcing Bearer token authentication for `/mcp` without blocking Tokio.
pub async fn require_bearer(
    State(auth): State<AuthStore>,
    mut req: Request,
    next: Next,
) -> Response {
    let bearer = req
        .headers()
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| parse_auth_scheme(v, "bearer"))
        .map(ToString::to_string);

    let Some(token) = bearer else {
        return unauthorized_response(auth.public_url());
    };

    let auth_clone = auth.clone();
    let verified = tokio::task::spawn_blocking(move || auth_clone.verify_bearer(&token))
        .await
        .ok()
        .and_then(Result::ok)
        .flatten();

    if let Some(identity) = verified {
        req.extensions_mut().insert(identity);
        next.run(req).await
    } else {
        tracing::warn!("rejected unauthorized MCP request");
        unauthorized_response(auth.public_url())
    }
}

fn unauthorized_response(public_url: &str) -> Response {
    let metadata_url = format!("{public_url}/.well-known/oauth-protected-resource/mcp");
    let header_val = format!("Bearer resource_metadata=\"{metadata_url}\"");
    let mut resp = (
        StatusCode::UNAUTHORIZED,
        Json(serde_json::json!({ "error": "unauthorized" })),
    )
        .into_response();
    if let Ok(hv) = HeaderValue::from_str(&header_val) {
        resp.headers_mut().insert(WWW_AUTHENTICATE, hv);
    }
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp.headers_mut().insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    resp
}

pub async fn domain_protected_resource_metadata(State(auth): State<AuthStore>) -> Response {
    protected_resource_response(&auth, "")
}

pub async fn protected_resource_metadata(State(auth): State<AuthStore>) -> Response {
    protected_resource_response(&auth, "/mcp")
}

fn protected_resource_response(auth: &AuthStore, resource_path: &str) -> Response {
    discovery_json(oauth::protected_resource_metadata(
        auth.public_url(),
        resource_path,
        &["brain"],
    ))
}

pub async fn authorization_server_metadata(State(auth): State<AuthStore>) -> Response {
    discovery_json(oauth::authorization_server_metadata(
        auth.public_url(),
        &["brain"],
        auth.dcr_enabled(),
        false,
    ))
}

pub async fn poppy_metadata(State(auth): State<AuthStore>) -> Response {
    discovery_json(oauth::poppy_metadata(
        "InitMe",
        auth.public_url(),
        &[(
            "brain",
            "Search, read, and update your personal Markdown memory",
            "reversible",
        )],
    ))
}

pub async fn mcp_server_card(State(auth): State<AuthStore>) -> Response {
    discovery_json(oauth::mcp_server_card(
        "InitMe",
        auth.public_url(),
        &["brain"],
    ))
}

pub async fn llms_txt(State(auth): State<AuthStore>) -> Response {
    let body = oauth::llms_txt("InitMe", auth.public_url(), &["brain"], false);
    let mut resp = (StatusCode::OK, body).into_response();
    resp.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    resp.headers_mut().insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    resp.headers_mut()
        .insert(ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
    resp
}

pub async fn oauth_register(
    State(auth): State<AuthStore>,
    req: Result<Json<RegisterRequest>, JsonRejection>,
) -> Response {
    let Json(req) = match req {
        Ok(parsed) => parsed,
        Err(err) => {
            tracing::warn!(reason = %err, "oauth DCR request body rejected");
            return json_with_nosniff(
                StatusCode::BAD_REQUEST,
                serde_json::json!({
                    "error": "invalid_client_metadata",
                    "error_description": "invalid JSON client registration payload",
                }),
            );
        }
    };

    let res = tokio::task::spawn_blocking(move || {
        auth.register_client_dcr(req.client_name.as_deref(), &req.redirect_uris)
    })
    .await;

    match res {
        Ok(Ok(client)) => {
            tracing::info!(client_id = %client.client_id, client = %client.client_name, "oauth client registered via DCR");
            json_with_nosniff(StatusCode::CREATED, client)
        }
        Ok(Err(AuthError::DcrDisabled)) => {
            tracing::warn!("rejected oauth DCR request: dynamic client registration is disabled");
            json_with_nosniff(
                StatusCode::FORBIDDEN,
                serde_json::json!({
                    "error": "access_denied",
                    "error_description": "dynamic client registration is disabled",
                }),
            )
        }
        Ok(Err(AuthError::TooManyRegistrations)) => {
            tracing::warn!("rejected oauth DCR request: rate/cap limit reached");
            let mut resp = json_with_nosniff(
                StatusCode::TOO_MANY_REQUESTS,
                serde_json::json!({
                    "error": "slow_down",
                    "error_description": "too many client registrations; try again later",
                }),
            );
            resp.headers_mut()
                .insert(RETRY_AFTER, HeaderValue::from_static("3600"));
            resp
        }
        Ok(Err(err)) => {
            tracing::warn!(reason = %err, "rejected oauth DCR request: invalid metadata");
            json_with_nosniff(
                StatusCode::BAD_REQUEST,
                serde_json::json!({
                    "error": "invalid_client_metadata",
                    "error_description": err.to_string(),
                }),
            )
        }
        Err(_) => json_with_nosniff(
            StatusCode::INTERNAL_SERVER_ERROR,
            serde_json::json!({ "error": "server_error" }),
        ),
    }
}

struct ValidatedAuthorizeQuery {
    client_id: String,
    redirect_uri: String,
    code_challenge: String,
    state: Option<String>,
    resource: Option<String>,
}

fn validate_authorize_query(
    auth: &AuthStore,
    q: AuthorizeQuery,
) -> Result<ValidatedAuthorizeQuery, &'static str> {
    if q.response_type.as_deref() != Some("code") {
        return Err("response_type must be 'code'");
    }
    if q.code_challenge_method.as_deref() != Some("S256") {
        return Err("code_challenge_method must be 'S256'");
    }
    let challenge = q
        .code_challenge
        .as_deref()
        .map(str::trim)
        .ok_or("missing code_challenge")?;
    if !is_valid_pkce_token(challenge) {
        return Err("invalid code_challenge format");
    }
    let client_id = q
        .client_id
        .as_deref()
        .map(str::trim)
        .ok_or("missing client_id")?;
    let redirect_uri = q
        .redirect_uri
        .as_deref()
        .map(str::trim)
        .ok_or("missing redirect_uri")?;
    if let Some(res) = q.resource.as_deref().filter(|s| !s.trim().is_empty())
        && !auth.is_valid_resource(res)
    {
        return Err("invalid resource parameter");
    }
    Ok(ValidatedAuthorizeQuery {
        client_id: client_id.to_string(),
        redirect_uri: redirect_uri.to_string(),
        code_challenge: challenge.to_string(),
        state: q.state,
        resource: q.resource.filter(|s| !s.trim().is_empty()),
    })
}

pub async fn oauth_authorize_get(
    State(auth): State<AuthStore>,
    Query(q): Query<AuthorizeQuery>,
) -> Response {
    let auth_check = auth.clone();
    let initialized = tokio::task::spawn_blocking(move || auth_check.is_owner_initialized())
        .await
        .ok()
        .and_then(Result::ok);

    match initialized {
        Some(true) => {}
        Some(false) => {
            return plain_error_html(
                StatusCode::SERVICE_UNAVAILABLE,
                "InitMe is not initialized yet. Run `initme init` on the server first.",
            );
        }
        None => {
            return plain_error_html(StatusCode::INTERNAL_SERVER_ERROR, "internal auth error");
        }
    }

    let valid = match validate_authorize_query(&auth, q) {
        Ok(valid) => valid,
        Err(msg) => return plain_error_html(StatusCode::BAD_REQUEST, msg),
    };

    let cid_owned = valid.client_id.clone();
    let auth_lookup = auth.clone();
    let client_row = tokio::task::spawn_blocking(move || auth_lookup.lookup_client(&cid_owned))
        .await
        .ok()
        .and_then(Result::ok)
        .flatten();

    // Never redirect on invalid client_id or redirect_uri (prevents open redirects).
    let Some((client_name, allowed_uris)) = client_row else {
        return plain_error_html(StatusCode::BAD_REQUEST, "unknown client_id");
    };
    if !allowed_uris
        .iter()
        .any(|u| oauth::redirect_uri_matches_registered(u, &valid.redirect_uri))
    {
        return plain_error_html(StatusCode::BAD_REQUEST, "unregistered redirect_uri");
    }

    if let Some(st) = valid.state.as_deref()
        && st.chars().count() > MAX_STATE_LEN
    {
        tracing::warn!(
            client_id = %valid.client_id,
            state_len = st.len(),
            "rejected oauth authorize: state exceeds max length"
        );
        return plain_error_html(StatusCode::BAD_REQUEST, "state parameter too long");
    }

    let state_len = valid.state.as_deref().map_or(0, str::len);
    let pending = PendingAuth {
        client_id: valid.client_id.clone(),
        client_name: client_name.clone(),
        redirect_uri: valid.redirect_uri.clone(),
        code_challenge: valid.code_challenge,
        state: valid.state,
        scope: "brain".to_string(),
        resource: valid.resource,
        expires_at: unix_now() + PENDING_AUTH_TTL_SECS,
    };

    let auth_save = auth.clone();
    let pending_clone = pending.clone();
    let csrf = tokio::task::spawn_blocking(move || auth_save.create_pending_auth(&pending_clone))
        .await
        .ok()
        .and_then(Result::ok);

    let Some(csrf) = csrf else {
        return plain_error_html(
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to create session",
        );
    };

    tracing::info!(
        client_id = %valid.client_id,
        client = %client_name,
        state_len,
        "oauth authorize page served"
    );
    render_consent_page(
        &client_name,
        &valid.redirect_uri,
        &csrf,
        auth.is_read_only(),
        None,
    )
}

pub async fn oauth_authorize_post(
    State(auth): State<AuthStore>,
    headers: HeaderMap,
    Form(form): Form<AuthorizeForm>,
) -> Response {
    if !auth.check_same_origin(&headers) {
        let origin = headers
            .get(ORIGIN)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("<missing>");
        let sec_fetch = headers
            .get("sec-fetch-site")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("<missing>");
        tracing::warn!(
            origin,
            sec_fetch,
            "blocked cross-origin POST /oauth/authorize"
        );
        return plain_error_html(StatusCode::FORBIDDEN, "cross-origin request blocked");
    }

    let auth_rl = auth.clone();
    let rate_limited = tokio::task::spawn_blocking(move || auth_rl.is_rate_limited())
        .await
        .unwrap_or(true);
    if rate_limited {
        return rate_limited_html();
    }

    let auth_take = auth.clone();
    let csrf_owned = form.csrf_token.clone();
    let pending = tokio::task::spawn_blocking(move || auth_take.take_pending_auth(&csrf_owned))
        .await
        .ok()
        .and_then(Result::ok)
        .flatten();

    let Some(pending) = pending else {
        return plain_error_html(
            StatusCode::BAD_REQUEST,
            "Authorization session expired or invalid. Restart the connection from your AI app.",
        );
    };

    if form.decision != "approve" {
        tracing::info!(client = %pending.client_name, "oauth authorization denied by owner");
        return redirect_with_params(
            &pending.redirect_uri,
            &[("error", "access_denied"), ("iss", auth.public_url())],
            pending.state.as_deref(),
        );
    }

    let passphrase = form.passphrase.unwrap_or_default();
    let Some(verified) = verify_owner_passphrase(&auth, passphrase).await else {
        return plain_error_html(StatusCode::SERVICE_UNAVAILABLE, "owner passphrase missing");
    };

    if !verified {
        tracing::warn!(client = %pending.client_name, "failed owner passphrase on oauth authorize");
        let auth_fail = auth.clone();
        let pending_retry = pending.clone();
        let retry_state = tokio::task::spawn_blocking(move || {
            auth_fail.record_failure();
            if auth_fail.is_rate_limited() {
                return Ok(None);
            }
            auth_fail.create_pending_auth(&pending_retry).map(Some)
        })
        .await;

        return match retry_state {
            Ok(Ok(Some(fresh_csrf))) => render_consent_page(
                &pending.client_name,
                &pending.redirect_uri,
                &fresh_csrf,
                auth.is_read_only(),
                Some("Invalid passphrase."),
            ),
            Ok(Ok(None)) => rate_limited_html(),
            _ => plain_error_html(StatusCode::INTERNAL_SERVER_ERROR, "session error"),
        };
    }

    let auth_issue = auth.clone();
    let pending_issue = pending.clone();
    let issued = tokio::task::spawn_blocking(move || {
        auth_issue.clear_failures();
        auth_issue.issue_auth_code(&pending_issue)
    })
    .await
    .ok()
    .and_then(Result::ok);

    let Some(code) = issued else {
        return plain_error_html(StatusCode::INTERNAL_SERVER_ERROR, "failed to issue code");
    };

    tracing::info!(client = %pending.client_name, "oauth authorization approved by owner");
    redirect_with_params(
        &pending.redirect_uri,
        &[("code", &code), ("iss", auth.public_url())],
        pending.state.as_deref(),
    )
}

pub async fn oauth_token(
    State(auth): State<AuthStore>,
    headers: HeaderMap,
    form_result: Result<Form<TokenForm>, FormRejection>,
) -> Response {
    let Form(form) = match form_result {
        Ok(parsed) => parsed,
        Err(err) => {
            let content_type = headers
                .get(CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("<missing>");
            tracing::warn!(
                reason = %err,
                content_type,
                "oauth token form parse failed"
            );
            return oauth_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "invalid token request body",
            );
        }
    };

    let basic_client_id = extract_basic_client_id(&headers);
    let client_id = form
        .client_id
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .or(basic_client_id);

    let grant_type_log = form.grant_type.clone();
    let has_client_id = client_id.is_some();
    let has_code = form.code.is_some();
    let has_redirect_uri = form.redirect_uri.is_some();
    let has_code_verifier = form.code_verifier.is_some();
    let has_resource = form
        .resource
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());

    let res = tokio::task::spawn_blocking(move || match form.grant_type.as_str() {
        "authorization_code" => {
            let (Some(code), Some(cid), Some(redirect_uri), Some(code_verifier)) = (
                form.code.as_deref(),
                client_id.as_deref(),
                form.redirect_uri.as_deref(),
                form.code_verifier.as_deref(),
            ) else {
                return Ok(Err((
                    "invalid_request",
                    "missing required authorization_code parameters",
                )));
            };
            auth.exchange_auth_code(
                code,
                cid,
                redirect_uri,
                code_verifier,
                form.resource.as_deref().filter(|s| !s.trim().is_empty()),
            )
        }
        "refresh_token" => {
            let Some(rt) = form.refresh_token.as_deref() else {
                return Ok(Err(("invalid_request", "missing refresh_token")));
            };
            auth.exchange_refresh_token(rt, client_id.as_deref())
        }
        _ => Ok(Err((
            "unsupported_grant_type",
            "grant_type must be authorization_code or refresh_token",
        ))),
    })
    .await;

    match res {
        Ok(Ok(Ok(tokens))) => {
            let mut resp = json_with_nosniff(StatusCode::OK, tokens);
            resp.headers_mut()
                .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
            resp.headers_mut()
                .insert(PRAGMA, HeaderValue::from_static("no-cache"));
            resp
        }
        Ok(Ok(Err((code, desc)))) => {
            tracing::warn!(
                grant_type = %grant_type_log,
                error = code,
                description = desc,
                has_client_id,
                has_code,
                has_redirect_uri,
                has_code_verifier,
                has_resource,
                "oauth token request rejected"
            );
            oauth_error_response(StatusCode::BAD_REQUEST, code, desc)
        }
        _ => oauth_error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            "internal token error",
        ),
    }
}

pub async fn oauth_revoke(
    State(auth): State<AuthStore>,
    form_result: Result<Form<RevokeForm>, FormRejection>,
) -> Response {
    let Form(form) = match form_result {
        Ok(parsed) => parsed,
        Err(err) => {
            tracing::warn!(reason = %err, "oauth revoke form parse failed");
            return oauth_error_response(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                "invalid revocation request body",
            );
        }
    };
    let token = form.token.trim().to_string();
    if token.is_empty() {
        return oauth_error_response(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "missing token parameter",
        );
    }
    match tokio::task::spawn_blocking(move || auth.revoke_token(&token)).await {
        Ok(Ok(_)) => {
            let mut resp = StatusCode::OK.into_response();
            resp.headers_mut()
                .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
            resp
        }
        Ok(Err(err)) => {
            tracing::warn!(reason = %err, "oauth token revocation failed");
            oauth_error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "server_error",
                "token revocation failed",
            )
        }
        Err(err) => {
            tracing::warn!(reason = %err, "oauth token revocation task panicked");
            oauth_error_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "server_error",
                "token revocation failed",
            )
        }
    }
}

async fn verify_owner_passphrase(auth: &AuthStore, passphrase: String) -> Option<bool> {
    let auth_hash = auth.clone();
    let stored_hash = tokio::task::spawn_blocking(move || auth_hash.owner_hash())
        .await
        .ok()
        .and_then(Result::ok)
        .flatten()?;
    let ok = tokio::task::spawn_blocking(move || {
        PasswordHash::new(&stored_hash).is_ok_and(|parsed| {
            Argon2::default()
                .verify_password(passphrase.as_bytes(), &parsed)
                .is_ok()
        })
    })
    .await
    .unwrap_or(false);
    Some(ok)
}

fn rate_limited_html() -> Response {
    let mut resp = plain_error_html(
        StatusCode::TOO_MANY_REQUESTS,
        "Too many failed attempts. Wait 15 minutes and try again.",
    );
    resp.headers_mut()
        .insert(RETRY_AFTER, HeaderValue::from_static("900"));
    resp
}

fn json_with_nosniff<T: Serialize>(status: StatusCode, body: T) -> Response {
    let mut resp = (status, Json(body)).into_response();
    resp.headers_mut().insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    resp
}

fn discovery_json<T: Serialize>(body: T) -> Response {
    let mut resp = json_with_nosniff(StatusCode::OK, body);
    resp.headers_mut()
        .insert(ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
    resp
}

fn oauth_error_response(
    status: StatusCode,
    error: &'static str,
    error_description: &'static str,
) -> Response {
    let mut resp = json_with_nosniff(
        status,
        OAuthErrorBody {
            error,
            error_description,
        },
    );
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

fn issue_token_pair_tx(
    tx: &rusqlite::Transaction<'_>,
    client_id: &str,
    label: &str,
    scope: &str,
    now: i64,
) -> Result<TokenResponse, rusqlite::Error> {
    let access_token = format!("inm_oa_{}", random_b64url(32));
    let refresh_token = format!("inm_rt_{}", random_b64url(32));
    let access_hash = sha256_b64(&access_token);
    let refresh_hash = sha256_b64(&refresh_token);

    tx.execute(
        "INSERT INTO tokens (token_hash, kind, label, client_id, scope, created_at, expires_at, revoked)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0)",
        params![
            access_hash,
            TokenKind::OAuth.as_str(),
            label,
            client_id,
            scope,
            now,
            now + ACCESS_TOKEN_TTL_SECS,
        ],
    )?;

    tx.execute(
        "INSERT INTO refresh_tokens (token_hash, client_id, label, scope, created_at, expires_at, used, revoked)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, 0)",
        params![
            refresh_hash,
            client_id,
            label,
            scope,
            now,
            now + REFRESH_TOKEN_TTL_SECS,
        ],
    )?;

    Ok(TokenResponse {
        access_token,
        token_type: "Bearer".into(),
        expires_in: ACCESS_TOKEN_TTL_SECS,
        refresh_token,
        scope: scope.to_string(),
    })
}

fn render_consent_page(
    client_name: &str,
    redirect_uri: &str,
    csrf: &str,
    read_only: bool,
    error: Option<&str>,
) -> Response {
    let host = Url::parse(redirect_uri)
        .ok()
        .and_then(|u| u.host_str().map(ToString::to_string))
        .unwrap_or_else(|| redirect_uri.to_string());

    let access_desc = if read_only {
        "read-only access"
    } else {
        "read and write access"
    };

    let err_html = error.map_or_else(String::new, |msg| {
        format!("<p class=\"err\">{}</p>", html_escape(msg))
    });

    let body = format!(
        "<!doctype html>
<html lang=\"en\">
<head>
<meta charset=\"utf-8\">
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">
<title>Authorize InitMe</title>
<style>
  body {{ font-family: system-ui, sans-serif; background: #0d1117; color: #e6edf3; display: grid; place-items: center; min-height: 100vh; margin: 0; padding: 1rem; }}
  main {{ background: #161b22; border: 1px solid #30363d; border-radius: 12px; padding: 1.75rem; max-width: 400px; width: 100%; }}
  h1 {{ margin: 0 0 .5rem; font-size: 1.25rem; }}
  p {{ color: #8b949e; font-size: .95rem; line-height: 1.45; }}
  code {{ color: #e6edf3; background: #21262d; padding: 2px 6px; border-radius: 6px; }}
  .err {{ color: #ff7b72; font-weight: 600; }}
  input[type=password] {{ width: 100%; box-sizing: border-box; padding: .7rem; border-radius: 8px; border: 1px solid #30363d; background: #0d1117; color: #e6edf3; font-size: 1rem; margin: .75rem 0 1rem; }}
  .row {{ display: flex; flex-direction: row-reverse; gap: .6rem; }}
  button {{ flex: 1; padding: .7rem; border-radius: 8px; border: 0; font-weight: 600; font-size: .95rem; cursor: pointer; }}
  .ok {{ background: #238636; color: #fff; }}
  .no {{ background: #21262d; color: #c9d1d9; }}
</style>
</head>
<body>
<main>
  <h1>Authorize InitMe</h1>
  <p><strong>{}</strong> (<code>{}</code>) wants {access_desc} to your personal Markdown brain.</p>
  {err_html}
  <form method=\"post\" action=\"/oauth/authorize\">
    <input type=\"hidden\" name=\"csrf_token\" value=\"{}\">
    <input type=\"password\" name=\"passphrase\" placeholder=\"Owner passphrase\" autocomplete=\"current-password\" autofocus>
    <div class=\"row\">
      <button class=\"ok\" type=\"submit\" name=\"decision\" value=\"approve\">Approve</button>
      <button class=\"no\" type=\"submit\" name=\"decision\" value=\"deny\">Deny</button>
    </div>
  </form>
</main>
</body>
</html>",
        html_escape(client_name),
        html_escape(&host),
        html_escape(csrf),
    );

    let status = if error.is_some() {
        StatusCode::UNAUTHORIZED
    } else {
        StatusCode::OK
    };
    html_security_headers((status, Html(body)).into_response())
}

fn plain_error_html(status: StatusCode, msg: &str) -> Response {
    let body = format!(
        "<!doctype html><html><body style=\"font-family:system-ui;padding:2rem\"><h2>Error</h2><p>{}</p></body></html>",
        html_escape(msg)
    );
    html_security_headers((status, Html(body)).into_response())
}

fn html_security_headers(mut resp: Response) -> Response {
    let headers = resp.headers_mut();
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert("x-frame-options", HeaderValue::from_static("DENY"));
    headers.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    headers.insert("referrer-policy", HeaderValue::from_static("same-origin"));
    headers.insert(
        "content-security-policy",
        HeaderValue::from_static(
            "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'",
        ),
    );
    resp
}

fn redirect_with_params(
    redirect_uri: &str,
    extra: &[(&str, &str)],
    state: Option<&str>,
) -> Response {
    let Ok(mut url) = Url::parse(redirect_uri) else {
        return plain_error_html(StatusCode::BAD_REQUEST, "invalid redirect_uri");
    };
    {
        let mut pairs = url.query_pairs_mut();
        for &(k, v) in extra {
            pairs.append_pair(k, v);
        }
        if let Some(st) = state {
            pairs.append_pair("state", st);
        }
    }
    let mut resp = StatusCode::SEE_OTHER.into_response();
    if let Ok(hv) = HeaderValue::from_str(url.as_str()) {
        resp.headers_mut().insert(LOCATION, hv);
    }
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

fn parse_auth_scheme<'a>(header: &'a str, expected_scheme: &str) -> Option<&'a str> {
    let (scheme, rest) = header.trim().split_once(char::is_whitespace)?;
    if !scheme.eq_ignore_ascii_case(expected_scheme) {
        return None;
    }
    let token = rest.trim();
    if token.is_empty() { None } else { Some(token) }
}

fn extract_basic_client_id(headers: &HeaderMap) -> Option<String> {
    let raw = parse_auth_scheme(headers.get(AUTHORIZATION)?.to_str().ok()?, "basic")?;
    let decoded = B64_STANDARD.decode(raw).ok()?;
    let text = String::from_utf8(decoded).ok()?;
    let (user, _) = text.split_once(':')?;
    let trimmed = user.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

pub fn validate_public_url(raw: &str) -> Result<String, AuthError> {
    let trimmed = raw.trim();
    let url = Url::parse(trimmed).map_err(|_| {
        AuthError::InvalidPublicUrl(format!(
            "'{trimmed}' must be an https:// URL (or http://localhost for local testing)"
        ))
    })?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(AuthError::InvalidPublicUrl(
            "must not contain embedded credentials".into(),
        ));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(AuthError::InvalidPublicUrl(
            "must not contain a query string or fragment".into(),
        ));
    }
    let Some(host) = url.host_str().filter(|h| !h.is_empty()) else {
        return Err(AuthError::InvalidPublicUrl("missing host".into()));
    };
    match url.scheme() {
        "https" => {}
        "http" if matches!(host, "localhost" | "127.0.0.1" | "[::1]" | "::1") => {}
        "http" => {
            return Err(AuthError::InvalidPublicUrl(
                "http:// is allowed only for loopback hosts; use https:// in production".into(),
            ));
        }
        other => {
            return Err(AuthError::InvalidPublicUrl(format!(
                "unsupported scheme '{other}'; use https://"
            )));
        }
    }
    Ok(trimmed.trim_end_matches('/').to_string())
}

fn extract_origin(raw_url: &str) -> Option<String> {
    let url = Url::parse(raw_url).ok()?;
    let host = url.host_str()?;
    match url.port() {
        Some(port) => Some(format!("{}://{host}:{port}", url.scheme())),
        None => Some(format!("{}://{host}", url.scheme())),
    }
}

fn init_schema(conn: &Connection) -> Result<(), rusqlite::Error> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS owner (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            password_hash TEXT NOT NULL,
            updated_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS oauth_clients (
            client_id TEXT PRIMARY KEY,
            client_name TEXT NOT NULL,
            redirect_uris TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            approved INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS oauth_pending (
            csrf_hash TEXT PRIMARY KEY,
            client_id TEXT NOT NULL,
            client_name TEXT NOT NULL,
            redirect_uri TEXT NOT NULL,
            code_challenge TEXT NOT NULL,
            state TEXT,
            scope TEXT NOT NULL,
            resource TEXT,
            expires_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS oauth_codes (
            code_hash TEXT PRIMARY KEY,
            client_id TEXT NOT NULL,
            client_name TEXT NOT NULL,
            redirect_uri TEXT NOT NULL,
            code_challenge TEXT NOT NULL,
            scope TEXT NOT NULL,
            resource TEXT,
            expires_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS tokens (
            token_hash TEXT PRIMARY KEY,
            kind TEXT NOT NULL,
            label TEXT NOT NULL,
            client_id TEXT,
            scope TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            expires_at INTEGER,
            revoked INTEGER NOT NULL DEFAULT 0
        );
        CREATE INDEX IF NOT EXISTS idx_tokens_label ON tokens(label);

        CREATE TABLE IF NOT EXISTS refresh_tokens (
            token_hash TEXT PRIMARY KEY,
            client_id TEXT NOT NULL,
            label TEXT NOT NULL,
            scope TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            expires_at INTEGER NOT NULL,
            used INTEGER NOT NULL DEFAULT 0,
            used_at INTEGER,
            revoked INTEGER NOT NULL DEFAULT 0
        );
        CREATE INDEX IF NOT EXISTS idx_refresh_client ON refresh_tokens(client_id);

        CREATE TABLE IF NOT EXISTS auth_failures (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            occurred_at INTEGER NOT NULL
        );",
    )?;

    // Backfill columns when upgrading from an earlier braind.db.
    if !table_has_column(conn, "oauth_clients", "approved")? {
        conn.execute(
            "ALTER TABLE oauth_clients ADD COLUMN approved INTEGER NOT NULL DEFAULT 1",
            [],
        )?;
    }
    if !table_has_column(conn, "refresh_tokens", "used_at")? {
        conn.execute("ALTER TABLE refresh_tokens ADD COLUMN used_at INTEGER", [])?;
    }
    Ok(())
}

fn table_has_column(conn: &Connection, table: &str, column: &str) -> Result<bool, rusqlite::Error> {
    let sql = format!("PRAGMA table_info({table})");
    let has = conn
        .prepare(&sql)?
        .query_map([], |row| row.get::<_, String>(1))?
        .flatten()
        .any(|col| col == column);
    Ok(has)
}

fn prune_expired_rows(conn: &Connection, now: i64) -> Result<(), rusqlite::Error> {
    conn.execute(
        "DELETE FROM oauth_pending WHERE expires_at < ?1",
        params![now],
    )?;
    conn.execute(
        "DELETE FROM oauth_codes WHERE expires_at < ?1",
        params![now],
    )?;
    conn.execute(
        "DELETE FROM tokens WHERE expires_at IS NOT NULL AND expires_at < ?1",
        params![now - 86_400],
    )?;
    conn.execute(
        "DELETE FROM refresh_tokens WHERE expires_at < ?1",
        params![now - 86_400],
    )?;
    conn.execute(
        "DELETE FROM auth_failures WHERE occurred_at < ?1",
        params![now - AUTH_FAILURE_WINDOW_SECS],
    )?;
    Ok(())
}

fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

fn random_b64url(len: usize) -> String {
    let mut buf = vec![0_u8; len];
    rand::rng().fill_bytes(&mut buf);
    URL_SAFE_NO_PAD.encode(buf)
}

fn random_hex(len: usize) -> String {
    let mut buf = vec![0_u8; len];
    rand::rng().fill_bytes(&mut buf);
    hex::encode(buf)
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn static_token_cache_and_revocation() -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let store = AuthStore::open(&tmp.path().join("braind.db"), "https://brain.example.com")?;

        let tok = store.create_static_token("vps-1")?;
        assert!(tok.starts_with("inm_"));

        let id1 = store.verify_bearer(&tok)?.ok_or("expected valid token")?;
        assert_eq!(id1.label, "vps-1");
        assert_eq!(id1.kind, TokenKind::Static);

        // Second verify hits in-memory cache cleanly.
        let id2 = store.verify_bearer(&tok)?.ok_or("expected cached token")?;
        assert_eq!(id2.label, "vps-1");

        // Revocation invalidates cache immediately.
        assert_eq!(store.revoke_by_label("vps-1")?, 1);
        assert!(store.verify_bearer(&tok)?.is_none());
        Ok(())
    }

    #[test]
    fn persisted_lockout_survives_reopen() -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let db = tmp.path().join("braind.db");
        {
            let store = AuthStore::open(&db, "https://brain.example.com")?;
            for _ in 0..MAX_AUTH_FAILURES {
                store.record_failure();
            }
            assert!(store.is_rate_limited());
        }
        let reopened = AuthStore::open(&db, "https://brain.example.com")?;
        assert!(reopened.is_rate_limited());
        Ok(())
    }

    #[test]
    fn dcr_rate_limit_and_disable_switch() -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let db = tmp.path().join("braind.db");
        let disabled = AuthStore::open_with_options(&db, "https://brain.example.com", false)?;
        assert!(matches!(
            disabled.register_client_dcr(Some("Grok"), &["https://grok.com/cb".into()]),
            Err(AuthError::DcrDisabled)
        ));
        // Manual registration still works even with DCR disabled.
        let manual =
            disabled.register_client_manual(Some("Grok"), &["https://grok.com/cb".into()])?;
        assert!(manual.client_id.starts_with("cli_"));

        let enabled = AuthStore::open_with_options(&db, "https://brain.example.com", true)?;
        for i in 0..MAX_DCR_PER_HOUR {
            enabled.register_client_dcr(Some(&format!("C{i}")), &["https://grok.com/cb".into()])?;
        }
        assert!(matches!(
            enabled.register_client_dcr(Some("Spam"), &["https://grok.com/cb".into()]),
            Err(AuthError::TooManyRegistrations)
        ));
        Ok(())
    }

    #[test]
    fn pkce_s256_validation() {
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = sha256_b64(verifier);
        assert!(verify_pkce_s256(verifier, &challenge));
        assert!(!verify_pkce_s256(
            "wrong-verifier-that-is-still-43-chars-long-abc",
            &challenge
        ));
        assert!(!verify_pkce_s256("short", &challenge));
    }

    #[test]
    fn redirect_uri_policy_blocks_unsafe_schemes() {
        assert!(
            validate_generic_redirect_uri("https://grok.com/connectors-oauth-exchange-code/")
                .is_ok()
        );
        assert!(validate_generic_redirect_uri("http://localhost:3000/callback").is_ok());
        assert!(validate_generic_redirect_uri("http://evil.com/callback").is_err());
        assert!(validate_generic_redirect_uri("javascript:alert(1)").is_err());
        assert!(validate_generic_redirect_uri("https://grok.com/cb#frag").is_err());
    }

    #[test]
    fn public_url_validation_rejects_bad_urls() {
        assert_eq!(
            validate_public_url("https://brain.example.com/").ok(),
            Some("https://brain.example.com".to_string())
        );
        assert_eq!(
            validate_public_url("http://127.0.0.1:8080/").ok(),
            Some("http://127.0.0.1:8080".to_string())
        );
        assert!(validate_public_url("brain.example.com").is_err());
        assert!(validate_public_url("http://brain.example.com").is_err());
        assert!(validate_public_url("https://brain.example.com?x=1").is_err());
        assert!(validate_public_url("https://user:pass@brain.example.com").is_err());
    }

    #[test]
    fn auth_scheme_parsing_is_case_insensitive() {
        assert_eq!(parse_auth_scheme("Bearer abc123", "bearer"), Some("abc123"));
        assert_eq!(
            parse_auth_scheme("BEARER   abc123", "bearer"),
            Some("abc123")
        );
        assert_eq!(
            parse_auth_scheme("basic dGVzdDp4", "basic"),
            Some("dGVzdDp4")
        );
        assert_eq!(parse_auth_scheme("Bearer   ", "bearer"), None);
        assert_eq!(parse_auth_scheme("Basic dGVzdA==", "bearer"), None);
    }

    #[test]
    fn token_info_distinguishes_active_expired_revoked() {
        let now = unix_now();
        let active = TokenInfo {
            label: "a".into(),
            kind: "static".into(),
            created_at: now,
            expires_at: None,
            revoked: false,
        };
        assert_eq!(active.status(), "active");
        assert!(active.is_active());

        let expired = TokenInfo {
            expires_at: Some(now - 60),
            ..active.clone()
        };
        assert_eq!(expired.status(), "expired");
        assert!(!expired.is_active());

        let revoked = TokenInfo {
            revoked: true,
            ..active
        };
        assert_eq!(revoked.status(), "revoked");
        assert!(!revoked.is_active());
    }

    #[tokio::test]
    async fn consent_page_puts_approve_first_for_enter_key()
    -> Result<(), Box<dyn std::error::Error>> {
        let resp = render_consent_page("Claude", "https://claude.ai/cb", "csrf123", false, None);
        let bytes = axum::body::to_bytes(resp.into_body(), 32 * 1024).await?;
        let html = String::from_utf8(bytes.to_vec())?;
        let approve_pos = html
            .find("value=\"approve\"")
            .ok_or("missing approve button")?;
        let deny_pos = html.find("value=\"deny\"").ok_or("missing deny button")?;
        assert!(
            approve_pos < deny_pos,
            "approve must precede deny in DOM order so pressing Enter approves"
        );
        assert!(html.contains("read and write access"));

        let ro_resp = render_consent_page("Claude", "https://claude.ai/cb", "csrf123", true, None);
        let ro_bytes = axum::body::to_bytes(ro_resp.into_body(), 32 * 1024).await?;
        let ro_html = String::from_utf8(ro_bytes.to_vec())?;
        assert!(ro_html.contains("read-only access"));
        Ok(())
    }

    #[test]
    fn refresh_grace_window_and_post_grace_replay_revocation()
    -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let store = AuthStore::open(&tmp.path().join("braind.db"), "https://brain.example.com")?;
        let client =
            store.register_client_manual(Some("Claude"), &["https://claude.ai/cb".into()])?;

        let now = unix_now();
        let pending = PendingAuth {
            client_id: client.client_id.clone(),
            client_name: client.client_name.clone(),
            redirect_uri: "https://claude.ai/cb".into(),
            code_challenge: sha256_b64("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            state: None,
            scope: "brain".into(),
            resource: None,
            expires_at: now + 300,
        };
        let code = store.issue_auth_code(&pending)?;
        let initial = store
            .exchange_auth_code(
                &code,
                &client.client_id,
                "https://claude.ai/cb",
                "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
                None,
            )?
            .map_err(|(e, d)| format!("{e}: {d}"))?;

        let rotated = store
            .exchange_refresh_token_at(&initial.refresh_token, Some(&client.client_id), now + 10)?
            .map_err(|(e, d)| format!("{e}: {d}"))?;
        assert!(store.verify_bearer(&rotated.access_token)?.is_some());

        // Concurrent duplicate retry within 15s grace window fails cleanly WITHOUT revoking access2.
        let retry = store.exchange_refresh_token_at(
            &initial.refresh_token,
            Some(&client.client_id),
            now + 10 + REFRESH_REPLAY_GRACE_SECS,
        )?;
        assert!(matches!(retry, Err(("invalid_grant", _))));
        assert!(store.verify_bearer(&rotated.access_token)?.is_some());

        // Replay after grace window revokes the entire client token family.
        let replay = store.exchange_refresh_token_at(
            &initial.refresh_token,
            Some(&client.client_id),
            now + 10 + REFRESH_REPLAY_GRACE_SECS + 1,
        )?;
        assert!(matches!(replay, Err(("invalid_grant", _))));
        assert!(store.verify_bearer(&rotated.access_token)?.is_none());
        Ok(())
    }

    #[test]
    fn oauth_client_list_and_revoke_lifecycle() -> Result<(), Box<dyn std::error::Error>> {
        let tmp = TempDir::new()?;
        let store = AuthStore::open(&tmp.path().join("braind.db"), "https://brain.example.com")?;
        let c = store.register_client_manual(Some("Grok"), &["https://grok.com/cb".into()])?;

        let clients = store.list_oauth_clients()?;
        assert_eq!(clients.len(), 1);
        assert_eq!(clients[0].client_id, c.client_id);
        assert!(clients[0].approved);

        assert!(store.revoke_oauth_client(&c.client_id)?);
        assert!(!store.revoke_oauth_client(&c.client_id)?);
        assert!(store.list_oauth_clients()?.is_empty());
        Ok(())
    }
}
