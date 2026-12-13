//! The dashboard as a Wyrtloom frontend plugin.
//!
//! [`Dashboard`] implements the core's [`Frontend`] contract: the host opens the
//! board and the call log and lends them to [`Dashboard::serve`]. This crate opens
//! only what belongs to the web layer itself, namely its users and sessions, its
//! session key and its audit file. It has no LLM provider; running a task means
//! asking the board for a run, which the host's worker picks up.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use anyhow::{bail, Context, Result};
use axum::http::{header, HeaderValue, Method};
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;
use tower::ServiceBuilder;
use tower_http::cors::{AllowOrigin, CorsLayer};
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::set_header::SetResponseHeaderLayer;
use tower_http::trace::TraceLayer;

use wyrtloom_clientauth_tofu::TofuClientAuth;
use wyrtloom_core::audit_anchor::PersistenceAuditAnchor;
use wyrtloom_core::client_auth::ClientAuthScheme;
use wyrtloom_core::frontend::{CoreHandles, Frontend, FrontendError};
use wyrtloom_core::persistence::PersistenceProvider;
use wyrtloom_core::security::{AnchorEnrollment, SecurityModule, SecurityPolicy};
use wyrtloom_core::settings::{Field, Kind};
use wyrtloom_core::users::UserDirectory;
use wyrtloom_store_sqlite::SqliteStore;
use wyrtloom_users::UserStore;

use crate::routes;
use crate::state::{random_bytes, AppState, Inner, RateLimiter, MAX_BODY_BYTES};

/// Id of the dashboard's audit-anchor record in the persistence store.
const AUDIT_ANCHOR_ID: &str = "dashboard-api";

/// The plugin's `[plugin.settings]`. A misspelt key is an error, not ignored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Settings {
    /// Address to listen on. Must be loopback unless `insecure_allow_remote_http`.
    pub bind: SocketAddr,
    /// SQLite file for users, enrolled clients and revoked sessions.
    pub store: String,
    /// 32-byte session and audit key. Generated with mode 0600 if missing.
    pub session_key_file: String,
    /// Tamper-evident audit log (JSONL).
    pub audit_file: String,
    /// Exact origins allowed cross-origin access. Empty allows none.
    pub cors_origins: Vec<String>,
    /// Allow a non-loopback `bind` over plain HTTP. Dangerous.
    pub insecure_allow_remote_http: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            bind: SocketAddr::from(([127, 0, 0, 1], 7878)),
            store: "store.db".into(),
            session_key_file: "session.key".into(),
            audit_file: "audit.jsonl".into(),
            cors_origins: vec![],
            insecure_allow_remote_http: false,
        }
    }
}

impl Settings {
    pub fn from_config(settings: &wyrtloom_config::Settings) -> Result<Self> {
        serde_json::to_value(settings)
            .and_then(serde_json::from_value)
            .context("invalid dashboard settings")
    }

    /// What can be set, for pages to show. None of it can be changed from a page: a
    /// mistake would lock out whoever made it.
    pub fn described() -> wyrtloom_core::settings::Settings {
        let d = Self::default();
        let field = |key, title, about, kind, default: serde_json::Value| Field::new(key, title, about, kind, default).fixed();
        wyrtloom_core::settings::Settings {
            title: "Dashboard",
            about: "This dashboard. A mistake here could lock you out, so change these in the config file.",
            fields: vec![
                field("bind", "Address", "Where it listens.", Kind::Text(100), d.bind.to_string().into()),
                field("store", "Users and browsers", "A file.", Kind::Text(1000), d.store.into()),
                field("session_key_file", "Session key", "A file.", Kind::Text(1000), d.session_key_file.into()),
                field("audit_file", "Audit log", "A file.", Kind::Text(1000), d.audit_file.into()),
                field("cors_origins", "Other pages that may use it", "Their exact origins.", Kind::List, d.cors_origins.into()),
                field("insecure_allow_remote_http", "Allow other computers without encryption", "Dangerous.", Kind::Flag, d.insecure_allow_remote_http.into()),
            ],
        }
    }

    /// The files this plugin creates and writes.
    pub fn files(&self) -> [&str; 3] {
        [&self.store, &self.session_key_file, &self.audit_file]
    }
}

/// The dashboard, opened and verified but not yet listening.
pub struct Dashboard {
    settings: Settings,
    store: Arc<dyn PersistenceProvider>,
    users: Arc<dyn UserDirectory>,
    clients: Arc<dyn ClientAuthScheme>,
    security: Arc<SecurityModule>,
}

impl Dashboard {
    /// Open the web layer's own state. Refuses a remote plain-HTTP address, and an
    /// audit log that is altered, truncated or not yet anchored.
    pub fn open(settings: Settings) -> Result<Self> {
        if !is_loopback(settings.bind.ip()) && !settings.insecure_allow_remote_http {
            bail!(
                "refusing to bind non-loopback address {} over plain HTTP. \
                 Put a TLS-terminating reverse proxy in front and keep this on loopback, \
                 or set insecure_allow_remote_http to override (NOT recommended).",
                settings.bind
            );
        }
        let store: Arc<dyn PersistenceProvider> =
            Arc::new(SqliteStore::open(&settings.store).context("opening persistence store")?);
        let security = open_audit(&settings, store.clone(), AnchorEnrollment::Strict)?;
        Ok(Self {
            users: Arc::new(UserStore::new(store.clone()).context("initialising user directory")?),
            clients: Arc::new(
                TofuClientAuth::new(store.clone()).context("initialising client auth")?,
            ),
            security: Arc::new(security),
            store,
            settings,
        })
    }

    async fn listen(&self, core: CoreHandles) -> Result<()> {
        let state = AppState {
            inner: Arc::new(Inner {
                store: self.store.clone(),
                users: self.users.clone(),
                clients: self.clients.clone(),
                board: core.board,
                workspace: core.workspace,
                skills: core.skills,
                skill_checks: core.skill_checks,
                skill_sources: core.skill_sources,
                recorder: core.recorder,
                providers: core.providers,
                settings: core.settings,
                calls: core.calls,
                security: self.security.clone(),
                // Cap concurrent argon2 verifications to the CPU count (min 1).
                auth_semaphore: Arc::new(Semaphore::new(num_cpus())),
                // 5-token burst, refilling 1 token/sec per IP for /login + /enroll.
                rate_limiter: Arc::new(RateLimiter::new(5.0, 1.0)),
                config_path: core.config_path,
                config_lock: Default::default(),
            }),
        };
        state
            .ensure_collections()
            .map_err(|e| anyhow::anyhow!("ensuring revocation collection: {e}"))?;

    // ── Build the typed, default-deny router (asserts gating at startup). ──
    let table = routes::route_table();
    let router = routes::build_router(state.clone(), table);

    // ── Exact-origin CORS (never Any/mirror). ──────────────────────────────
    let cors = build_cors(&self.settings.cors_origins)?;

    let app = router.layer(
        ServiceBuilder::new()
            .layer(TraceLayer::new_for_http())
            .layer(RequestBodyLimitLayer::new(MAX_BODY_BYTES))
            // Defence-in-depth security response headers on EVERY response. These
            // blunt the documented residual ("XSS could USE the non-extractable
            // key") and clickjacking, even though this crate ships no UI of its
            // own — any SPA/client served alongside it inherits the protection.
            // `overriding` so these win over anything a handler might set.
            .layer(SetResponseHeaderLayer::overriding(
                header::CONTENT_SECURITY_POLICY,
                HeaderValue::from_static(
                    "default-src 'self'; script-src 'self'; object-src 'none'; \
                     base-uri 'none'; frame-ancestors 'none'",
                ),
            ))
            .layer(SetResponseHeaderLayer::overriding(
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            ))
            .layer(SetResponseHeaderLayer::overriding(
                header::REFERRER_POLICY,
                HeaderValue::from_static("no-referrer"),
            ))
            .layer(cors),
    );

    let listener = tokio::net::TcpListener::bind(self.settings.bind)
        .await
        .with_context(|| format!("binding {}", self.settings.bind))?;
    eprintln!("[dashboard] listening on http://{}", listener.local_addr()?);
    axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
        .await
        .context("server error")
    }
}

impl Frontend for Dashboard {
    fn serve(&self, core: CoreHandles) -> std::result::Result<(), FrontendError> {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .context("starting the async runtime")
            .and_then(|runtime| runtime.block_on(self.listen(core)))
            .map_err(|e| FrontendError(format!("{e:#}")))
    }
}

/// Open the mandatory audit log, anchored in `store`, and verify both.
///
/// The anchor is a signed high-water mark kept in a different file from the log,
/// so a log whose newest entries were dropped is refused. `EnrollExisting` is for
/// adopting a log that predates anchoring, once.
pub fn open_audit(
    settings: &Settings,
    store: Arc<dyn PersistenceProvider>,
    enrollment: AnchorEnrollment,
) -> Result<SecurityModule> {
    let anchor = PersistenceAuditAnchor::new(store, AUDIT_ANCHOR_ID)
        .map_err(|e| anyhow::anyhow!("initialising audit anchor: {e}"))?;
    let key = load_or_create_key(&settings.session_key_file)?;
    // This module signs sessions and keeps the audit log. It approves no plugins,
    // so it is given no capabilities to grant.
    let security = SecurityModule::with_key(key, SecurityPolicy::deny_all())
        .with_audit_file(&settings.audit_file)
        .map_err(|e| anyhow::anyhow!("audit file is mandatory and could not be opened: {e}"))?
        .with_audit_anchor(Arc::new(anchor), enrollment)
        .map_err(|e| {
            anyhow::anyhow!(
                "audit anchor check failed, refusing to serve: {e}. If this audit file predates \
                 anchoring, run `wyrtloom-dashboard-api --audit-anchor-enroll` once."
            )
        })?;
    security.self_check().map_err(|e| anyhow::anyhow!("security self-check failed: {e}"))?;
    security
        .verify_chain()
        .and_then(|()| security.verify_anchor())
        .map_err(|e| anyhow::anyhow!("audit verification failed, refusing to serve: {e}"))?;
    Ok(security)
}

/// 127.0.0.0/8 or ::1 are treated as loopback.
fn is_loopback(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.octets()[0] == 127,
        IpAddr::V6(v6) => v6.is_loopback(),
    }
}

/// Build an exact-origin CORS layer. With no origins, cross-origin requests are
/// denied entirely. Credentials are enabled only alongside an explicit list —
/// never with a wildcard or request-mirroring origin.
fn build_cors(origins: &[String]) -> Result<CorsLayer> {
    let base = CorsLayer::new()
        .allow_methods([Method::GET, Method::POST, Method::PUT, Method::PATCH, Method::DELETE])
        .allow_headers([
            axum::http::header::AUTHORIZATION,
            axum::http::header::CONTENT_TYPE,
            "x-wyrtloom-client".parse().unwrap(),
            "x-wyrtloom-timestamp".parse().unwrap(),
            "x-wyrtloom-nonce".parse().unwrap(),
            "x-wyrtloom-signature".parse().unwrap(),
        ]);
    if origins.is_empty() {
        // No cross-origin access. (Same-origin SPAs still work.)
        return Ok(base.allow_origin(AllowOrigin::list([])));
    }
    let mut parsed = Vec::with_capacity(origins.len());
    for o in origins {
        let hv: HeaderValue = o
            .parse()
            .with_context(|| format!("invalid cors_origins entry '{o}'"))?;
        parsed.push(hv);
    }
    Ok(base
        .allow_origin(AllowOrigin::list(parsed))
        .allow_credentials(true))
}

/// Load a 32-byte key from `path`, or generate one and persist it with 0600
/// permissions if the file does not yet exist.
pub fn load_or_create_key(path: &str) -> Result<[u8; 32]> {
    use std::io::Write;
    match std::fs::read(path) {
        Ok(bytes) => {
            let key: [u8; 32] = bytes
                .as_slice()
                .try_into()
                .map_err(|_| anyhow::anyhow!("session key file must be exactly 32 bytes"))?;
            if key == [0u8; 32] {
                bail!("session key file is all-zero (invalid)");
            }
            Ok(key)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let key = random_bytes::<32>();
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts
                .open(path)
                .with_context(|| format!("creating session key file '{path}'"))?;
            f.write_all(&key)
                .with_context(|| format!("writing session key file '{path}'"))?;
            // Defensively re-apply 0600 in case of a permissive umask on create.
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
            }
            Ok(key)
        }
        Err(e) => Err(anyhow::Error::new(e).context("reading session key file")),
    }
}

/// Available parallelism, clamped to at least 1.
fn num_cpus() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .max(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_setting_is_described_with_its_default() {
        let described = Settings::described().filled(&Default::default(), |_| false);
        assert_eq!(serde_json::json!(described), serde_json::json!(Settings::default()));
    }
}
