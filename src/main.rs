//! Provisioning for the Wyrtloom dashboard: the first admin, client enrolment
//! keys, and one-time adoption of an existing audit log.
//!
//! This does not serve. The dashboard is a plugin of the `wyrtloom` host and runs
//! under `wyrtloom serve`. Stop the host before provisioning: the single-use key
//! guarantee and the audit chain both assume one writer.

use std::sync::Arc;

use anyhow::{Context, Result};
use clap::{ArgGroup, Parser};

use wyrtloom_clientauth_tofu::TofuClientAuth;
use wyrtloom_core::persistence::PersistenceProvider;
use wyrtloom_core::security::AnchorEnrollment;
use wyrtloom_core::users::{AuthError, NewUser, Role, UserDirectory};
use wyrtloom_dashboard_api::server::{open_audit, Settings};
use wyrtloom_store_sqlite::SqliteStore;
use wyrtloom_users::UserStore;

#[derive(Parser, Debug)]
#[command(
    name = "wyrtloom-dashboard-api",
    version,
    about = "Provision the Wyrtloom dashboard (it is served by `wyrtloom serve`)",
    group(ArgGroup::new("action").required(true))
)]
struct Cli {
    /// The dashboard's SQLite store (users, clients, revocations).
    #[arg(long, default_value = "store.db")]
    store: String,

    /// The dashboard's 32-byte key file. Used by --audit-anchor-enroll.
    #[arg(long, default_value = "session.key")]
    session_key_file: String,

    /// The dashboard's audit log. Used by --audit-anchor-enroll.
    #[arg(long, default_value = "audit.jsonl")]
    audit_file: String,

    /// Print a single-use enrollment key, for one client's POST /api/enroll.
    #[arg(long, group = "action")]
    issue_bootstrap_key: bool,

    /// Create an admin with this username. Asks for the password, or takes it from
    /// $WYRTLOOM_ADMIN_PASSWORD if that is set.
    #[arg(long, group = "action", value_name = "USERNAME")]
    create_admin: Option<String>,

    /// Give an existing user a new password, read in the same way.
    #[arg(long, group = "action", value_name = "USERNAME")]
    set_password: Option<String>,

    /// Accept an existing audit log that has no anchor yet, and anchor it as it
    /// stands. Use once, and only for a log you trust: a missing anchor is also
    /// what an attacker who deleted it would leave behind.
    #[arg(long, group = "action")]
    audit_anchor_enroll: bool,
}

const MIN_PASSWORD_CHARS: usize = 8;

/// The password from the environment, or typed twice at the terminal.
fn read_password() -> Result<String> {
    let password = match std::env::var("WYRTLOOM_ADMIN_PASSWORD") {
        Ok(password) => password,
        Err(_) => {
            let typed = rpassword::prompt_password("New password (not shown): ")
                .context("no terminal to ask on; set WYRTLOOM_ADMIN_PASSWORD")?;
            let again = rpassword::prompt_password("Same password again: ")?;
            anyhow::ensure!(typed == again, "the two passwords differ; nothing was changed");
            typed
        }
    };
    anyhow::ensure!(
        password.trim().chars().count() >= MIN_PASSWORD_CHARS,
        "the password must have at least {MIN_PASSWORD_CHARS} characters; nothing was changed"
    );
    Ok(password)
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let store: Arc<dyn PersistenceProvider> =
        Arc::new(SqliteStore::open(&cli.store).context("opening persistence store")?);

    if cli.audit_anchor_enroll {
        let settings = Settings {
            session_key_file: cli.session_key_file,
            audit_file: cli.audit_file,
            ..Settings::default()
        };
        let security = open_audit(&settings, store, AnchorEnrollment::EnrollExisting)?;
        eprintln!("[provision] audit log anchored, {} entries", security.audit_log_snapshot().len());
        return Ok(());
    }
    if cli.issue_bootstrap_key {
        // issue_bootstrap_key is a concrete TofuClientAuth capability, not part of
        // the ClientAuthScheme contract.
        let key = TofuClientAuth::new(store)
            .context("client auth")?
            .issue_bootstrap_key()
            .map_err(|e| anyhow::anyhow!("issuing bootstrap key: {e}"))?;
        println!("{key}");
        eprintln!("[provision] single-use bootstrap key issued — give it to one client for /api/enroll");
        return Ok(());
    }
    if let Some(username) = cli.create_admin {
        let password = read_password()?;
        // Roles are explicit with NO hierarchy (Admin does not imply Viewer), so a
        // bootstrap admin is granted all three roles to be fully operational.
        match UserStore::new(store.clone()).context("initialising user directory")?.create(NewUser {
            username: username.clone(),
            password,
            roles: vec![Role::Viewer, Role::Operator, Role::Admin],
        }) {
            Ok(_) => eprintln!("[provision] admin user '{username}' created"),
            Err(AuthError::AlreadyExists) => {
                eprintln!("[provision] admin user '{username}' already exists")
            }
            Err(e) => return Err(anyhow::anyhow!("creating admin: {e}")),
        }
    }
    if let Some(username) = cli.set_password {
        let users = UserStore::new(store).context("initialising user directory")?;
        users.get(&username).map_err(|e| anyhow::anyhow!("user '{username}': {e}"))?;
        users
            .set_password(&username, &read_password()?)
            .map_err(|e| anyhow::anyhow!("setting the password: {e}"))?;
        eprintln!("[provision] password of '{username}' changed");
    }
    Ok(())
}
