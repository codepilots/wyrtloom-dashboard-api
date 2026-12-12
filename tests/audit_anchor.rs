//! Audit-chain anchoring when the dashboard is opened.
//!
//! The anchor lives in the persistence store (`store.db`). The dashboard must
//! refuse an audit file that is shorter than its anchor, or that has no anchor at
//! all until the provisioning binary has enrolled it once.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use wyrtloom_core::audit_anchor::PersistenceAuditAnchor;
use wyrtloom_core::persistence::PersistenceProvider;
use wyrtloom_core::security::{AnchorEnrollment, SecurityModule, SecurityPolicy};
use wyrtloom_dashboard_api::server::{Dashboard, Settings};
use wyrtloom_store_sqlite::SqliteStore;

const BIN: &str = env!("CARGO_BIN_EXE_wyrtloom-dashboard-api");
const KEY: [u8; 32] = [21u8; 32];

struct Fixture {
    dir: PathBuf,
}

impl Fixture {
    fn new(tag: &str) -> Self {
        let mut dir = std::env::temp_dir();
        dir.push(format!(
            "wyrtloom-anchor-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("session.key"), KEY).unwrap();
        Self { dir }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    /// Write `n` audit entries the way a server would leave them: under the
    /// same key, anchored in `store.db` when `anchored` is true.
    fn write_log(&self, n: usize, anchored: bool) {
        let audit = self.path("audit.jsonl");
        let mut security = SecurityModule::with_key(KEY, SecurityPolicy::deny_all())
            .with_audit_file(audit.to_str().unwrap())
            .unwrap();
        if anchored {
            let store: Arc<dyn PersistenceProvider> =
                Arc::new(SqliteStore::open(self.path("store.db").to_str().unwrap()).unwrap());
            let anchor = PersistenceAuditAnchor::new(store, "dashboard-api").unwrap();
            security = security
                .with_audit_anchor(Arc::new(anchor), AnchorEnrollment::Strict)
                .unwrap();
        }
        for i in 0..n {
            security.record_decision(true, format!("entry {i}"));
        }
    }

    fn open(&self) -> anyhow::Result<Dashboard> {
        let path = |name| self.path(name).to_str().unwrap().to_string();
        Dashboard::open(Settings {
            store: path("store.db"),
            session_key_file: path("session.key"),
            audit_file: path("audit.jsonl"),
            ..Settings::default()
        })
    }

    fn expect_refusal(&self) -> String {
        format!("{:#}", self.open().err().expect("must refuse to open"))
    }

    fn expect_start(&self) {
        self.open().expect("must open");
    }

    /// Run the one-time enrolment action of the provisioning binary.
    fn enroll(&self) -> (bool, String) {
        let out = Command::new(BIN)
            .arg("--store")
            .arg(self.path("store.db"))
            .arg("--audit-file")
            .arg(self.path("audit.jsonl"))
            .arg("--session-key-file")
            .arg(self.path("session.key"))
            .arg("--audit-anchor-enroll")
            .output()
            .expect("run provisioning binary");
        (out.status.success(), String::from_utf8_lossy(&out.stderr).into_owned())
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.dir).ok();
    }
}

fn keep_first_lines(path: &Path, n: usize) {
    let contents = fs::read_to_string(path).unwrap();
    let mut out = contents.lines().take(n).collect::<Vec<_>>().join("\n");
    out.push('\n');
    fs::write(path, out).unwrap();
}

#[test]
fn fresh_install_starts_and_is_anchored() {
    let f = Fixture::new("fresh");
    f.expect_start();
    // A second start finds the anchor it wrote and accepts the log.
    f.expect_start();
}

#[test]
fn truncated_audit_file_refuses_to_start() {
    let f = Fixture::new("trunc");
    f.write_log(4, true);
    keep_first_lines(&f.path("audit.jsonl"), 2);
    let stderr = f.expect_refusal();
    assert!(stderr.contains("truncated"), "stderr: {stderr}");
    // The enrolment flag must not be a way round an existing anchor.
    let (ok, stderr) = f.enroll();
    assert!(!ok);
    assert!(stderr.contains("truncated"), "stderr: {stderr}");
}

#[test]
fn intact_anchored_audit_file_starts() {
    let f = Fixture::new("intact");
    f.write_log(3, true);
    f.expect_start();
}

#[test]
fn existing_unanchored_audit_file_needs_the_enroll_flag_once() {
    let f = Fixture::new("enroll");
    f.write_log(3, false);
    let stderr = f.expect_refusal();
    assert!(stderr.contains("anchor missing"), "stderr: {stderr}");
    assert!(stderr.contains("--audit-anchor-enroll"), "stderr: {stderr}");

    assert!(f.enroll().0);
    // Once enrolled, the flag is no longer needed.
    f.expect_start();
}
