//! `[plugin.settings]` parsing and the transport guard.

use wyrtloom_dashboard_api::server::{Dashboard, Settings};

fn parse(toml: &str) -> anyhow::Result<Settings> {
    let cfg = wyrtloom_config::from_str(&format!(
        "[[plugin]]\nname = \"d\"\nversion = \"0.1.0\"\nclass = \"unsafe\"\n[plugin.settings]\n{toml}"
    ))?;
    Settings::from_config(&cfg.plugins[0].settings)
}

#[test]
fn empty_settings_are_the_loopback_defaults() {
    let s = parse("").unwrap();
    assert_eq!(s, Settings::default());
    assert!(s.bind.ip().is_loopback());
    assert!(!s.insecure_allow_remote_http);
}

#[test]
fn settings_are_read_and_misspelt_keys_refused() {
    let s = parse("bind = \"127.0.0.1:9000\"\ncors_origins = [\"https://a.example\"]").unwrap();
    assert_eq!(s.bind.port(), 9000);
    assert_eq!(s.cors_origins, ["https://a.example"]);
    assert!(format!("{:#}", parse("audit_fle = \"x\"").unwrap_err()).contains("audit_fle"));
    assert!(parse("bind = \"not an address\"").is_err());
}

#[test]
fn a_remote_plain_http_bind_is_refused_before_any_file_is_created() {
    let store = std::env::temp_dir().join(format!("wyrtloom-{}.db", uuid::Uuid::new_v4()));
    let s = Settings {
        bind: "0.0.0.0:0".parse().unwrap(),
        store: store.to_str().unwrap().into(),
        ..Settings::default()
    };
    let e = Dashboard::open(s).err().unwrap();
    assert!(e.to_string().contains("refusing to bind non-loopback"), "{e}");
    assert!(!store.exists());
}
