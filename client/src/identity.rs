use std::io::{Error, ErrorKind, Write};
use std::path::Path;

use ed25519_dalek::{Signer, SigningKey};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use wyrtloom_core::client_auth::canonical_request;

/// A client's key. The server knows the client by the public half.
#[derive(Clone)]
pub struct Identity {
    key: SigningKey,
}

#[derive(Serialize, Deserialize)]
struct Saved {
    secret_key: String,
}

impl Identity {
    pub fn generate() -> Self {
        Self { key: SigningKey::generate(&mut OsRng) }
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.key.verifying_key().to_bytes()
    }

    /// As the server names the client.
    pub fn client_id(&self) -> String {
        hex(&Sha256::digest(self.public_key()))
    }

    /// `None` if there is none yet. Refuses a file that others on this computer can read.
    pub fn load(path: &Path) -> std::io::Result<Option<Self>> {
        let text = match std::fs::read(path) {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            read => read?,
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if std::fs::metadata(path)?.permissions().mode() & 0o077 != 0 {
                return Err(Error::new(ErrorKind::PermissionDenied, "others can read this key file; make it private with chmod 600"));
            }
        }
        // The parser's own message could quote the key.
        let bad = || Error::new(ErrorKind::InvalidData, "this is not a key file");
        let saved: Saved = serde_json::from_slice(&text).map_err(|_| bad())?;
        let bytes = unhex(&saved.secret_key).ok_or_else(bad)?;
        Ok(Some(Self { key: SigningKey::from_bytes(&bytes) }))
    }

    /// Writes a new file that only its owner can read. Never replaces one.
    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let saved = Saved { secret_key: hex(&self.key.to_bytes()) };
        options.open(path)?.write_all(&serde_json::to_vec(&saved)?)
    }

    /// The headers that prove who sends a request, and that it is fresh.
    pub(crate) fn sign(&self, method: &str, path: &str, body: &[u8], now: i64) -> Vec<(&'static str, String)> {
        let mut random = [0u8; 16];
        OsRng.fill_bytes(&mut random);
        let (nonce, id) = (hex(&random), self.client_id());
        let signed = canonical_request(method, path, &Sha256::digest(body), &id, now, &nonce);
        let signature = hex(&self.key.sign(&signed).to_bytes());
        vec![
            ("x-wyrtloom-client", id),
            ("x-wyrtloom-timestamp", now.to_string()),
            ("x-wyrtloom-nonce", nonce),
            ("x-wyrtloom-signature", signature),
        ]
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 || !text.is_ascii() {
        return None;
    }
    let bytes: Option<Vec<u8>> = (0..32).map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).ok()).collect();
    bytes?.try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_is_kept_private_and_never_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("new/key.json");
        assert!(Identity::load(&path).unwrap().is_none());
        let made = Identity::generate();
        made.save(&path).unwrap();
        assert_eq!(Identity::load(&path).unwrap().unwrap().client_id(), made.client_id());
        assert!(Identity::generate().save(&path).is_err());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |m| std::fs::set_permissions(&path, std::fs::Permissions::from_mode(m)).unwrap();
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
            mode(0o644);
            assert!(Identity::load(&path).is_err());
            mode(0o600);
        }
        std::fs::write(&path, r#"{"secret_key":"oops-s3cret"}"#).unwrap();
        let why = Identity::load(&path).err().unwrap().to_string();
        assert!(!why.contains("s3cret"), "{why}");
    }
}
