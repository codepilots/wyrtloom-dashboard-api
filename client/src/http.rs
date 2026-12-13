use std::io::Read;
use std::time::Duration;

use url::{Host, Url};

use crate::{Request, Response, Transport};

/// Diffs and replies can be long, but not this long.
const MAX_ANSWER: u64 = 16 * 1024 * 1024;

/// A server at an address.
pub struct Http {
    origin: String,
    local: bool,
    client: reqwest::blocking::Client,
}

impl Http {
    /// `https://…`, or `http://…` on this computer, as passwords are sent there.
    pub fn new(address: &str) -> Result<Self, String> {
        let url = Url::parse(address.trim()).map_err(|_| "this is not an address, such as http://127.0.0.1:7878")?;
        let local = match url.host() {
            Some(Host::Domain(name)) => name == "localhost",
            Some(Host::Ipv4(ip)) => ip.is_loopback(),
            Some(Host::Ipv6(ip)) => ip.is_loopback(),
            None => return Err("the address names no computer".into()),
        };
        if url.scheme() != "https" && !(url.scheme() == "http" && local) {
            return Err("the address must start with https://, or name this computer".into());
        }
        if !url.username().is_empty() || url.password().is_some() || url.path() != "/" || url.query().is_some() || url.fragment().is_some() {
            return Err("give only the address of the server, without anything after it or a name in it".into());
        }
        // A redirect would take the password elsewhere, and so could a proxy for this computer.
        let mut client = reqwest::blocking::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(10))
            // Making a project or merging runs programs on the server.
            .timeout(Duration::from_secs(120));
        if local {
            client = client.no_proxy();
        }
        let client = client.build().map_err(|_| "could not prepare a connection")?;
        Ok(Self { origin: url.origin().ascii_serialization(), local, client })
    }

    /// The address in its one spelling.
    pub fn origin(&self) -> &str {
        &self.origin
    }

    /// Whether the server runs on this computer, so that paths mean the same to both.
    pub fn is_local(&self) -> bool {
        self.local
    }
}

impl Transport for Http {
    fn send(&self, request: Request) -> Result<Response, String> {
        let method = reqwest::Method::from_bytes(request.method.as_bytes()).map_err(|_| "unknown method")?;
        let mut sending = self.client.request(method, format!("{}{}", self.origin, request.path));
        for (name, value) in request.headers {
            sending = sending.header(name, value);
        }
        if !request.body.is_empty() {
            sending = sending.header("content-type", "application/json").body(request.body);
        }
        let lost = |e: reqwest::Error| {
            let why = if e.is_timeout() { "it took too long to answer" } else { "no connection" };
            format!("could not reach the server at {}: {why}", self.origin)
        };
        let answer = sending.send().map_err(lost)?;
        let status = answer.status().as_u16();
        let mut body = vec![];
        answer.take(MAX_ANSWER + 1).read_to_end(&mut body).map_err(|_| "the server's answer broke off")?;
        if body.len() as u64 > MAX_ANSWER {
            return Err("the server's answer is too long".into());
        }
        Ok(Response { status, body })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passwords_go_only_over_safe_connections() {
        for good in ["http://127.0.0.1:7878", "http://localhost:7878/", "http://[::1]:7878", "https://loom.example"] {
            assert!(Http::new(good).is_ok(), "{good}");
        }
        for bad in [
            "http://loom.example", "http://192.168.1.4:7878", "http://localhost.example:1", "ftp://localhost",
            "https://me:pw@loom.example", "https://loom.example/x", "https://loom.example/?a", "127.0.0.1:7878", "",
        ] {
            assert!(Http::new(bad).is_err(), "{bad}");
        }
        assert!(Http::new("http://localhost:1").unwrap().is_local());
        assert!(!Http::new("https://loom.example").unwrap().is_local());
    }
}
