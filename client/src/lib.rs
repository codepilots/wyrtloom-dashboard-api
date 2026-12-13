//! For programs that use a Wyrtloom server: a terminal, an editor, a bot.
//!
//! - [`contract`] is what goes over the wire. The server uses the same types.
//! - [`card`] says what a person can do with a card.
//! - [`Client`] signs requests and has a method for each thing a client usually does. For
//!   the rest there is [`Client::call`].

pub mod card;
pub mod contract;

#[cfg(feature = "client")]
mod client;
#[cfg(feature = "client")]
mod http;
#[cfg(feature = "client")]
mod identity;

#[cfg(feature = "client")]
pub use {
    client::{Client, Error},
    http::Http,
    identity::Identity,
};

/// One request, signed and ready to go.
pub struct Request {
    pub method: &'static str,
    /// With the query, exactly as it was signed.
    pub path: String,
    pub headers: Vec<(&'static str, String)>,
    /// JSON, or empty.
    pub body: Vec<u8>,
}

pub struct Response {
    pub status: u16,
    pub body: Vec<u8>,
}

/// Carries requests to a server. [`Http`] does; tests can use a closure.
pub trait Transport: Send {
    /// Fails only if there was no answer, and says why in words for a person.
    fn send(&self, request: Request) -> Result<Response, String>;
}

impl<F: Fn(Request) -> Result<Response, String> + Send> Transport for F {
    fn send(&self, request: Request) -> Result<Response, String> {
        self(request)
    }
}
