//! Library surface of `wyrtloom-dashboard-api`, exposed so integration tests can
//! exercise the router, auth middleware, and session machinery without spawning
//! a real server. The `wyrtloom` host runs it through [`server::Dashboard`]; the
//! binary (`main.rs`) only provisions.

pub mod auth;
pub mod routes;
pub mod server;
pub mod session;
pub(crate) mod skills;
pub mod state;
