//! Resolver plane: DoH-forwarding DNS server that also drives per-domain routing.

pub mod server;
pub mod steer;

pub use server::{build_routes, spawn, RouteHandle};
