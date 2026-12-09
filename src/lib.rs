//! `vmbot-rs` library modules: configuration, persistent trust store, CAS client,
//! L0/L1 spam detector, moderation guard service, and `axum` webhook server.

pub mod cas;
pub mod config;
pub mod detector;
pub mod format;
pub mod guard;
pub mod store;
pub mod webhook;
