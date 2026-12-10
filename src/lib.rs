//! `vmbot-rs` library modules: configuration, `.env` management, persistent trust store,
//! CAS client, L0/L1 spam detector, self-contained `tgbot-rs` runtime, moderation guard,
//! 5-step interactive streaming setup wizard (`init`), and `ratatui` console (`tui`).

pub mod cas;
pub mod config;
pub mod detector;
pub mod envfile;
pub mod format;
pub mod guard;
pub mod i18n;
pub mod ops;
pub mod runtime;
pub mod store;
pub mod tui;
pub mod webhook;
pub mod wizard;
