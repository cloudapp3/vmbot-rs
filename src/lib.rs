//! `vmbot-rs` library modules: configuration, `.env` management, embedded SQLite (WAL)
//! trust & rule store, CAS client, L0/L1 spam detector, self-contained `tgbot-rs` runtime,
//! moderation guard, `/settings` & `/spam` self-service UI, 5-step setup wizard (`init`),
//! and `ratatui` console (`tui`).

pub mod cas;
pub mod config;
pub mod detector;
pub mod envfile;
pub mod format;
pub mod guard;
pub mod i18n;
pub mod ops;
pub mod runtime;
pub mod settings;
pub mod store;
pub mod tui;
pub mod webhook;
pub mod wizard;
