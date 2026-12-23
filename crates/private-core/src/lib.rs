//! private-core — encrypted cloud drive backed by a private Telegram channel.
//!
//! Design:
//! - Files are encrypted client-side (AES-256-GCM, per-file keys wrapped by a
//!   passphrase-derived master key) and uploaded as opaque documents to a
//!   private broadcast channel only the owner can see.
//! - Names/folders live in an encrypted manifest document in the same channel;
//!   a local SQLite index caches it for fast listing/search.
//! - Files over 1.9 GB are split into parts (see [`chunk`]).
//! - Deletions are manifest tombstones first, then Telegram messages are
//!   deleted, then tombstones are purged.
//!
//! The Tauri/React app talks to this crate; nothing here depends on Tauri.

pub mod chunk;
pub mod crypto;
pub mod error;
pub mod index;
pub mod manifest;
pub mod zip;

#[cfg(feature = "telegram")]
pub mod drive;
#[cfg(feature = "telegram")]
pub mod facade;
#[cfg(feature = "telegram")]
pub mod telegram;

pub use error::{Error, Result};

/// Facade untuk shell Tauri (state + alur setup/login/passphrase/file).
#[cfg(feature = "telegram")]
pub use facade::{
    AccountInfo, AccountsState, AppStatus, FileEntry, LoginStep, PreviewFile, PrivateCore,
    ShareInfo, UserProfile,
};
