//! Optional OS file watcher and configuration session for fibrae.
//!
//! This crate observes configuration files without parsing them and turns
//! notifications into configuration updates:
//!
//! - [`FileWatcher`] watches root files and the directories that can hold
//!   included files, and reports debounced [`Change`] batches of created,
//!   modified, deleted, and renamed paths.
//! - [`ConfigSession`] composes the configuration from the roots, recomposes
//!   on a notification, applies the new configuration only when its semantic
//!   hash changed, and keeps the old configuration when recomposition or
//!   application fails.
//!
//! Notifications are an input to the session: [`ConfigSession::handle_change`]
//! accepts a [`Change`] from a [`FileWatcher`] or from any other source, so a
//! host can drive the session deterministically.
//!
//! The crate contains no configuration format, no configuration parsing, and
//! no runtime: it composes through [`fibrae_config::ConfigurationFormat`] and
//! applies through the host's callback.

mod change;
mod session;
mod watcher;

pub use change::{Change, ChangeKind, ChangedPath};
pub use session::{ApplyError, ConfigSession, SessionError, SessionOutcome};
pub use watcher::{DEFAULT_DEBOUNCE, FileWatcher};
