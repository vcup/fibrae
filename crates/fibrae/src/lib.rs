//! `around-runtime`: the generic in-process plugin kernel.
//!
//! The kernel implements the spatiotemporal composability model of the Cordis
//! paper (ADR-0007): typed keys, realms and interception metadata, reversible
//! effects with inverse accumulators, fibers with target and committed views,
//! the relied-upon guard, a synchronous driver, events, an executor seam, and
//! diagnostics.
//!
//! The kernel is consumer-agnostic. It has no dependency on any `around-*`
//! domain crate, on KDL, on native loading, or on an async runtime. It knows
//! only keys, realms, providers, fibers, and effects.

pub mod context;
pub mod effect;
pub mod error;
pub mod event;
pub mod executor;
pub mod fiber;
pub mod key;
pub mod plugin;
pub mod provider;
pub mod realm;
pub mod registration;
pub mod runtime;
pub mod snapshot;

pub use context::Context;
pub use effect::{Effect, InvCtx, Inverse};
pub use error::{EffectError, PluginError, RuntimeError};
pub use event::{EventKey, EventKeyId};
pub use executor::{Executor, TaskHandle};
pub use fiber::{CommittedView, Failure, FailureKind, Fiber, FiberId, Lifecycle};
pub use key::{InterceptMeta, Key, KeyId, ServiceRef};
pub use plugin::{EffectIter, Plugin, PluginDescriptor, PluginRef, Progress};
pub use provider::Provider;
pub use realm::{Realm, RealmKey, RealmMap};
pub use registration::Registration;
pub use runtime::{DRIVER_STEP_LIMIT, LocalRuntime, MountOptions, Runtime, RuntimeHandle};
pub use snapshot::{
  Action, Diagnostic, DiagnosticKind, FiberSnapshot, FlushReport, RunError, RuntimeSnapshot,
  ShutdownReport, Snapshot, StepOutcome,
};
