//! Generic plugin loader.
//!
//! The loader owns plugin identity, provider candidates, effective provider
//! selection, plugin status, provider-authored reload boundaries, and
//! code-handle lifetime. It consumes the format-neutral plugin registry from
//! fibrae-config, verified manifests from fibrae-distribution, and code
//! handles from fibrae-artifacts; it depends on no configuration format,
//! UI, network client, or Git client.
//!
//! Built-in providers are in-process implementations of Provider.
//! Dynamic providers are adapted from the versioned provider entry ABI to the
//! same ProviderInstance lifecycle. A provider owns its runtime instances
//! and defines its reload boundary; the loader only observes provider state
//! and readiness, imposes no timeout, and never blocks a reconcile waiting for
//! a handoff to finish.

mod abi_adapter;
mod convert;
mod loader;
mod serde_helpers;
mod types;

pub use abi_adapter::AbiProvider;
pub use convert::{generic_from_config, generic_from_effective};
pub use loader::{Loader, codes};
pub use types::{
  BuiltinArtifact, BuiltinPlugin, DynamicArtifactRegistration, EffectiveConfigurations,
  LoaderArtifactView, LoaderConfig, LoaderDiagnostic, LoaderReport, NotLoadedReason, PluginAction,
  PluginConfigInput, PluginOutcome, PluginStatus, PluginView, Provider, ProviderCandidate,
  ProviderError, ProviderHost, ProviderId, ProviderInstance, ProviderObservation, ProviderSource,
  ReloadStatus, UnloadStatus,
};
