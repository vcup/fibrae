//! Native artifact fixture exporting init/deinit and three provider entries.
//!
//! The fixture is a test-only cdylib. It exports the artifact init/deinit
//! hooks plus one versioned provider entry per node kind:
//!
//! - `fibrae_provider_v1_alpha` is a singleton provider.
//! - `fibrae_provider_v1_beta` is a dictionary provider.
//! - `fibrae_provider_v1_gamma` is an array provider.
//!
//! Providers decode `GenericValue` configuration and interpret behavior
//! fields (`label`, `enabled`, `fail_reload`, `fail_configure`,
//! `fail_release`, `restart_required`, `new_ready_after`, `old_ready_after`).
//! Their state strings expose instance identity and order, and their
//! `observe` operation advances a reload handoff one step per call.

use std::ffi::c_void;
use std::io::Write;
use std::sync::atomic::{AtomicUsize, Ordering};

use fibrae_abi::{
  AbiString, ByteSlice, GenericValue, OBSERVATION_FAILED, OBSERVATION_NEW_READY,
  OBSERVATION_OLD_READY, OBSERVATION_RESTART_REQUIRED, PROVIDER_ENTRY_VERSION, ProviderEntryV1,
  ProviderObservationV1, STATUS_ERROR, STATUS_OK, decode_generic,
};

static INIT_CALLS: AtomicUsize = AtomicUsize::new(0);
static DEINIT_CALLS: AtomicUsize = AtomicUsize::new(0);
static ENTRY_CALLS: AtomicUsize = AtomicUsize::new(0);

#[unsafe(no_mangle)]
pub extern "C" fn fibrae_artifact_init() -> i32 {
  INIT_CALLS.fetch_add(1, Ordering::SeqCst);
  log_event("init");
  if std::env::var("FIBRAE_ARTIFACT_FAIL_INIT").is_ok() {
    return 1;
  }
  0
}

#[unsafe(no_mangle)]
pub extern "C" fn fibrae_artifact_deinit() {
  DEINIT_CALLS.fetch_add(1, Ordering::SeqCst);
  log_event("deinit");
}

fn log_event(event: &str) {
  let Ok(path) = std::env::var("FIBRAE_ARTIFACT_EVENT_LOG") else {
    return;
  };
  if let Ok(mut file) = std::fs::OpenOptions::new()
    .create(true)
    .append(true)
    .open(path)
  {
    let _ = writeln!(file, "{event}");
  }
}

#[unsafe(no_mangle)]
pub extern "C" fn fixture_entry() -> usize {
  ENTRY_CALLS.fetch_add(1, Ordering::SeqCst);
  42
}

#[unsafe(no_mangle)]
pub extern "C" fn fixture_counts() -> usize {
  INIT_CALLS.load(Ordering::SeqCst) * 100 + DEINIT_CALLS.load(Ordering::SeqCst) * 10
}

#[unsafe(no_mangle)]
pub extern "C" fn fixture_entry_calls() -> usize {
  ENTRY_CALLS.load(Ordering::SeqCst)
}

/// Node kind a provider serves; it determines how configuration is shaped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
  Singleton,
  Dictionary,
  Array,
}

#[derive(Clone, Debug)]
struct Behavior {
  label: Option<String>,
  enabled: bool,
  fail_reload: bool,
  fail_configure: bool,
  fail_release: bool,
  restart_required: bool,
  new_ready_after: u64,
  old_ready_after: u64,
}

impl Default for Behavior {
  fn default() -> Self {
    Self {
      label: None,
      enabled: true,
      fail_reload: false,
      fail_configure: false,
      fail_release: false,
      restart_required: false,
      new_ready_after: 1,
      old_ready_after: 1,
    }
  }
}

#[derive(Clone, Debug)]
struct LoadedConfig {
  identities: Vec<String>,
  fail_release: bool,
  restart_required: bool,
  new_ready_after: u64,
  old_ready_after: u64,
}

impl LoadedConfig {
  fn state(&self) -> String {
    format!("loaded:{}", self.identities.join(","))
  }
}

#[derive(Clone, Debug)]
struct ParsedConfig {
  loaded: LoadedConfig,
  fail_configure: bool,
  fail_reload: bool,
}

struct PendingReload {
  next: LoadedConfig,
  step: u64,
}

struct Provider {
  kind: Kind,
  name: &'static str,
  current: LoadedConfig,
  pending: Option<PendingReload>,
  failed_reload: bool,
}

impl Provider {
  fn new(kind: Kind, name: &'static str, config: &GenericValue) -> Result<Self, String> {
    let parsed = parse_config(kind, config)?;
    Ok(Self {
      kind,
      name,
      current: parsed.loaded,
      pending: None,
      failed_reload: false,
    })
  }

  fn configure(&mut self, config: &GenericValue) -> Result<(), String> {
    if self.pending.is_some() {
      return Err(format!("provider `{}` has a reload in progress", self.name));
    }
    let parsed = parse_config(self.kind, config)?;
    if parsed.fail_configure {
      return Err(format!("provider `{}` configure failed", self.name));
    }
    self.current = parsed.loaded;
    self.failed_reload = false;
    Ok(())
  }

  fn reload(&mut self, config: &GenericValue) -> Result<(), String> {
    if self.pending.is_some() {
      return Err(format!("provider `{}` has a reload in progress", self.name));
    }
    let parsed = parse_config(self.kind, config)?;
    if parsed.fail_reload {
      self.failed_reload = true;
      return Err(format!("provider `{}` reload failed", self.name));
    }
    self.failed_reload = false;
    self.pending = Some(PendingReload {
      next: parsed.loaded,
      step: 0,
    });
    Ok(())
  }

  fn observe(&mut self) -> (String, u32) {
    if let Some(pending) = self.pending.as_mut() {
      pending.step += 1;
      let new_ready = pending.step >= pending.next.new_ready_after;
      let old_ready = pending.step >= pending.next.old_ready_after;
      let mut flags = 0;
      if new_ready {
        flags |= OBSERVATION_NEW_READY;
      }
      if old_ready {
        flags |= OBSERVATION_OLD_READY;
      }
      if new_ready && old_ready {
        let next = self.pending.take().map(|pending| pending.next);
        if let Some(next) = next {
          self.current = next;
        }
        return (self.current.state(), flags);
      }
      let state = format!(
        "reloading:step={},new={},old={}",
        pending.step,
        u8::from(new_ready),
        u8::from(old_ready)
      );
      return (state, flags);
    }
    let mut flags = 0;
    if self.current.restart_required {
      flags |= OBSERVATION_RESTART_REQUIRED;
    }
    if self.failed_reload {
      flags |= OBSERVATION_FAILED;
    }
    (self.current.state(), flags)
  }

  fn release(&mut self) -> Result<(), String> {
    if self.pending.is_some() {
      return Err(format!(
        "provider `{}` release failed: reload handoff is pending",
        self.name
      ));
    }
    if self.current.fail_release {
      return Err(format!("provider `{}` release failed", self.name));
    }
    Ok(())
  }
}

fn parse_config(kind: Kind, config: &GenericValue) -> Result<ParsedConfig, String> {
  let instances: Vec<(String, Behavior)> = match (kind, config) {
    (Kind::Singleton, GenericValue::Null) => {
      vec![("default".to_owned(), Behavior::default())]
    }
    (Kind::Singleton, value @ GenericValue::Mapping(_)) => {
      let behavior = parse_behavior(value)?;
      let identity = behavior
        .label
        .clone()
        .unwrap_or_else(|| "default".to_owned());
      vec![(identity, behavior)]
    }
    (Kind::Dictionary, GenericValue::Null) => Vec::new(),
    (Kind::Dictionary, GenericValue::Mapping(entries)) => {
      let mut instances = Vec::new();
      for (id, value) in entries {
        instances.push((id.clone(), parse_behavior(value)?));
      }
      instances
    }
    (Kind::Array, GenericValue::Null) => Vec::new(),
    (Kind::Array, GenericValue::Sequence(items)) => {
      let mut instances = Vec::new();
      for (index, value) in items.iter().enumerate() {
        let behavior = parse_behavior(value)?;
        let identity = behavior
          .label
          .clone()
          .unwrap_or_else(|| format!("#{index}"));
        instances.push((identity, behavior));
      }
      instances
    }
    (kind, _) => {
      return Err(format!(
        "{} provider expects a {} configuration",
        kind_name(kind),
        kind_shape(kind)
      ));
    }
  };
  let mut loaded = LoadedConfig {
    identities: Vec::new(),
    fail_release: false,
    restart_required: false,
    new_ready_after: 1,
    old_ready_after: 1,
  };
  let mut fail_configure = false;
  let mut fail_reload = false;
  for (identity, behavior) in instances {
    if !behavior.enabled {
      continue;
    }
    loaded.identities.push(identity);
    loaded.fail_release |= behavior.fail_release;
    loaded.restart_required |= behavior.restart_required;
    fail_configure |= behavior.fail_configure;
    fail_reload |= behavior.fail_reload;
    loaded.new_ready_after = loaded.new_ready_after.max(behavior.new_ready_after);
    loaded.old_ready_after = loaded.old_ready_after.max(behavior.old_ready_after);
  }
  Ok(ParsedConfig {
    loaded,
    fail_configure,
    fail_reload,
  })
}

fn kind_name(kind: Kind) -> &'static str {
  match kind {
    Kind::Singleton => "singleton",
    Kind::Dictionary => "dictionary",
    Kind::Array => "array",
  }
}

fn kind_shape(kind: Kind) -> &'static str {
  match kind {
    Kind::Singleton => "mapping of fields",
    Kind::Dictionary => "mapping from instance ID to fields",
    Kind::Array => "sequence of fields",
  }
}

fn parse_behavior(value: &GenericValue) -> Result<Behavior, String> {
  let GenericValue::Mapping(entries) = value else {
    if matches!(value, GenericValue::Null) {
      return Ok(Behavior::default());
    }
    return Err("instance configuration must be a mapping".to_owned());
  };
  let mut behavior = Behavior::default();
  for (key, value) in entries {
    match key.as_str() {
      "label" => behavior.label = Some(expect_string(value, key)?),
      "enabled" => behavior.enabled = expect_bool(value, key)?,
      "fail_reload" => behavior.fail_reload = expect_bool(value, key)?,
      "fail_configure" => behavior.fail_configure = expect_bool(value, key)?,
      "fail_release" => behavior.fail_release = expect_bool(value, key)?,
      "restart_required" => behavior.restart_required = expect_bool(value, key)?,
      "new_ready_after" => behavior.new_ready_after = expect_count(value, key)?,
      "old_ready_after" => behavior.old_ready_after = expect_count(value, key)?,
      _ => {}
    }
  }
  Ok(behavior)
}

fn expect_string(value: &GenericValue, key: &str) -> Result<String, String> {
  match value {
    GenericValue::String(text) => Ok(text.clone()),
    _ => Err(format!("field `{key}` must be a string")),
  }
}

fn expect_bool(value: &GenericValue, key: &str) -> Result<bool, String> {
  match value {
    GenericValue::Bool(flag) => Ok(*flag),
    _ => Err(format!("field `{key}` must be a boolean")),
  }
}

fn expect_count(value: &GenericValue, key: &str) -> Result<u64, String> {
  match value {
    GenericValue::Integer(count) if *count >= 0 => Ok(*count as u64),
    _ => Err(format!("field `{key}` must be a non-negative integer")),
  }
}

fn leak_string(text: String) -> AbiString {
  if text.is_empty() {
    return AbiString::empty();
  }
  let bytes: Box<[u8]> = text.into_bytes().into_boxed_slice();
  let len = bytes.len();
  let ptr = Box::into_raw(bytes) as *mut u8;
  AbiString { ptr, len }
}

unsafe extern "C" fn free_string(ptr: *const u8, len: usize) {
  if ptr.is_null() {
    return;
  }
  let raw = std::ptr::slice_from_raw_parts_mut(ptr as *mut u8, len);
  // SAFETY: `ptr` and `len` come from `leak_string`.
  drop(unsafe { Box::from_raw(raw) });
}

fn write_error(out_error: *mut AbiString, message: String) {
  if !out_error.is_null() {
    // SAFETY: the caller passed a valid out pointer.
    unsafe { *out_error = leak_string(message) };
  }
}

fn clear_error(out_error: *mut AbiString) {
  if !out_error.is_null() {
    // SAFETY: the caller passed a valid out pointer.
    unsafe { *out_error = AbiString::empty() };
  }
}

unsafe fn load_impl(
  kind: Kind,
  name: &'static str,
  config: ByteSlice,
  out_handle: *mut *mut c_void,
  out_error: *mut AbiString,
) -> u32 {
  if !out_handle.is_null() {
    // SAFETY: the caller passed a valid out pointer.
    unsafe { *out_handle = std::ptr::null_mut() };
  }
  let bytes = unsafe { config.as_bytes() };
  let value = match decode_generic(bytes) {
    Ok(value) => value,
    Err(error) => {
      write_error(out_error, format!("invalid configuration: {error}"));
      return STATUS_ERROR;
    }
  };
  let provider = match Provider::new(kind, name, &value) {
    Ok(provider) => provider,
    Err(message) => {
      write_error(out_error, message);
      return STATUS_ERROR;
    }
  };
  log_event(&format!("load:{name}"));
  if !out_handle.is_null() {
    // SAFETY: the caller passed a valid out pointer.
    unsafe { *out_handle = Box::into_raw(Box::new(provider)).cast::<c_void>() };
  }
  clear_error(out_error);
  STATUS_OK
}

unsafe fn configure_impl(handle: *mut c_void, config: ByteSlice, out_error: *mut AbiString) -> u32 {
  let Some(provider) = (unsafe { (handle as *mut Provider).as_mut() }) else {
    write_error(out_error, "provider handle is null".to_owned());
    return STATUS_ERROR;
  };
  let bytes = unsafe { config.as_bytes() };
  let value = match decode_generic(bytes) {
    Ok(value) => value,
    Err(error) => {
      write_error(out_error, format!("invalid configuration: {error}"));
      return STATUS_ERROR;
    }
  };
  match provider.configure(&value) {
    Ok(()) => {
      clear_error(out_error);
      STATUS_OK
    }
    Err(message) => {
      write_error(out_error, message);
      STATUS_ERROR
    }
  }
}

unsafe fn reload_impl(handle: *mut c_void, config: ByteSlice, out_error: *mut AbiString) -> u32 {
  let Some(provider) = (unsafe { (handle as *mut Provider).as_mut() }) else {
    write_error(out_error, "provider handle is null".to_owned());
    return STATUS_ERROR;
  };
  let bytes = unsafe { config.as_bytes() };
  let value = match decode_generic(bytes) {
    Ok(value) => value,
    Err(error) => {
      write_error(out_error, format!("invalid configuration: {error}"));
      return STATUS_ERROR;
    }
  };
  match provider.reload(&value) {
    Ok(()) => {
      clear_error(out_error);
      STATUS_OK
    }
    Err(message) => {
      write_error(out_error, message);
      STATUS_ERROR
    }
  }
}

unsafe fn observe_impl(
  handle: *mut c_void,
  out_observation: *mut ProviderObservationV1,
  out_error: *mut AbiString,
) -> u32 {
  let Some(provider) = (unsafe { (handle as *mut Provider).as_mut() }) else {
    write_error(out_error, "provider handle is null".to_owned());
    return STATUS_ERROR;
  };
  let (state, flags) = provider.observe();
  if !out_observation.is_null() {
    // SAFETY: the caller passed a valid out pointer.
    unsafe {
      *out_observation = ProviderObservationV1 {
        state: leak_string(state),
        flags,
      };
    }
  }
  clear_error(out_error);
  STATUS_OK
}

unsafe fn release_impl(handle: *mut c_void, out_error: *mut AbiString) -> u32 {
  let Some(provider) = (unsafe { (handle as *mut Provider).as_mut() }) else {
    write_error(out_error, "provider handle is null".to_owned());
    return STATUS_ERROR;
  };
  match provider.release() {
    Ok(()) => {
      let name = provider.name;
      // SAFETY: the handle came from `Box::into_raw` in `load_impl` and is
      // released exactly once.
      drop(unsafe { Box::from_raw(handle as *mut Provider) });
      log_event(&format!("release:{name}"));
      clear_error(out_error);
      STATUS_OK
    }
    Err(message) => {
      // The handle stays allocated so the caller may retry release.
      write_error(out_error, message);
      STATUS_ERROR
    }
  }
}

macro_rules! provider_entry {
  ($module:ident, $symbol:ident, $kind:expr, $name:literal) => {
    mod $module {
      use super::*;

      #[unsafe(no_mangle)]
      pub extern "C" fn $symbol() -> *const ProviderEntryV1 {
        &ENTRY
      }

      static ENTRY: ProviderEntryV1 = ProviderEntryV1 {
        version: PROVIDER_ENTRY_VERSION,
        size: std::mem::size_of::<ProviderEntryV1>() as u32,
        load,
        configure,
        reload,
        observe,
        release,
        free_string,
      };

      unsafe extern "C" fn load(
        config: ByteSlice,
        out_handle: *mut *mut c_void,
        out_error: *mut AbiString,
      ) -> u32 {
        // SAFETY: pointers come from the host as declared by the ABI.
        unsafe { load_impl($kind, $name, config, out_handle, out_error) }
      }

      unsafe extern "C" fn configure(
        handle: *mut c_void,
        config: ByteSlice,
        out_error: *mut AbiString,
      ) -> u32 {
        // SAFETY: the handle came from this entry's `load`.
        unsafe { configure_impl(handle, config, out_error) }
      }

      unsafe extern "C" fn reload(
        handle: *mut c_void,
        config: ByteSlice,
        out_error: *mut AbiString,
      ) -> u32 {
        // SAFETY: the handle came from this entry's `load`.
        unsafe { reload_impl(handle, config, out_error) }
      }

      unsafe extern "C" fn observe(
        handle: *mut c_void,
        out_observation: *mut ProviderObservationV1,
        out_error: *mut AbiString,
      ) -> u32 {
        // SAFETY: the handle came from this entry's `load`.
        unsafe { observe_impl(handle, out_observation, out_error) }
      }

      unsafe extern "C" fn release(handle: *mut c_void, out_error: *mut AbiString) -> u32 {
        // SAFETY: the handle came from this entry's `load`.
        unsafe { release_impl(handle, out_error) }
      }
    }
  };
}

provider_entry!(alpha, fibrae_provider_v1_alpha, Kind::Singleton, "alpha");
provider_entry!(beta, fibrae_provider_v1_beta, Kind::Dictionary, "beta");
provider_entry!(gamma, fibrae_provider_v1_gamma, Kind::Array, "gamma");
