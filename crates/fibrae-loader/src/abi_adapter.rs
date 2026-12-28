//! Adapter from the versioned provider entry ABI to the loader's provider
//! traits.

use std::ffi::c_void;

use fibrae_abi::{
  AbiString, ByteSlice, GenericValue, OBSERVATION_FAILED, OBSERVATION_NEW_READY,
  OBSERVATION_OLD_READY, OBSERVATION_RECOVERY_REQUIRED, OBSERVATION_RESTART_REQUIRED,
  PROVIDER_ENTRY_VERSION, ProviderEntryFn, ProviderEntryV1, ProviderObservationV1, STATUS_OK,
  encode_generic,
};

use crate::{Provider, ProviderError, ProviderHost, ProviderInstance, ProviderObservation};

/// A dynamic provider backed by an artifact's provider entry symbol.
pub struct AbiProvider {
  entry_symbol: String,
}

impl AbiProvider {
  /// Create an adapter for the named provider entry symbol.
  pub fn new(entry_symbol: impl Into<String>) -> Self {
    Self {
      entry_symbol: entry_symbol.into(),
    }
  }
}

impl Provider for AbiProvider {
  fn load(
    &self,
    config: GenericValue,
    host: &ProviderHost,
  ) -> Result<Box<dyn ProviderInstance>, ProviderError> {
    let code = host.code.clone().ok_or_else(|| {
      ProviderError::new("dynamic provider requires a code handle in the provider host")
    })?;
    let entry = resolve_entry(&code, &self.entry_symbol)?;
    let bytes = encode_generic(&config);
    let mut handle: *mut c_void = std::ptr::null_mut();
    let mut error = AbiString::empty();
    // SAFETY: the entry table was validated and the encoded configuration
    // buffer stays alive for the duration of the call.
    let status = unsafe {
      (entry.load)(
        ByteSlice::from_slice(&bytes),
        &raw mut handle,
        &raw mut error,
      )
    };
    if status != STATUS_OK || handle.is_null() {
      let message = read_error(&entry, &error);
      return Err(ProviderError::new(if message.is_empty() {
        "provider load failed".to_owned()
      } else {
        message
      }));
    }
    // The loader owns the code handle; this instance only borrows the entry
    // table for its lifetime, and the loader keeps the code mapped while the
    // provider is loaded.
    drop(code);
    Ok(Box::new(AbiProviderInstance {
      entry,
      handle,
      released: false,
    }))
  }
}

fn resolve_entry(
  code: &fibrae_artifacts::CodeHandle,
  symbol: &str,
) -> Result<ProviderEntryV1, ProviderError> {
  let mut name = symbol.as_bytes().to_vec();
  if !name.ends_with(&[0]) {
    name.push(0);
  }
  let address = code
    .symbol_address(&name)
    .map_err(|error| ProviderError::new(format!("provider entry {symbol}: {error}")))?;
  // SAFETY: the artifact exports the symbol as a provider entry function; the
  // code handle keeps the library mapped while the descriptor is read.
  let entry_fn = unsafe { std::mem::transmute::<*const c_void, ProviderEntryFn>(address) };
  // SAFETY: the entry function returns a pointer to a static descriptor.
  let descriptor = unsafe { entry_fn() };
  if descriptor.is_null() {
    return Err(ProviderError::new(format!(
      "provider entry {symbol} returned a null descriptor"
    )));
  }
  // SAFETY: the descriptor pointer is non-null and points to a static value.
  let descriptor = unsafe { *descriptor };
  if descriptor.version != PROVIDER_ENTRY_VERSION {
    return Err(ProviderError::abi_mismatch(format!(
      "provider entry {symbol} version {} does not match {PROVIDER_ENTRY_VERSION}",
      descriptor.version
    )));
  }
  if (descriptor.size as usize) < std::mem::size_of::<ProviderEntryV1>() {
    return Err(ProviderError::abi_mismatch(format!(
      "provider entry {symbol} descriptor is too small"
    )));
  }
  Ok(descriptor)
}

struct AbiProviderInstance {
  entry: ProviderEntryV1,
  handle: *mut c_void,
  released: bool,
}

// SAFETY: the provider instance owns its opaque handle and the code handle
// keeps the artifact library mapped. The loader moves an instance between
// threads only when it is not being used concurrently.
unsafe impl Send for AbiProviderInstance {}

impl AbiProviderInstance {
  fn error(&self, error: AbiString, fallback: &str) -> ProviderError {
    let message = read_error(&self.entry, &error);
    ProviderError::new(if message.is_empty() {
      fallback.to_owned()
    } else {
      message
    })
  }
}

impl ProviderInstance for AbiProviderInstance {
  fn configure(&mut self, config: GenericValue) -> Result<(), ProviderError> {
    if self.handle.is_null() {
      return Err(ProviderError::new("provider handle is already released"));
    }
    let bytes = encode_generic(&config);
    let mut error = AbiString::empty();
    // SAFETY: the handle came from this entry's load and is still live.
    let status = unsafe {
      (self.entry.configure)(
        self.handle,
        ByteSlice::from_slice(&bytes),
        &raw mut error,
      )
    };
    if status == STATUS_OK {
      Ok(())
    } else {
      Err(self.error(error, "provider configure failed"))
    }
  }

  fn reload(&mut self, config: GenericValue) -> Result<(), ProviderError> {
    if self.handle.is_null() {
      return Err(ProviderError::new("provider handle is already released"));
    }
    let bytes = encode_generic(&config);
    let mut error = AbiString::empty();
    // SAFETY: the handle came from this entry's load and is still live.
    let status = unsafe {
      (self.entry.reload)(
        self.handle,
        ByteSlice::from_slice(&bytes),
        &raw mut error,
      )
    };
    if status == STATUS_OK {
      Ok(())
    } else {
      Err(self.error(error, "provider reload failed"))
    }
  }

  fn observe(&mut self) -> ProviderObservation {
    if self.handle.is_null() {
      return ProviderObservation::idle("");
    }
    let mut observation = ProviderObservationV1 {
      state: AbiString::empty(),
      flags: 0,
    };
    let mut error = AbiString::empty();
    // SAFETY: the handle came from this entry's load and is still live.
    let status = unsafe { (self.entry.observe)(self.handle, &raw mut observation, &raw mut error) };
    if status != STATUS_OK {
      let _ = read_error(&self.entry, &error);
      return ProviderObservation {
        state: String::new(),
        new_ready: false,
        old_ready: false,
        failed: true,
        restart_required: false,
        recovery_required: false,
      };
    }
    let state = read_abi_string(&self.entry, observation.state);
    let flags = observation.flags;
    ProviderObservation {
      state,
      new_ready: flags & OBSERVATION_NEW_READY != 0,
      old_ready: flags & OBSERVATION_OLD_READY != 0,
      failed: flags & OBSERVATION_FAILED != 0,
      restart_required: flags & OBSERVATION_RESTART_REQUIRED != 0,
      recovery_required: flags & OBSERVATION_RECOVERY_REQUIRED != 0,
    }
  }

  fn release(&mut self) -> Result<(), ProviderError> {
    if self.handle.is_null() {
      return Ok(());
    }
    let mut error = AbiString::empty();
    // SAFETY: the handle came from this entry's load and is released at most
    // once on success; a failed release keeps it alive for a retry.
    let status = unsafe { (self.entry.release)(self.handle, &raw mut error) };
    if status == STATUS_OK {
      self.handle = std::ptr::null_mut();
      self.released = true;
      Ok(())
    } else {
      Err(self.error(error, "provider release failed"))
    }
  }
}

impl Drop for AbiProviderInstance {
  fn drop(&mut self) {
    if self.released || self.handle.is_null() {
      return;
    }
    let mut error = AbiString::empty();
    // SAFETY: best-effort release of an instance the caller dropped without
    // releasing; the code handle is still held by this value.
    let status = unsafe { (self.entry.release)(self.handle, &raw mut error) };
    if status == STATUS_OK {
      self.handle = std::ptr::null_mut();
    } else {
      let _ = read_error(&self.entry, &error);
    }
  }
}

fn read_abi_string(entry: &ProviderEntryV1, string: AbiString) -> String {
  // SAFETY: the provider returned a valid pointer and length for this string.
  let bytes = unsafe { string.as_bytes() };
  let text = String::from_utf8_lossy(bytes).into_owned();
  if !string.ptr.is_null() {
    // SAFETY: the provider allocated the string and exposes free_string.
    unsafe { (entry.free_string)(string.ptr, string.len) };
  }
  text
}

fn read_error(entry: &ProviderEntryV1, error: &AbiString) -> String {
  // SAFETY: the provider returned a valid pointer and length for this error.
  let bytes = unsafe { error.as_bytes() };
  let text = String::from_utf8_lossy(bytes).into_owned();
  if !error.ptr.is_null() {
    // SAFETY: the provider allocated the string and exposes free_string.
    unsafe { (entry.free_string)(error.ptr, error.len) };
  }
  text
}
