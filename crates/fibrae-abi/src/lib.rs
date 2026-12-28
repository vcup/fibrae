//! Generic native artifact ABI identity and hook conventions.
//!
//! This crate is dependency-free and domain-neutral. A consumer ABI may wrap
//! these types with its own frozen C layouts and domain-specific validation.

use std::fmt;

/// Maximum length of an artifact identity in bytes.
pub const MAX_ARTIFACT_ID_LEN: usize = 128;

/// Optional artifact hook symbol resolved by a native host.
pub const INIT_SYMBOL: &[u8] = b"fibrae_artifact_init\0";

/// Optional deinitialization hook symbol resolved by a native host.
pub const DEINIT_SYMBOL: &[u8] = b"fibrae_artifact_deinit\0";

/// Status returned by a provider entry function on success.
pub const STATUS_OK: u32 = 0;

/// Status returned by a provider entry function on failure.
pub const STATUS_ERROR: u32 = 1;

/// Version of the provider entry ABI described by [`ProviderEntryV1`].
pub const PROVIDER_ENTRY_VERSION: u32 = 1;

/// Observation flag: the new code is ready to process work.
pub const OBSERVATION_NEW_READY: u32 = 1;

/// Observation flag: the old code is ready to hand over work.
pub const OBSERVATION_OLD_READY: u32 = 2;

/// Observation flag: the reload or configuration operation failed.
pub const OBSERVATION_FAILED: u32 = 4;

/// Observation flag: the current process cannot replace the code.
pub const OBSERVATION_RESTART_REQUIRED: u32 = 8;

/// Observation flag: old code could not be released and remains mapped.
pub const OBSERVATION_RECOVERY_REQUIRED: u32 = 16;

/// Borrowed byte string returned across the provider ABI.
///
/// An empty string is represented by a null pointer and zero length.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AbiString {
  /// Pointer to UTF-8 bytes owned by the provider until `free_string`.
  pub ptr: *const u8,
  /// Length of the byte string in bytes.
  pub len: usize,
}

impl AbiString {
  /// An empty string (null pointer, zero length).
  pub const fn empty() -> Self {
    Self {
      ptr: std::ptr::null(),
      len: 0,
    }
  }

  /// Borrow a byte string; the caller keeps the bytes alive while the string
  /// is in use. An empty slice is represented as the empty string (null
  /// pointer, zero length).
  pub const fn from_bytes(bytes: &[u8]) -> Self {
    if bytes.is_empty() {
      return Self::empty();
    }
    Self {
      ptr: bytes.as_ptr(),
      len: bytes.len(),
    }
  }

  /// Read the borrowed bytes.
  ///
  /// # Safety
  ///
  /// The pointer must be null or point to `len` valid bytes that stay alive
  /// for the returned borrow.
  pub unsafe fn as_bytes(&self) -> &[u8] {
    if self.len == 0 || self.ptr.is_null() {
      return &[];
    }
    unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
  }
}

/// Borrowed byte slice passed to a provider entry function.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ByteSlice {
  /// Pointer to the bytes, or null when empty.
  pub ptr: *const u8,
  /// Length of the byte slice in bytes.
  pub len: usize,
}

impl ByteSlice {
  /// An empty byte slice (null pointer, zero length).
  pub const fn empty() -> Self {
    Self {
      ptr: std::ptr::null(),
      len: 0,
    }
  }

  /// Borrow a byte slice; the caller keeps the bytes alive while the slice is
  /// passed across the ABI. An empty slice is represented as the empty slice
  /// (null pointer, zero length).
  pub const fn from_slice(bytes: &[u8]) -> Self {
    if bytes.is_empty() {
      return Self::empty();
    }
    Self {
      ptr: bytes.as_ptr(),
      len: bytes.len(),
    }
  }

  /// Read the borrowed bytes.
  ///
  /// # Safety
  ///
  /// The pointer must be null or point to `len` valid bytes that stay alive
  /// for the returned borrow.
  pub unsafe fn as_bytes(&self) -> &[u8] {
    if self.len == 0 || self.ptr.is_null() {
      return &[];
    }
    unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
  }
}

/// Observation reported by a provider while a reload handoff progresses.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProviderObservationV1 {
  /// Provider-defined opaque state string, freed with `free_string`.
  pub state: AbiString,
  /// Bitmask of the `OBSERVATION_*` flags.
  pub flags: u32,
}

/// Function table of a version 1 provider entry.
///
/// An artifact exposes one entry symbol per provider; the manifest's
/// `provider_entry` names that symbol. The entry returns a pointer to a static
/// [`ProviderEntryV1`]; the loader verifies `version` and that `size` is at
/// least `size_of::<ProviderEntryV1>()` before calling any function pointer.
/// Every function returns [`STATUS_OK`] on success and [`STATUS_ERROR`] on
/// failure, writing an error string into `out_error` when it is non-null.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ProviderEntryV1 {
  /// Must equal [`PROVIDER_ENTRY_VERSION`].
  pub version: u32,
  /// Size of this descriptor in bytes.
  pub size: u32,
  /// Create a provider handle from encoded configuration.
  pub load: unsafe extern "C" fn(
    config: ByteSlice,
    out_handle: *mut *mut std::ffi::c_void,
    out_error: *mut AbiString,
  ) -> u32,
  /// Apply configuration in place.
  pub configure: unsafe extern "C" fn(
    handle: *mut std::ffi::c_void,
    config: ByteSlice,
    out_error: *mut AbiString,
  ) -> u32,
  /// Begin a provider-defined reload handoff with new configuration.
  pub reload: unsafe extern "C" fn(
    handle: *mut std::ffi::c_void,
    config: ByteSlice,
    out_error: *mut AbiString,
  ) -> u32,
  /// Report provider-defined reload state and readiness flags.
  pub observe: unsafe extern "C" fn(
    handle: *mut std::ffi::c_void,
    out_observation: *mut ProviderObservationV1,
    out_error: *mut AbiString,
  ) -> u32,
  /// Release a provider handle and its runtime instances.
  pub release:
    unsafe extern "C" fn(handle: *mut std::ffi::c_void, out_error: *mut AbiString) -> u32,
  /// Free a string the provider returned through `out_error` or `state`.
  pub free_string: unsafe extern "C" fn(ptr: *const u8, len: usize),
}

impl std::fmt::Debug for ProviderEntryV1 {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("ProviderEntryV1")
      .field("version", &self.version)
      .field("size", &self.size)
      .finish_non_exhaustive()
  }
}

/// Type of a provider entry symbol: returns a pointer to a static
/// [`ProviderEntryV1`] descriptor.
pub type ProviderEntryFn = unsafe extern "C" fn() -> *const ProviderEntryV1;

/// Stable artifact identity.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ArtifactId(String);

impl ArtifactId {
  /// Create an identity from a stable, path-safe ID.
  pub fn new(id: impl Into<String>) -> Result<Self, AbiError> {
    let id = id.into();
    if id.is_empty() {
      return Err(AbiError::InvalidId("artifact ID is empty".into()));
    }
    if id.len() > MAX_ARTIFACT_ID_LEN {
      return Err(AbiError::InvalidId(format!(
        "artifact ID is longer than {MAX_ARTIFACT_ID_LEN} bytes"
      )));
    }
    if id == "." || id == ".." {
      return Err(AbiError::InvalidId(
        "artifact ID must not be a path component".into(),
      ));
    }
    if id.trim() != id {
      return Err(AbiError::InvalidId(
        "artifact ID must not have leading or trailing whitespace".into(),
      ));
    }
    if !id
      .bytes()
      .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
      return Err(AbiError::InvalidId(
        "artifact ID may only contain ASCII letters, digits, '-', '_' and '.'".into(),
      ));
    }
    Ok(Self(id))
  }

  /// The stable ID string.
  pub fn as_str(&self) -> &str {
    &self.0
  }
}

impl std::str::FromStr for ArtifactId {
  type Err = AbiError;

  fn from_str(value: &str) -> Result<Self, Self::Err> {
    Self::new(value)
  }
}

impl fmt::Display for ArtifactId {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(&self.0)
  }
}

/// Format-neutral configuration value crossing the provider ABI.
///
/// A dynamic provider decodes its own configuration from this generic
/// representation; no Rust type or domain model crosses the boundary.
#[derive(Clone, Debug, PartialEq)]
pub enum GenericValue {
  /// Absent or null value.
  Null,
  /// Boolean value.
  Bool(bool),
  /// Signed 64-bit integer.
  Integer(i64),
  /// 64-bit floating-point value.
  Float(f64),
  /// UTF-8 string.
  String(String),
  /// Ordered list of values.
  Sequence(Vec<GenericValue>),
  /// Ordered key-value pairs; key order is preserved.
  Mapping(Vec<(String, GenericValue)>),
}

const TAG_NULL: u8 = 0;
const TAG_BOOL: u8 = 1;
const TAG_INTEGER: u8 = 2;
const TAG_FLOAT: u8 = 3;
const TAG_STRING: u8 = 4;
const TAG_SEQUENCE: u8 = 5;
const TAG_MAPPING: u8 = 6;

/// Encode a generic value into the canonical length-prefixed wire format.
///
/// The encoding is deterministic: equal values produce equal bytes, mapping
/// entry order is preserved, and integers and floats are little-endian.
/// Lengths are unsigned 64-bit little-endian counts.
pub fn encode_generic(value: &GenericValue) -> Vec<u8> {
  let mut out = Vec::new();
  encode_into(value, &mut out);
  out
}

/// Decode a generic value from the canonical length-prefixed wire format.
///
/// Malformed, truncated, or trailing-byte input yields
/// [`AbiError::InvalidValue`].
pub fn decode_generic(bytes: &[u8]) -> Result<GenericValue, AbiError> {
  let mut reader = Reader::new(bytes);
  let value = reader.read_value()?;
  if !reader.is_empty() {
    return Err(AbiError::InvalidValue(
      "trailing bytes after generic value".into(),
    ));
  }
  Ok(value)
}

fn encode_into(value: &GenericValue, out: &mut Vec<u8>) {
  match value {
    GenericValue::Null => out.push(TAG_NULL),
    GenericValue::Bool(flag) => {
      out.push(TAG_BOOL);
      out.push(u8::from(*flag));
    }
    GenericValue::Integer(integer) => {
      out.push(TAG_INTEGER);
      out.extend_from_slice(&integer.to_le_bytes());
    }
    GenericValue::Float(float) => {
      out.push(TAG_FLOAT);
      out.extend_from_slice(&float.to_bits().to_le_bytes());
    }
    GenericValue::String(string) => {
      out.push(TAG_STRING);
      encode_bytes(string.as_bytes(), out);
    }
    GenericValue::Sequence(items) => {
      out.push(TAG_SEQUENCE);
      encode_len(items.len(), out);
      for item in items {
        encode_into(item, out);
      }
    }
    GenericValue::Mapping(entries) => {
      out.push(TAG_MAPPING);
      encode_len(entries.len(), out);
      for (key, item) in entries {
        encode_bytes(key.as_bytes(), out);
        encode_into(item, out);
      }
    }
  }
}

fn encode_bytes(bytes: &[u8], out: &mut Vec<u8>) {
  encode_len(bytes.len(), out);
  out.extend_from_slice(bytes);
}

fn encode_len(len: usize, out: &mut Vec<u8>) {
  out.extend_from_slice(&(len as u64).to_le_bytes());
}

struct Reader<'a> {
  bytes: &'a [u8],
}

impl<'a> Reader<'a> {
  fn new(bytes: &'a [u8]) -> Self {
    Self { bytes }
  }

  fn is_empty(&self) -> bool {
    self.bytes.is_empty()
  }

  fn take(&mut self, count: usize) -> Result<&'a [u8], AbiError> {
    if self.bytes.len() < count {
      return Err(AbiError::InvalidValue(
        "unexpected end of generic value encoding".into(),
      ));
    }
    let (head, tail) = self.bytes.split_at(count);
    self.bytes = tail;
    Ok(head)
  }

  fn read_u8(&mut self) -> Result<u8, AbiError> {
    Ok(self.take(1)?[0])
  }

  fn read_u64(&mut self) -> Result<u64, AbiError> {
    let bytes = self.take(8)?;
    let mut array = [0u8; 8];
    array.copy_from_slice(bytes);
    Ok(u64::from_le_bytes(array))
  }

  fn read_len(&mut self) -> Result<usize, AbiError> {
    let len = self.read_u64()?;
    usize::try_from(len)
      .map_err(|_| AbiError::InvalidValue("generic value length is too large".into()))
  }

  fn read_bytes(&mut self) -> Result<Vec<u8>, AbiError> {
    let len = self.read_len()?;
    Ok(self.take(len)?.to_vec())
  }

  fn read_string(&mut self) -> Result<String, AbiError> {
    let bytes = self.read_bytes()?;
    String::from_utf8(bytes)
      .map_err(|_| AbiError::InvalidValue("generic value string is not UTF-8".into()))
  }

  fn read_value(&mut self) -> Result<GenericValue, AbiError> {
    match self.read_u8()? {
      TAG_NULL => Ok(GenericValue::Null),
      TAG_BOOL => match self.read_u8()? {
        0 => Ok(GenericValue::Bool(false)),
        1 => Ok(GenericValue::Bool(true)),
        other => Err(AbiError::InvalidValue(format!(
          "invalid generic value boolean tag {other}"
        ))),
      },
      TAG_INTEGER => {
        let bytes = self.take(8)?;
        let mut array = [0u8; 8];
        array.copy_from_slice(bytes);
        Ok(GenericValue::Integer(i64::from_le_bytes(array)))
      }
      TAG_FLOAT => {
        let bits = self.read_u64()?;
        Ok(GenericValue::Float(f64::from_bits(bits)))
      }
      TAG_STRING => Ok(GenericValue::String(self.read_string()?)),
      TAG_SEQUENCE => {
        let count = self.read_len()?;
        let mut items = Vec::new();
        for _ in 0..count {
          items.push(self.read_value()?);
        }
        Ok(GenericValue::Sequence(items))
      }
      TAG_MAPPING => {
        let count = self.read_len()?;
        let mut entries = Vec::new();
        for _ in 0..count {
          let key = self.read_string()?;
          let value = self.read_value()?;
          entries.push((key, value));
        }
        Ok(GenericValue::Mapping(entries))
      }
      other => Err(AbiError::InvalidValue(format!(
        "invalid generic value tag {other}"
      ))),
    }
  }
}

/// Explicit ABI identity verified before initialization.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct AbiDescriptor {
  /// ABI version understood by the host.
  pub version: u32,
  /// SDK/trait layout identity for the artifact interface.
  pub interface: String,
  /// Target architecture string the artifact was built for.
  pub target: String,
  /// Pointer width in bits.
  pub pointer_width: u16,
}

impl AbiDescriptor {
  /// The ABI version supported by this host build.
  pub const CURRENT: u32 = 1;

  /// Validate core ABI compatibility (version, target, pointer width).
  pub fn validate(&self) -> Result<(), AbiError> {
    if self.version != Self::CURRENT {
      return Err(AbiError::AbiMismatch(format!(
        "artifact ABI version {} does not match host ABI version {}",
        self.version,
        Self::CURRENT
      )));
    }
    if self.target != std::env::consts::ARCH {
      return Err(AbiError::AbiMismatch(format!(
        "artifact target `{}` does not match host `{}`",
        self.target,
        std::env::consts::ARCH
      )));
    }
    let host_pointer_width = usize::BITS as u16;
    if self.pointer_width != host_pointer_width {
      return Err(AbiError::AbiMismatch(format!(
        "artifact pointer width {} does not match host {}",
        self.pointer_width, host_pointer_width
      )));
    }
    Ok(())
  }

  /// Validate the declared interface identity in addition to core ABI fields.
  pub fn validate_interface(&self, expected: &str) -> Result<(), AbiError> {
    self.validate()?;
    if self.interface != expected {
      return Err(AbiError::AbiMismatch(format!(
        "artifact interface `{}` does not match expected `{expected}`",
        self.interface
      )));
    }
    Ok(())
  }
}

/// Generic ABI validation errors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AbiError {
  /// The artifact identity is malformed.
  InvalidId(String),
  /// The artifact ABI does not match this host.
  AbiMismatch(String),
  /// A generic value could not be encoded or decoded.
  InvalidValue(String),
}

impl fmt::Display for AbiError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::InvalidId(message) => write!(f, "invalid artifact identity: {message}"),
      Self::AbiMismatch(message) => write!(f, "ABI mismatch: {message}"),
      Self::InvalidValue(message) => write!(f, "invalid generic value: {message}"),
    }
  }
}

impl std::error::Error for AbiError {}
