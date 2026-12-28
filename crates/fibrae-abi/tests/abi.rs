//! Generic ABI identity and compatibility tests.

use std::ffi::c_void;

use fibrae_abi::{
  AbiDescriptor, AbiError, AbiString, ArtifactId, ByteSlice, DEINIT_SYMBOL, INIT_SYMBOL,
  OBSERVATION_FAILED, OBSERVATION_NEW_READY, OBSERVATION_OLD_READY, OBSERVATION_RECOVERY_REQUIRED,
  OBSERVATION_RESTART_REQUIRED, PROVIDER_ENTRY_VERSION, ProviderEntryFn, ProviderEntryV1,
  ProviderObservationV1, STATUS_ERROR, STATUS_OK,
};

#[test]
fn artifact_ids_enforce_the_path_safe_grammar() {
  for valid in ["plugin", "plug-in_2.0", "a"] {
    assert!(ArtifactId::new(valid).is_ok(), "{valid}");
  }
  for invalid in [
    "",
    " ",
    ".",
    "..",
    "a/b",
    "a\\b",
    "with space",
    "caf\u{e9}",
    "a\nb",
    "a\0b",
  ] {
    assert!(ArtifactId::new(invalid).is_err(), "{invalid:?}");
  }
  assert!(ArtifactId::new("a".repeat(128)).is_ok());
  assert!(ArtifactId::new("a".repeat(129)).is_err());
}

#[test]
fn descriptor_checks_version_target_and_pointer_width() {
  let good = AbiDescriptor {
    version: AbiDescriptor::CURRENT,
    interface: "fibrae.test".into(),
    target: std::env::consts::ARCH.into(),
    pointer_width: usize::BITS as u16,
  };
  assert!(good.validate().is_ok());
  assert!(matches!(
    AbiDescriptor {
      version: 2,
      ..good.clone()
    }
    .validate(),
    Err(AbiError::AbiMismatch(_))
  ));
  assert!(matches!(
    AbiDescriptor {
      target: "not-a-target".into(),
      ..good.clone()
    }
    .validate(),
    Err(AbiError::AbiMismatch(_))
  ));
  assert!(matches!(
    AbiDescriptor {
      pointer_width: 0,
      ..good.clone()
    }
    .validate(),
    Err(AbiError::AbiMismatch(_))
  ));
}

#[test]
fn interface_validation_reports_a_mismatch() {
  let descriptor = AbiDescriptor {
    version: AbiDescriptor::CURRENT,
    interface: "fibrae.test".into(),
    target: std::env::consts::ARCH.into(),
    pointer_width: usize::BITS as u16,
  };
  assert!(descriptor.validate_interface("fibrae.test").is_ok());
  assert!(matches!(
    descriptor.validate_interface("fibrae.other"),
    Err(AbiError::AbiMismatch(_))
  ));
}

#[test]
fn hook_symbols_are_nul_terminated() {
  assert_eq!(INIT_SYMBOL, b"fibrae_artifact_init\0");
  assert_eq!(DEINIT_SYMBOL, b"fibrae_artifact_deinit\0");
}

#[test]
fn status_and_observation_flag_constants_are_stable() {
  assert_eq!(STATUS_OK, 0);
  assert_eq!(STATUS_ERROR, 1);
  assert_eq!(PROVIDER_ENTRY_VERSION, 1);
  assert_eq!(OBSERVATION_NEW_READY, 1);
  assert_eq!(OBSERVATION_OLD_READY, 2);
  assert_eq!(OBSERVATION_FAILED, 4);
  assert_eq!(OBSERVATION_RESTART_REQUIRED, 8);
  assert_eq!(OBSERVATION_RECOVERY_REQUIRED, 16);
  let both_ready = OBSERVATION_NEW_READY | OBSERVATION_OLD_READY;
  assert_eq!(both_ready, 3);
  assert_eq!(both_ready & OBSERVATION_NEW_READY, OBSERVATION_NEW_READY);
}

unsafe extern "C" fn noop_load(
  _config: ByteSlice,
  _out_handle: *mut *mut c_void,
  _out_error: *mut AbiString,
) -> u32 {
  STATUS_OK
}

unsafe extern "C" fn noop_configure(
  _handle: *mut c_void,
  _config: ByteSlice,
  _out_error: *mut AbiString,
) -> u32 {
  STATUS_OK
}

unsafe extern "C" fn noop_reload(
  _handle: *mut c_void,
  _config: ByteSlice,
  _out_error: *mut AbiString,
) -> u32 {
  STATUS_OK
}

unsafe extern "C" fn noop_observe(
  _handle: *mut c_void,
  _out_observation: *mut ProviderObservationV1,
  _out_error: *mut AbiString,
) -> u32 {
  STATUS_OK
}

unsafe extern "C" fn noop_release(_handle: *mut c_void, _out_error: *mut AbiString) -> u32 {
  STATUS_OK
}

unsafe extern "C" fn noop_free_string(_ptr: *const u8, _len: usize) {}

static ENTRY: ProviderEntryV1 = ProviderEntryV1 {
  version: PROVIDER_ENTRY_VERSION,
  size: std::mem::size_of::<ProviderEntryV1>() as u32,
  load: noop_load,
  configure: noop_configure,
  reload: noop_reload,
  observe: noop_observe,
  release: noop_release,
  free_string: noop_free_string,
};

unsafe extern "C" fn entry() -> *const ProviderEntryV1 {
  &ENTRY
}

#[test]
fn provider_entry_descriptor_exposes_a_versioned_function_table() {
  let entry_fn: ProviderEntryFn = entry;
  let descriptor = unsafe { entry_fn() };
  assert!(!descriptor.is_null());
  let descriptor = unsafe { &*descriptor };
  assert_eq!(descriptor.version, PROVIDER_ENTRY_VERSION);
  assert!(descriptor.size as usize >= std::mem::size_of::<ProviderEntryV1>());
  let mut handle: *mut c_void = std::ptr::null_mut();
  let mut error = AbiString::empty();
  let status = unsafe { (descriptor.load)(ByteSlice::empty(), &raw mut handle, &raw mut error) };
  assert_eq!(status, STATUS_OK);
  assert!(handle.is_null());
  assert_eq!(unsafe { error.as_bytes() }, b"");
}

#[test]
fn abi_string_and_byte_slice_carry_borrowed_bytes() {
  let empty = AbiString::empty();
  assert!(empty.ptr.is_null());
  assert_eq!(empty.len, 0);
  let text = AbiString::from_bytes(b"loaded");
  assert_eq!(unsafe { text.as_bytes() }, b"loaded");
  let empty_slice = ByteSlice::empty();
  assert!(empty_slice.ptr.is_null());
  assert_eq!(empty_slice.len, 0);
  let bytes = [1u8, 2, 3];
  let slice = ByteSlice::from_slice(&bytes);
  assert_eq!(slice.len, 3);
}

#[test]
fn observation_struct_carries_state_and_flags() {
  let observation = ProviderObservationV1 {
    state: AbiString::from_bytes(b"handoff"),
    flags: OBSERVATION_NEW_READY | OBSERVATION_OLD_READY,
  };
  assert_eq!(unsafe { observation.state.as_bytes() }, b"handoff");
  assert_eq!(observation.flags, 3);
}
