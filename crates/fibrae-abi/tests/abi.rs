//! Generic ABI identity and compatibility tests.

use fibrae_abi::{AbiDescriptor, AbiError, ArtifactId, DEINIT_SYMBOL, INIT_SYMBOL};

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
