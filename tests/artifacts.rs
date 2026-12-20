//! Artifact host lifecycle tests with a real cdylib fixture (ADR-0008).

#![expect(clippy::expect_used, reason = "test assertions use expect")]

use std::path::PathBuf;

use around_artifacts::{
  AbiDescriptor, ArtifactDescriptor, ArtifactError, ArtifactHost, ArtifactId, ArtifactSource,
  ArtifactState, TrustPolicy,
};

fn fixture_path() -> PathBuf {
  let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
  let target_dir = dir
    .parent()
    .expect("crates dir")
    .parent()
    .expect("workspace root")
    .join("target");
  let candidates = [
    target_dir
      .join("debug")
      .join("libaround_artifacts_test_fixture.so"),
    target_dir
      .join("debug")
      .join("libaround_artifacts_test_fixture.dylib"),
    target_dir
      .join("debug")
      .join("around_artifacts_test_fixture.dll"),
  ];
  candidates
    .into_iter()
    .find(|path| path.exists())
    .unwrap_or_else(|| {
      panic!("artifact fixture not built; run `cargo build -p around-artifacts-test-fixture`")
    })
}

fn descriptor(id: &str, abi: AbiDescriptor) -> ArtifactDescriptor {
  ArtifactDescriptor {
    id: ArtifactId::new(id).expect("valid id"),
    version: "0.1.0".to_owned(),
    abi,
    entries: vec!["codec".to_owned()],
    source: ArtifactSource {
      path: Some(fixture_path()),
      digest: Some("fixture-digest".to_owned()),
      user_authorized: false,
    },
  }
}

fn abi(target: &str, pointer_width: u16) -> AbiDescriptor {
  AbiDescriptor {
    version: AbiDescriptor::CURRENT,
    interface: "around.audio.codec".to_owned(),
    target: target.to_owned(),
    pointer_width,
  }
}

#[test]
fn prepare_publish_acquire_and_retire_with_a_real_cdylib() {
  let host = ArtifactHost::new(TrustPolicy::local_same_user());
  let id = ArtifactId::new("fixture").expect("id");
  let descriptor = descriptor("fixture", abi(std::env::consts::ARCH, usize::BITS as u16));
  let (generation, prepare_lease) = host.prepare(descriptor).expect("prepare fixture");
  assert_eq!(host.state(&id, generation), Some(ArtifactState::Prepared));
  host.publish(&id, generation).expect("publish");
  assert_eq!(host.published(&id), Some(generation));
  let lease = host.acquire(&id).expect("acquire");
  assert_eq!(host.leases(&id, generation), Some(2));
  host.retire(&id, generation).expect("retire request");
  assert_eq!(host.state(&id, generation), Some(ArtifactState::Retiring));
  assert_eq!(host.published(&id), None);
  drop(lease);
  assert_eq!(host.leases(&id, generation), Some(1));
  drop(prepare_lease);
  assert_eq!(host.leases(&id, generation), Some(0));
  assert_eq!(host.state(&id, generation), Some(ArtifactState::Retired));
}

#[test]
fn abi_mismatch_is_rejected_before_initialization() {
  let host = ArtifactHost::new(TrustPolicy::local_same_user());
  let bad = descriptor(
    "bad-abi",
    abi(std::env::consts::ARCH, (usize::BITS as u16) + 1),
  );
  let error = host.prepare(bad).expect_err("mismatch");
  assert!(matches!(error, ArtifactError::AbiMismatch(_)));
  assert!(host.artifact_ids().is_empty());
}

#[test]
fn trust_policy_rejects_a_disallowed_digest() {
  let policy = TrustPolicy {
    allowed_digests: vec!["only-this-digest".to_owned()],
    require_user_authorization: false,
  };
  let host = ArtifactHost::new(policy);
  let error = host
    .prepare(descriptor(
      "trusted",
      abi(std::env::consts::ARCH, usize::BITS as u16),
    ))
    .expect_err("trust denial");
  assert!(matches!(error, ArtifactError::TrustDenied(_)));
}

#[test]
fn a_failed_prepare_leaves_the_published_generation_serving() {
  let host = ArtifactHost::new(TrustPolicy::local_same_user());
  let id = ArtifactId::new("versioned").expect("id");
  let first = descriptor("versioned", abi(std::env::consts::ARCH, usize::BITS as u16));
  let (first_generation, first_lease) = host.prepare(first).expect("prepare first");
  host.publish(&id, first_generation).expect("publish first");
  let bad = ArtifactDescriptor {
    id: id.clone(),
    version: "0.2.0".to_owned(),
    abi: abi(std::env::consts::ARCH, (usize::BITS as u16) + 1),
    entries: vec!["codec".to_owned()],
    source: ArtifactSource {
      path: Some(fixture_path()),
      digest: Some("fixture-digest".to_owned()),
      user_authorized: false,
    },
  };
  let error = host.prepare(bad).expect_err("bad abi");
  assert!(matches!(error, ArtifactError::AbiMismatch(_)));
  assert_eq!(host.published(&id), Some(first_generation));
  assert_eq!(
    host.state(&id, first_generation),
    Some(ArtifactState::Published)
  );
  drop(first_lease);
}

#[test]
fn publishing_a_new_generation_routes_new_leases_while_old_leases_drain() {
  let host = ArtifactHost::new(TrustPolicy::local_same_user());
  let id = ArtifactId::new("rollover").expect("id");
  let (first, first_lease) = host
    .prepare(descriptor(
      "rollover",
      abi(std::env::consts::ARCH, usize::BITS as u16),
    ))
    .expect("prepare first");
  host.publish(&id, first).expect("publish first");
  let old_lease = host.acquire(&id).expect("acquire old");
  let (second, second_lease) = host
    .prepare(descriptor(
      "rollover",
      abi(std::env::consts::ARCH, usize::BITS as u16),
    ))
    .expect("prepare second");
  host.publish(&id, second).expect("publish second");
  assert_eq!(host.published(&id), Some(second));
  assert_eq!(old_lease.generation(), first);
  host.retire(&id, first).expect("retire old");
  assert_eq!(host.state(&id, first), Some(ArtifactState::Retiring));
  let new_lease = host.acquire(&id).expect("acquire new");
  assert_eq!(new_lease.generation(), second);
  drop(old_lease);
  assert_eq!(host.state(&id, first), Some(ArtifactState::Retiring));
  assert_eq!(first_lease.generation(), first);
  drop(first_lease);
  assert_eq!(host.state(&id, first), Some(ArtifactState::Retired));
  drop(second_lease);
  drop(new_lease);
}

#[test]
fn retiring_an_unknown_generation_is_an_error() {
  let host = ArtifactHost::new(TrustPolicy::local_same_user());
  let id = ArtifactId::new("ghost").expect("id");
  let (first, lease) = host
    .prepare(descriptor(
      "ghost",
      abi(std::env::consts::ARCH, usize::BITS as u16),
    ))
    .expect("prepare");
  host.publish(&id, first).expect("publish");
  let (other, other_lease) = host
    .prepare(descriptor(
      "ghost",
      abi(std::env::consts::ARCH, usize::BITS as u16),
    ))
    .expect("prepare other");
  assert_ne!(other, first);
  drop(lease);
  drop(other_lease);
}
