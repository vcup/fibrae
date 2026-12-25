//! Artifact host lifecycle tests with a real cdylib fixture (ADR-0008).

#![expect(clippy::expect_used, reason = "test assertions use expect")]

use std::path::PathBuf;

use fibrae_artifacts::{
  AbiDescriptor, ArtifactDescriptor, ArtifactError, ArtifactHost, ArtifactId, ArtifactSource,
  ArtifactState, TrustPolicy,
};

fn fixture_path() -> PathBuf {
  // Respect an alternate cargo target directory (`CARGO_TARGET_DIR`, or the
  // target dir selected by `--target-dir`/config) so the fixture is found when
  // tests run outside the default in-tree target. The current test executable
  // lives in `<target>/<profile>/deps`, which is the most reliable anchor.
  let mut target_dir = std::env::current_exe().expect("current exe");
  assert!(target_dir.pop(), "deps dir");
  let profile = target_dir
    .file_name()
    .map(|name| name.to_os_string())
    .unwrap_or_default();
  assert!(target_dir.pop(), "profile dir");
  let target_dir = if std::env::var_os("CARGO_TARGET_DIR").is_some() {
    target_dir
  } else {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let default = dir
      .parent()
      .expect("crates dir")
      .parent()
      .expect("workspace root")
      .join("target");
    if default.join(&profile).exists() {
      default
    } else {
      target_dir
    }
  };
  let candidates = [
    target_dir
      .join(&profile)
      .join("libfibrae_artifacts_test_fixture.so"),
    target_dir
      .join(&profile)
      .join("deps")
      .join("libfibrae_artifacts_test_fixture.so"),
    target_dir
      .join(&profile)
      .join("libfibrae_artifacts_test_fixture.dylib"),
    target_dir
      .join(&profile)
      .join("deps")
      .join("libfibrae_artifacts_test_fixture.dylib"),
    target_dir
      .join(&profile)
      .join("fibrae_artifacts_test_fixture.dll"),
    target_dir
      .join(&profile)
      .join("deps")
      .join("fibrae_artifacts_test_fixture.dll"),
  ];
  candidates
    .into_iter()
    .find(|path| path.exists())
    .unwrap_or_else(|| {
      panic!("artifact fixture not built; run `cargo build -p fibrae-artifacts-test-fixture`")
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
  let _guard = serialize();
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
  let _guard = serialize();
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
  let _guard = serialize();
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
  let _guard = serialize();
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
  let _guard = serialize();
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
  let _guard = serialize();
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

static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn serialize() -> std::sync::MutexGuard<'static, ()> {
  ENV_LOCK
    .lock()
    .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn event_log_path(name: &str) -> PathBuf {
  let dir = std::env::temp_dir().join(format!("around-artifacts-{name}-{}", std::process::id()));
  let _ = std::fs::create_dir_all(&dir);
  let path = dir.join("events.log");
  let _ = std::fs::remove_file(&path);
  path
}

fn events(path: &std::path::Path) -> Vec<String> {
  std::fs::read_to_string(path)
    .unwrap_or_default()
    .lines()
    .map(str::to_owned)
    .collect()
}

#[test]
fn deinit_runs_only_after_the_last_lease_is_released() {
  let _guard = serialize();
  let log = event_log_path("deinit_order");
  // SAFETY: tests in this process run single-threaded for this fixture log
  // and clean up the variable before returning.
  unsafe { std::env::set_var("FIBRAE_ARTIFACT_EVENT_LOG", &log) };
  let host = ArtifactHost::new(TrustPolicy::local_same_user());
  let id = ArtifactId::new("lifecycle").expect("id");
  let (generation, prepare_lease) = host
    .prepare(descriptor(
      "lifecycle",
      abi(std::env::consts::ARCH, usize::BITS as u16),
    ))
    .expect("prepare");
  assert_eq!(events(&log), vec!["init".to_owned()]);
  host.publish(&id, generation).expect("publish");
  let lease_a = host.acquire(&id).expect("lease a");
  let lease_b = host.acquire(&id).expect("lease b");
  host.retire(&id, generation).expect("retire");
  assert_eq!(events(&log), vec!["init".to_owned()]);
  drop(lease_a);
  assert_eq!(events(&log), vec!["init".to_owned()]);
  drop(lease_b);
  assert_eq!(events(&log), vec!["init".to_owned()]);
  drop(prepare_lease);
  assert_eq!(events(&log), vec!["init".to_owned(), "deinit".to_owned()]);
  assert_eq!(host.state(&id, generation), Some(ArtifactState::Retired));
  unsafe { std::env::remove_var("FIBRAE_ARTIFACT_EVENT_LOG") };
}

#[test]
fn failed_init_leaves_no_generation_and_does_not_touch_published_state() {
  let _guard = ENV_LOCK.lock().expect("env lock");
  let log = event_log_path("init_failure");
  unsafe { std::env::set_var("FIBRAE_ARTIFACT_EVENT_LOG", &log) };
  unsafe { std::env::set_var("FIBRAE_ARTIFACT_FAIL_INIT", "1") };
  let host = ArtifactHost::new(TrustPolicy::local_same_user());
  let id = ArtifactId::new("failing").expect("id");
  let error = host
    .prepare(descriptor(
      "failing",
      abi(std::env::consts::ARCH, usize::BITS as u16),
    ))
    .expect_err("init failure");
  assert!(matches!(error, ArtifactError::InitFailed(_)));
  assert_eq!(events(&log), vec!["init".to_owned()]);
  assert!(host.artifact_ids().is_empty());
  assert_eq!(host.published(&id), None);
  unsafe { std::env::remove_var("FIBRAE_ARTIFACT_FAIL_INIT") };
  unsafe { std::env::remove_var("FIBRAE_ARTIFACT_EVENT_LOG") };
}

#[test]
fn a_resident_generation_can_be_republished_as_rollback() {
  let _guard = serialize();
  let host = ArtifactHost::new(TrustPolicy::local_same_user());
  let id = ArtifactId::new("rollback").expect("id");
  let (first, first_lease) = host
    .prepare(descriptor(
      "rollback",
      abi(std::env::consts::ARCH, usize::BITS as u16),
    ))
    .expect("prepare first");
  host.publish(&id, first).expect("publish first");
  let (second, second_lease) = host
    .prepare(descriptor(
      "rollback",
      abi(std::env::consts::ARCH, usize::BITS as u16),
    ))
    .expect("prepare second");
  host.publish(&id, second).expect("publish second");
  assert_eq!(host.published(&id), Some(second));
  host.publish(&id, first).expect("rollback to first");
  assert_eq!(host.published(&id), Some(first));
  let lease = host.acquire(&id).expect("acquire rolled-back");
  assert_eq!(lease.generation(), first);
  assert_eq!(host.unloaded(&id, first), Some(false));
  drop(lease);
  drop(first_lease);
  drop(second_lease);
}

#[test]
fn unloaded_is_reported_after_the_last_lease_completes_retirement() {
  let _guard = serialize();
  let host = ArtifactHost::new(TrustPolicy::local_same_user());
  let id = ArtifactId::new("unloaded-report").expect("id");
  let (generation, prepare_lease) = host
    .prepare(descriptor(
      "unloaded-report",
      abi(std::env::consts::ARCH, usize::BITS as u16),
    ))
    .expect("prepare");
  assert_eq!(host.unloaded(&id, generation), Some(false));
  host.publish(&id, generation).expect("publish");
  host.retire(&id, generation).expect("retire");
  assert_eq!(host.unloaded(&id, generation), Some(false));
  drop(prepare_lease);
  assert_eq!(host.unloaded(&id, generation), Some(true));
  assert_eq!(host.state(&id, generation), Some(ArtifactState::Retired));
}

#[test]
fn a_lease_can_resolve_symbols_without_holding_the_host_lock() {
  let _guard = serialize();
  let host = ArtifactHost::new(TrustPolicy::local_same_user());
  let id = ArtifactId::new("symbols").expect("id");
  let (generation, lease) = host
    .prepare(descriptor(
      "symbols",
      abi(std::env::consts::ARCH, usize::BITS as u16),
    ))
    .expect("prepare");
  let value = lease
    .with_library(|library| {
      let symbol = unsafe { library.get::<unsafe extern "C" fn() -> usize>(b"fixture_entry\0") }
        .expect("fixture_entry symbol");
      let function = *symbol;
      unsafe { function() }
    })
    .expect("with_library");
  assert_eq!(value, 42);
  host.publish(&id, generation).expect("publish");
  host.retire(&id, generation).expect("retire");
  drop(lease);
  assert!(lease_unavailable(&host, &id, generation));
}

fn lease_unavailable(
  host: &ArtifactHost,
  id: &ArtifactId,
  generation: fibrae_artifacts::ArtifactGeneration,
) -> bool {
  let retired = host.state(id, generation) == Some(ArtifactState::Retired);
  retired && host.unloaded(id, generation) == Some(true)
}

#[test]
fn acquire_at_rejects_a_retiring_generation_and_accepts_a_published_one() {
  let _guard = serialize();
  let host = ArtifactHost::new(TrustPolicy::local_same_user());
  let id = ArtifactId::new("pinned").expect("id");
  let (generation, prepare_lease) = host
    .prepare(descriptor(
      "pinned",
      abi(std::env::consts::ARCH, usize::BITS as u16),
    ))
    .expect("prepare");
  let error = host
    .acquire_at(&id, generation)
    .expect_err("prepared generation cannot be acquired");
  assert!(matches!(error, ArtifactError::NoPublishedGeneration(_)));
  host.publish(&id, generation).expect("publish");
  let pinned = host.acquire_at(&id, generation).expect("acquire pinned");
  assert_eq!(pinned.generation(), generation);
  host.retire(&id, generation).expect("retire");
  let error = host
    .acquire_at(&id, generation)
    .expect_err("retiring generation cannot be acquired");
  assert!(matches!(error, ArtifactError::NoPublishedGeneration(_)));
  drop(pinned);
  drop(prepare_lease);
  assert_eq!(host.state(&id, generation), Some(ArtifactState::Retired));
}
