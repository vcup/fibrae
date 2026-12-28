//! Artifact host code-handle tests with a real cdylib fixture.

#![expect(clippy::expect_used, reason = "test assertions use expect")]

use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use fibrae_artifacts::{
  AbiDescriptor, ArtifactDescriptor, ArtifactError, ArtifactHost, ArtifactId, ArtifactSource,
  ArtifactStatus, CodeHandle, TrustPolicy,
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

fn good_abi() -> AbiDescriptor {
  AbiDescriptor {
    version: AbiDescriptor::CURRENT,
    interface: "fibrae.fixture".to_owned(),
    target: std::env::consts::ARCH.to_owned(),
    pointer_width: usize::BITS as u16,
  }
}

fn abi(target: &str, pointer_width: u16) -> AbiDescriptor {
  AbiDescriptor {
    version: AbiDescriptor::CURRENT,
    interface: "fibrae.fixture".to_owned(),
    target: target.to_owned(),
    pointer_width,
  }
}

fn descriptor(id: &str, version: &str, abi: AbiDescriptor) -> ArtifactDescriptor {
  ArtifactDescriptor {
    id: ArtifactId::new(id).expect("valid id"),
    version: version.to_owned(),
    abi,
    source: ArtifactSource {
      path: Some(fixture_path()),
      digest: Some("fixture-digest".to_owned()),
      user_authorized: false,
    },
  }
}

fn fixture_descriptor(id: &str, version: &str) -> ArtifactDescriptor {
  descriptor(id, version, good_abi())
}

fn call_fixture_entry(handle: &CodeHandle) -> usize {
  let address = handle
    .symbol_address(b"fixture_entry\0")
    .expect("fixture_entry symbol");
  let function =
    unsafe { std::mem::transmute::<*const c_void, unsafe extern "C" fn() -> usize>(address) };
  unsafe { function() }
}

static ENV_LOCK: Mutex<()> = Mutex::new(());

fn serialize() -> MutexGuard<'static, ()> {
  ENV_LOCK
    .lock()
    .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn event_log_path(name: &str) -> PathBuf {
  let dir = std::env::temp_dir().join(format!("fibrae-artifacts-{name}-{}", std::process::id()));
  let _ = std::fs::create_dir_all(&dir);
  let path = dir.join("events.log");
  let _ = std::fs::remove_file(&path);
  path
}

fn events(path: &Path) -> Vec<String> {
  std::fs::read_to_string(path)
    .unwrap_or_default()
    .lines()
    .map(str::to_owned)
    .collect()
}

#[test]
fn trust_policy_rejects_before_loading_and_initialization() {
  let _guard = serialize();
  let log = event_log_path("trust_denied");
  // SAFETY: tests in this binary serialize on `ENV_LOCK` and remove the
  // variable before returning.
  unsafe { std::env::set_var("FIBRAE_ARTIFACT_EVENT_LOG", &log) };

  let host = ArtifactHost::new(TrustPolicy {
    allowed_digests: vec!["only-this-digest".to_owned()],
    require_user_authorization: false,
  });
  let error = host
    .load(fixture_descriptor("trusted", "0.1.0"))
    .expect_err("trust denial");
  assert!(matches!(error, ArtifactError::TrustDenied(_)));
  assert!(events(&log).is_empty());
  assert!(host.artifact_ids().is_empty());
  assert_eq!(host.handles(&ArtifactId::new("trusted").expect("id")), 0);

  let host = ArtifactHost::new(TrustPolicy {
    allowed_digests: Vec::new(),
    require_user_authorization: true,
  });
  let error = host
    .load(fixture_descriptor("unauthorized", "0.1.0"))
    .expect_err("authorization required");
  assert!(matches!(error, ArtifactError::TrustDenied(_)));
  assert!(events(&log).is_empty());

  let mut authorized = fixture_descriptor("authorized", "0.1.0");
  authorized.source.user_authorized = true;
  let handle = host.load(authorized).expect("authorized load");
  assert_eq!(events(&log), vec!["init".to_owned()]);
  handle.release().expect("release");
  assert_eq!(events(&log), vec!["init".to_owned(), "deinit".to_owned()]);
  // SAFETY: see above.
  unsafe { std::env::remove_var("FIBRAE_ARTIFACT_EVENT_LOG") };
}

#[test]
fn abi_mismatch_is_rejected_before_initialization() {
  let _guard = serialize();
  let log = event_log_path("abi_mismatch");
  // SAFETY: tests in this binary serialize on `ENV_LOCK` and remove the
  // variable before returning.
  unsafe { std::env::set_var("FIBRAE_ARTIFACT_EVENT_LOG", &log) };
  let host = ArtifactHost::new(TrustPolicy::local_same_user());

  let bad_width = descriptor(
    "bad-width",
    "0.1.0",
    abi(std::env::consts::ARCH, (usize::BITS as u16) + 1),
  );
  let error = host.load(bad_width).expect_err("pointer width mismatch");
  assert!(matches!(error, ArtifactError::AbiMismatch(_)));

  let bad_target = descriptor(
    "bad-target",
    "0.1.0",
    abi("not-a-target", usize::BITS as u16),
  );
  let error = host.load(bad_target).expect_err("target mismatch");
  assert!(matches!(error, ArtifactError::AbiMismatch(_)));

  assert!(events(&log).is_empty());
  assert!(host.artifact_ids().is_empty());
  // SAFETY: see above.
  unsafe { std::env::remove_var("FIBRAE_ARTIFACT_EVENT_LOG") };
}

#[test]
fn failed_init_leaves_nothing_loaded() {
  let _guard = serialize();
  let log = event_log_path("init_failure");
  // SAFETY: tests in this binary serialize on `ENV_LOCK` and remove the
  // variables before returning.
  unsafe { std::env::set_var("FIBRAE_ARTIFACT_EVENT_LOG", &log) };
  unsafe { std::env::set_var("FIBRAE_ARTIFACT_FAIL_INIT", "1") };
  let host = ArtifactHost::new(TrustPolicy::local_same_user());
  let id = ArtifactId::new("failing").expect("id");

  let error = host
    .load(fixture_descriptor("failing", "0.1.0"))
    .expect_err("init failure");
  assert!(matches!(error, ArtifactError::InitFailed(_)));
  assert_eq!(events(&log), vec!["init".to_owned()]);
  assert!(host.artifact_ids().is_empty());
  assert_eq!(host.handles(&id), 0);
  assert!(!host.release_failed(&id));
  assert!(host.status(&id).is_empty());

  // SAFETY: see above.
  unsafe { std::env::remove_var("FIBRAE_ARTIFACT_FAIL_INIT") };
  let handle = host
    .load(fixture_descriptor("failing", "0.1.0"))
    .expect("load after failed init");
  assert_eq!(events(&log), vec!["init".to_owned(), "init".to_owned()]);
  handle.release().expect("release");
  assert_eq!(
    events(&log),
    vec!["init".to_owned(), "init".to_owned(), "deinit".to_owned()]
  );
  // SAFETY: see above.
  unsafe { std::env::remove_var("FIBRAE_ARTIFACT_EVENT_LOG") };
}

#[test]
fn load_registers_code_and_returns_an_owned_handle() {
  let _guard = serialize();
  let log = event_log_path("load_register");
  // SAFETY: tests in this binary serialize on `ENV_LOCK` and remove the
  // variable before returning.
  unsafe { std::env::set_var("FIBRAE_ARTIFACT_EVENT_LOG", &log) };
  let host = ArtifactHost::new(TrustPolicy::local_same_user());
  let id = ArtifactId::new("fixture").expect("id");
  let descriptor = fixture_descriptor("fixture", "0.1.0");

  let handle = host.load(descriptor.clone()).expect("load fixture");
  assert_eq!(handle.id(), &id);
  assert_eq!(handle.version(), "0.1.0");
  assert_eq!(handle.descriptor(), &descriptor);
  assert_eq!(host.handles(&id), 1);
  assert_eq!(host.artifact_ids(), vec![id.clone()]);
  let expected = vec![ArtifactStatus {
    id: id.clone(),
    version: "0.1.0".to_owned(),
    handles: 1,
    release_failed: false,
  }];
  assert_eq!(host.status(&id), expected);
  assert_eq!(host.loaded(&id), expected);
  assert!(!host.release_failed(&id));
  assert_eq!(events(&log), vec!["init".to_owned()]);

  handle.release().expect("release");
  // SAFETY: see above.
  unsafe { std::env::remove_var("FIBRAE_ARTIFACT_EVENT_LOG") };
}

#[test]
fn cloning_a_handle_keeps_the_code_mapped_until_the_last_handle_is_released() {
  let _guard = serialize();
  let log = event_log_path("handle_clone");
  // SAFETY: tests in this binary serialize on `ENV_LOCK` and remove the
  // variable before returning.
  unsafe { std::env::set_var("FIBRAE_ARTIFACT_EVENT_LOG", &log) };
  let host = ArtifactHost::new(TrustPolicy::local_same_user());
  let id = ArtifactId::new("clone").expect("id");

  let handle = host
    .load(fixture_descriptor("clone", "0.1.0"))
    .expect("load fixture");
  let clone = handle.clone();
  assert_eq!(host.handles(&id), 2);
  assert_eq!(host.status(&id)[0].handles, 2);
  assert_eq!(call_fixture_entry(&clone), 42);

  handle.release().expect("release first handle");
  assert_eq!(host.handles(&id), 1);
  assert_eq!(events(&log), vec!["init".to_owned()]);
  assert_eq!(call_fixture_entry(&clone), 42);

  clone.release().expect("release last handle");
  assert_eq!(host.handles(&id), 0);
  assert_eq!(events(&log), vec!["init".to_owned(), "deinit".to_owned()]);
  assert!(host.artifact_ids().is_empty());
  assert!(host.status(&id).is_empty());
  assert!(!host.release_failed(&id));
  // SAFETY: see above.
  unsafe { std::env::remove_var("FIBRAE_ARTIFACT_EVENT_LOG") };
}

#[test]
fn dropping_the_last_handle_releases_the_code() {
  let _guard = serialize();
  let log = event_log_path("handle_drop");
  // SAFETY: tests in this binary serialize on `ENV_LOCK` and remove the
  // variable before returning.
  unsafe { std::env::set_var("FIBRAE_ARTIFACT_EVENT_LOG", &log) };
  let host = ArtifactHost::new(TrustPolicy::local_same_user());
  let id = ArtifactId::new("drop").expect("id");

  let handle = host
    .load(fixture_descriptor("drop", "0.1.0"))
    .expect("load fixture");
  let clone = handle.clone();
  assert_eq!(host.handles(&id), 2);
  drop(clone);
  assert_eq!(host.handles(&id), 1);
  assert_eq!(events(&log), vec!["init".to_owned()]);
  drop(handle);
  assert_eq!(host.handles(&id), 0);
  assert_eq!(events(&log), vec!["init".to_owned(), "deinit".to_owned()]);
  assert!(host.status(&id).is_empty());
  assert!(!host.release_failed(&id));
  // SAFETY: see above.
  unsafe { std::env::remove_var("FIBRAE_ARTIFACT_EVENT_LOG") };
}

#[test]
fn symbols_resolve_through_a_handle_without_the_host() {
  let _guard = serialize();
  let host = ArtifactHost::new(TrustPolicy::local_same_user());
  let handle = host
    .load(fixture_descriptor("symbols", "0.1.0"))
    .expect("load fixture");

  assert_eq!(call_fixture_entry(&handle), 42);
  let error = handle
    .symbol_address(b"fibrae_missing_symbol\0")
    .expect_err("missing symbol");
  assert!(matches!(error, ArtifactError::MissingSymbol(_)));

  let clone = handle.clone();
  drop(handle);
  assert_eq!(call_fixture_entry(&clone), 42);
  clone.release().expect("release");
}

#[test]
fn handles_resolve_symbols_while_the_host_is_queried() {
  let _guard = serialize();
  let host = Arc::new(ArtifactHost::new(TrustPolicy::local_same_user()));
  let handle = host
    .load(fixture_descriptor("concurrent", "0.1.0"))
    .expect("load fixture");
  let query_host = Arc::clone(&host);
  let query_id = handle.id().clone();
  let querier = std::thread::spawn(move || {
    for _ in 0..1000 {
      let _ = query_host.handles(&query_id);
      let _ = query_host.status(&query_id);
      let _ = query_host.artifact_ids();
    }
  });
  for _ in 0..1000 {
    assert_eq!(call_fixture_entry(&handle), 42);
  }
  querier.join().expect("querier");
  handle.release().expect("release");
}

#[test]
fn multiple_versions_of_an_artifact_are_tracked_independently() {
  let _guard = serialize();
  let log = event_log_path("multiple_versions");
  // SAFETY: tests in this binary serialize on `ENV_LOCK` and remove the
  // variable before returning.
  unsafe { std::env::set_var("FIBRAE_ARTIFACT_EVENT_LOG", &log) };
  let host = ArtifactHost::new(TrustPolicy::local_same_user());
  let id = ArtifactId::new("versioned").expect("id");

  let first = host
    .load(fixture_descriptor("versioned", "0.1.0"))
    .expect("load first version");
  let second = host
    .load(fixture_descriptor("versioned", "0.2.0"))
    .expect("load second version");
  assert_eq!(host.handles(&id), 2);
  let status = host.status(&id);
  assert_eq!(
    status,
    vec![
      ArtifactStatus {
        id: id.clone(),
        version: "0.1.0".to_owned(),
        handles: 1,
        release_failed: false,
      },
      ArtifactStatus {
        id: id.clone(),
        version: "0.2.0".to_owned(),
        handles: 1,
        release_failed: false,
      },
    ]
  );
  assert_eq!(events(&log), vec!["init".to_owned(), "init".to_owned()]);

  first.release().expect("release first version");
  assert_eq!(host.handles(&id), 1);
  assert_eq!(
    host.status(&id),
    vec![ArtifactStatus {
      id: id.clone(),
      version: "0.2.0".to_owned(),
      handles: 1,
      release_failed: false,
    }]
  );
  assert_eq!(
    events(&log),
    vec!["init".to_owned(), "init".to_owned(), "deinit".to_owned()]
  );

  second.release().expect("release second version");
  assert!(host.status(&id).is_empty());
  assert_eq!(
    events(&log),
    vec![
      "init".to_owned(),
      "init".to_owned(),
      "deinit".to_owned(),
      "deinit".to_owned(),
    ]
  );
  // SAFETY: see above.
  unsafe { std::env::remove_var("FIBRAE_ARTIFACT_EVENT_LOG") };
}

#[test]
fn load_rejects_an_empty_version_a_missing_path_and_a_missing_library() {
  let _guard = serialize();
  let log = event_log_path("invalid_descriptor");
  // SAFETY: tests in this binary serialize on `ENV_LOCK` and remove the
  // variable before returning.
  unsafe { std::env::set_var("FIBRAE_ARTIFACT_EVENT_LOG", &log) };
  let host = ArtifactHost::new(TrustPolicy::local_same_user());

  let error = host
    .load(fixture_descriptor("empty-version", ""))
    .expect_err("empty version");
  assert!(matches!(error, ArtifactError::InvalidDescriptor(_)));

  let mut missing_path = fixture_descriptor("missing-path", "0.1.0");
  missing_path.source.path = None;
  let error = host.load(missing_path).expect_err("missing path");
  assert!(matches!(error, ArtifactError::LoadFailed(_)));

  let mut nonexistent = fixture_descriptor("nonexistent", "0.1.0");
  nonexistent.source.path = Some(PathBuf::from("/nonexistent/fibrae-fixture.so"));
  let error = host.load(nonexistent).expect_err("missing library");
  assert!(matches!(error, ArtifactError::LoadFailed(_)));

  assert!(events(&log).is_empty());
  assert!(host.artifact_ids().is_empty());
  // SAFETY: see above.
  unsafe { std::env::remove_var("FIBRAE_ARTIFACT_EVENT_LOG") };
}

#[test]
fn artifacts_are_tracked_per_identity() {
  let _guard = serialize();
  let log = event_log_path("per_identity");
  // SAFETY: tests in this binary serialize on `ENV_LOCK` and remove the
  // variable before returning.
  unsafe { std::env::set_var("FIBRAE_ARTIFACT_EVENT_LOG", &log) };
  let host = ArtifactHost::new(TrustPolicy::local_same_user());
  let first_id = ArtifactId::new("first").expect("id");
  let second_id = ArtifactId::new("second").expect("id");

  let first = host
    .load(fixture_descriptor("first", "0.1.0"))
    .expect("load first");
  let second = host
    .load(fixture_descriptor("second", "0.1.0"))
    .expect("load second");
  assert_eq!(host.handles(&first_id), 1);
  assert_eq!(host.handles(&second_id), 1);
  assert_eq!(
    host.artifact_ids(),
    vec![first_id.clone(), second_id.clone()]
  );

  first.release().expect("release first");
  assert_eq!(host.handles(&first_id), 0);
  assert_eq!(host.handles(&second_id), 1);
  assert!(host.status(&first_id).is_empty());
  assert_eq!(host.status(&second_id).len(), 1);
  assert_eq!(
    events(&log),
    vec!["init".to_owned(), "init".to_owned(), "deinit".to_owned()]
  );

  second.release().expect("release second");
  assert!(host.artifact_ids().is_empty());
  // SAFETY: see above.
  unsafe { std::env::remove_var("FIBRAE_ARTIFACT_EVENT_LOG") };
}

// --- multi-plugin provider entries -------------------------------------

fn provider_entry(handle: &CodeHandle, symbol: &[u8]) -> fibrae_abi::ProviderEntryV1 {
  let address = handle
    .symbol_address(symbol)
    .expect("provider entry symbol");
  let entry = unsafe { std::mem::transmute::<*const c_void, fibrae_abi::ProviderEntryFn>(address) };
  let descriptor = unsafe { entry() };
  assert!(!descriptor.is_null());
  let descriptor = unsafe { *descriptor };
  assert_eq!(descriptor.version, fibrae_abi::PROVIDER_ENTRY_VERSION);
  assert!(descriptor.size as usize >= std::mem::size_of::<fibrae_abi::ProviderEntryV1>());
  descriptor
}

fn encode_config(value: &fibrae_abi::GenericValue) -> Vec<u8> {
  fibrae_abi::encode_generic(value)
}

fn read_error(error: &fibrae_abi::AbiString, entry: &fibrae_abi::ProviderEntryV1) -> String {
  let text = String::from_utf8_lossy(unsafe { error.as_bytes() }).into_owned();
  if !error.ptr.is_null() {
    unsafe { (entry.free_string)(error.ptr, error.len) };
  }
  text
}

struct LoadedProvider {
  entry: fibrae_abi::ProviderEntryV1,
  handle: *mut c_void,
}

impl LoadedProvider {
  fn load(code: &CodeHandle, symbol: &[u8], config: &fibrae_abi::GenericValue) -> Self {
    let entry = provider_entry(code, symbol);
    let bytes = encode_config(config);
    let mut handle: *mut c_void = std::ptr::null_mut();
    let mut error = fibrae_abi::AbiString::empty();
    let status = unsafe {
      (entry.load)(
        fibrae_abi::ByteSlice::from_slice(&bytes),
        &raw mut handle,
        &raw mut error,
      )
    };
    assert_eq!(
      status,
      fibrae_abi::STATUS_OK,
      "load error: {}",
      read_error(&error, &entry)
    );
    assert!(!handle.is_null());
    Self { entry, handle }
  }

  fn configure(&self, config: &fibrae_abi::GenericValue) -> Result<(), String> {
    let bytes = encode_config(config);
    let mut error = fibrae_abi::AbiString::empty();
    let status = unsafe {
      (self.entry.configure)(
        self.handle,
        fibrae_abi::ByteSlice::from_slice(&bytes),
        &raw mut error,
      )
    };
    if status == fibrae_abi::STATUS_OK {
      Ok(())
    } else {
      Err(read_error(&error, &self.entry))
    }
  }

  fn reload(&self, config: &fibrae_abi::GenericValue) -> Result<(), String> {
    let bytes = encode_config(config);
    let mut error = fibrae_abi::AbiString::empty();
    let status = unsafe {
      (self.entry.reload)(
        self.handle,
        fibrae_abi::ByteSlice::from_slice(&bytes),
        &raw mut error,
      )
    };
    if status == fibrae_abi::STATUS_OK {
      Ok(())
    } else {
      Err(read_error(&error, &self.entry))
    }
  }

  fn observe(&self) -> (String, u32) {
    let mut observation = fibrae_abi::ProviderObservationV1 {
      state: fibrae_abi::AbiString::empty(),
      flags: 0,
    };
    let mut error = fibrae_abi::AbiString::empty();
    let status = unsafe { (self.entry.observe)(self.handle, &raw mut observation, &raw mut error) };
    assert_eq!(
      status,
      fibrae_abi::STATUS_OK,
      "observe error: {}",
      read_error(&error, &self.entry)
    );
    let state = String::from_utf8_lossy(unsafe { observation.state.as_bytes() }).into_owned();
    if !observation.state.ptr.is_null() {
      unsafe { (self.entry.free_string)(observation.state.ptr, observation.state.len) };
    }
    (state, observation.flags)
  }

  fn release(self) -> Result<(), String> {
    let mut error = fibrae_abi::AbiString::empty();
    let status = unsafe { (self.entry.release)(self.handle, &raw mut error) };
    if status == fibrae_abi::STATUS_OK {
      Ok(())
    } else {
      Err(read_error(&error, &self.entry))
    }
  }
}

fn behavior(label: &str) -> fibrae_abi::GenericValue {
  fibrae_abi::GenericValue::Mapping(vec![
    (
      "label".to_owned(),
      fibrae_abi::GenericValue::String(label.to_owned()),
    ),
    ("enabled".to_owned(), fibrae_abi::GenericValue::Bool(true)),
  ])
}

fn behavior_with(
  label: &str,
  key: &str,
  value: fibrae_abi::GenericValue,
) -> fibrae_abi::GenericValue {
  let mut entries = vec![
    (
      "label".to_owned(),
      fibrae_abi::GenericValue::String(label.to_owned()),
    ),
    ("enabled".to_owned(), fibrae_abi::GenericValue::Bool(true)),
  ];
  entries.push((key.to_owned(), value));
  fibrae_abi::GenericValue::Mapping(entries)
}

fn integer(value: i64) -> fibrae_abi::GenericValue {
  fibrae_abi::GenericValue::Integer(value)
}

fn instance_config(instances: &[(&str, fibrae_abi::GenericValue)]) -> fibrae_abi::GenericValue {
  fibrae_abi::GenericValue::Mapping(
    instances
      .iter()
      .map(|(id, config)| ((*id).to_owned(), config.clone()))
      .collect(),
  )
}

fn array_config(items: &[fibrae_abi::GenericValue]) -> fibrae_abi::GenericValue {
  fibrae_abi::GenericValue::Sequence(items.to_vec())
}

#[test]
fn the_fixture_exports_three_provider_entries_alongside_init_and_deinit() {
  let _guard = serialize();
  let log = event_log_path("provider_entries");
  // SAFETY: tests in this binary serialize on `ENV_LOCK` and remove the
  // variable before returning.
  unsafe { std::env::set_var("FIBRAE_ARTIFACT_EVENT_LOG", &log) };
  let host = ArtifactHost::new(TrustPolicy::local_same_user());
  let code = host
    .load(fixture_descriptor("multi", "0.1.0"))
    .expect("load fixture");
  assert_eq!(events(&log), vec!["init".to_owned()]);

  let alpha = provider_entry(&code, b"fibrae_provider_v1_alpha\0");
  let beta = provider_entry(&code, b"fibrae_provider_v1_beta\0");
  let gamma = provider_entry(&code, b"fibrae_provider_v1_gamma\0");
  assert_eq!(alpha.version, beta.version);
  assert_eq!(beta.version, gamma.version);

  let alpha = LoadedProvider::load(&code, b"fibrae_provider_v1_alpha\0", &behavior("alpha"));
  let (state, flags) = alpha.observe();
  assert_eq!(state, "loaded:alpha");
  assert_eq!(flags, 0);
  alpha.release().expect("release alpha");

  let beta = LoadedProvider::load(
    &code,
    b"fibrae_provider_v1_beta\0",
    &instance_config(&[("left", behavior("left")), ("right", behavior("right"))]),
  );
  let (state, _) = beta.observe();
  assert_eq!(state, "loaded:left,right");
  beta.release().expect("release beta");

  let gamma = LoadedProvider::load(
    &code,
    b"fibrae_provider_v1_gamma\0",
    &array_config(&[behavior("first"), behavior("second")]),
  );
  let (state, _) = gamma.observe();
  assert_eq!(state, "loaded:first,second");
  gamma.release().expect("release gamma");

  assert_eq!(
    events(&log),
    vec![
      "init".to_owned(),
      "load:alpha".to_owned(),
      "release:alpha".to_owned(),
      "load:beta".to_owned(),
      "release:beta".to_owned(),
      "load:gamma".to_owned(),
      "release:gamma".to_owned(),
    ]
  );
  code.release().expect("release code");
  assert_eq!(
    events(&log),
    vec![
      "init".to_owned(),
      "load:alpha".to_owned(),
      "release:alpha".to_owned(),
      "load:beta".to_owned(),
      "release:beta".to_owned(),
      "load:gamma".to_owned(),
      "release:gamma".to_owned(),
      "deinit".to_owned(),
    ]
  );
  // SAFETY: see above.
  unsafe { std::env::remove_var("FIBRAE_ARTIFACT_EVENT_LOG") };
}

#[test]
fn provider_configure_applies_in_place_and_fails_when_requested() {
  let _guard = serialize();
  let host = ArtifactHost::new(TrustPolicy::local_same_user());
  let code = host
    .load(fixture_descriptor("configure", "0.1.0"))
    .expect("load fixture");

  let provider = LoadedProvider::load(
    &code,
    b"fibrae_provider_v1_beta\0",
    &instance_config(&[("a", behavior("a"))]),
  );
  assert_eq!(provider.observe().0, "loaded:a");

  provider
    .configure(&instance_config(&[
      ("a", behavior("a")),
      ("b", behavior("b")),
    ]))
    .expect("configure");
  assert_eq!(provider.observe().0, "loaded:a,b");

  let error = provider
    .configure(&behavior_with(
      "a",
      "fail_configure",
      fibrae_abi::GenericValue::Bool(true),
    ))
    .expect_err("configure failure");
  assert!(!error.is_empty());
  assert_eq!(provider.observe().0, "loaded:a,b");

  provider.release().expect("release");
  code.release().expect("release code");
}

#[test]
fn provider_reload_advances_one_step_per_observe_call() {
  let _guard = serialize();
  let host = ArtifactHost::new(TrustPolicy::local_same_user());
  let code = host
    .load(fixture_descriptor("reload", "0.1.0"))
    .expect("load fixture");

  let provider = LoadedProvider::load(&code, b"fibrae_provider_v1_alpha\0", &behavior("old"));
  let next = fibrae_abi::GenericValue::Mapping(vec![
    (
      "label".to_owned(),
      fibrae_abi::GenericValue::String("new".to_owned()),
    ),
    ("enabled".to_owned(), fibrae_abi::GenericValue::Bool(true)),
    ("new_ready_after".to_owned(), integer(2)),
    ("old_ready_after".to_owned(), integer(3)),
  ]);
  provider.reload(&next).expect("reload");

  let (state, flags) = provider.observe();
  assert_eq!(state, "reloading:step=1,new=0,old=0");
  assert_eq!(flags, 0);
  let (state, flags) = provider.observe();
  assert_eq!(state, "reloading:step=2,new=1,old=0");
  assert_eq!(flags, fibrae_abi::OBSERVATION_NEW_READY);
  let (state, flags) = provider.observe();
  assert_eq!(state, "loaded:new");
  assert_eq!(
    flags,
    fibrae_abi::OBSERVATION_NEW_READY | fibrae_abi::OBSERVATION_OLD_READY
  );
  let (state, flags) = provider.observe();
  assert_eq!(state, "loaded:new");
  assert_eq!(flags, 0);

  // A reload handoff is pending until both readiness flags are observed.
  provider
    .reload(&behavior_with("next", "old_ready_after", integer(2)))
    .expect("reload");
  assert!(provider.release().is_err());

  code.release().expect("release code");
}

#[test]
fn provider_reload_reports_failure_and_keeps_the_old_configuration() {
  let _guard = serialize();
  let host = ArtifactHost::new(TrustPolicy::local_same_user());
  let code = host
    .load(fixture_descriptor("reload_failure", "0.1.0"))
    .expect("load fixture");

  let provider = LoadedProvider::load(&code, b"fibrae_provider_v1_alpha\0", &behavior("stable"));
  let error = provider
    .reload(&behavior_with(
      "bad",
      "fail_reload",
      fibrae_abi::GenericValue::Bool(true),
    ))
    .expect_err("reload failure");
  assert!(!error.is_empty());
  let (state, flags) = provider.observe();
  assert_eq!(state, "loaded:stable");
  assert_eq!(flags, fibrae_abi::OBSERVATION_FAILED);

  provider.release().expect("release");
  code.release().expect("release code");
}

#[test]
fn provider_reports_restart_required_and_failed_release() {
  let _guard = serialize();
  let host = ArtifactHost::new(TrustPolicy::local_same_user());
  let code = host
    .load(fixture_descriptor("restart", "0.1.0"))
    .expect("load fixture");

  let provider = LoadedProvider::load(
    &code,
    b"fibrae_provider_v1_alpha\0",
    &behavior_with(
      "restart",
      "restart_required",
      fibrae_abi::GenericValue::Bool(true),
    ),
  );
  let (_, flags) = provider.observe();
  assert_eq!(flags, fibrae_abi::OBSERVATION_RESTART_REQUIRED);

  let failing = LoadedProvider::load(
    &code,
    b"fibrae_provider_v1_gamma\0",
    &array_config(&[behavior_with(
      "failing",
      "fail_release",
      fibrae_abi::GenericValue::Bool(true),
    )]),
  );
  assert!(failing.release().is_err());

  provider.release().expect("release provider");
  code.release().expect("release code");
}

#[test]
fn provider_load_reports_malformed_configuration_as_an_abi_error() {
  let _guard = serialize();
  let host = ArtifactHost::new(TrustPolicy::local_same_user());
  let code = host
    .load(fixture_descriptor("malformed_config", "0.1.0"))
    .expect("load fixture");

  let entry = provider_entry(&code, b"fibrae_provider_v1_alpha\0");
  let bytes = [0xffu8, 0x00];
  let mut handle: *mut c_void = std::ptr::null_mut();
  let mut error = fibrae_abi::AbiString::empty();
  let status = unsafe {
    (entry.load)(
      fibrae_abi::ByteSlice::from_slice(&bytes),
      &raw mut handle,
      &raw mut error,
    )
  };
  assert_eq!(status, fibrae_abi::STATUS_ERROR);
  assert!(handle.is_null());
  let message = read_error(&error, &entry);
  assert!(message.contains("invalid configuration"), "{message}");

  // A dictionary provider rejects an array-shaped configuration.
  let entry = provider_entry(&code, b"fibrae_provider_v1_beta\0");
  let bytes = encode_config(&array_config(&[behavior("not-a-dictionary")]));
  let mut handle: *mut c_void = std::ptr::null_mut();
  let mut error = fibrae_abi::AbiString::empty();
  let status = unsafe {
    (entry.load)(
      fibrae_abi::ByteSlice::from_slice(&bytes),
      &raw mut handle,
      &raw mut error,
    )
  };
  assert_eq!(status, fibrae_abi::STATUS_ERROR);
  assert!(handle.is_null());
  let message = read_error(&error, &entry);
  assert!(message.contains("dictionary"), "{message}");

  code.release().expect("release code");
}
