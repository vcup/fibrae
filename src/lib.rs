//! Native artifact fixture exporting init/deinit and an entry counter.

use std::io::Write;
use std::sync::atomic::{AtomicUsize, Ordering};

static INIT_CALLS: AtomicUsize = AtomicUsize::new(0);
static DEINIT_CALLS: AtomicUsize = AtomicUsize::new(0);
static ENTRY_CALLS: AtomicUsize = AtomicUsize::new(0);

#[unsafe(no_mangle)]
pub extern "C" fn around_artifact_init() -> i32 {
  INIT_CALLS.fetch_add(1, Ordering::SeqCst);
  log_event("init");
  if std::env::var("AROUND_ARTIFACT_FAIL_INIT").is_ok() {
    return 1;
  }
  0
}

#[unsafe(no_mangle)]
pub extern "C" fn around_artifact_deinit() {
  DEINIT_CALLS.fetch_add(1, Ordering::SeqCst);
  log_event("deinit");
}

fn log_event(event: &str) {
  let Ok(path) = std::env::var("AROUND_ARTIFACT_EVENT_LOG") else {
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
