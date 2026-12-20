//! Native artifact fixture exporting init/deinit and an entry counter.

use std::sync::atomic::{AtomicUsize, Ordering};

static INIT_CALLS: AtomicUsize = AtomicUsize::new(0);
static DEINIT_CALLS: AtomicUsize = AtomicUsize::new(0);
static ENTRY_CALLS: AtomicUsize = AtomicUsize::new(0);

#[unsafe(no_mangle)]
pub extern "C" fn around_artifact_init() -> i32 {
  INIT_CALLS.fetch_add(1, Ordering::SeqCst);
  0
}

#[unsafe(no_mangle)]
pub extern "C" fn around_artifact_deinit() {
  DEINIT_CALLS.fetch_add(1, Ordering::SeqCst);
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
