//! Test-only accounting of Rust heap requests during receive/decode or a full signing batch.
//! Keep allocator events outside the measured allocations by disabling the hook
//! while it updates its own trace. No tracing during normal tests or signing.
use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
    collections::HashMap,
    ptr::null_mut,
};

use dashmap::DashMap;
use std::{collections::HashSet, sync::Arc};
use svarog_curve25519::Scalar;

use crate::toy_messenger::ToyMessenger;

#[derive(Default)]
struct Trace {
    // Allocation addresses can be reused. Each new allocation gets its own ID.
    live: HashMap<usize, usize>,
    ends_live: Vec<bool>,
    events: Vec<(usize, isize)>,
}

impl Trace {
    fn alloc(&mut self, ptr: *mut u8, size: usize) {
        let id = self.ends_live.len();
        self.ends_live.push(true);
        self.live.insert(ptr as usize, id);
        self.events.push((id, size as isize));
    }

    fn free(&mut self, ptr: *mut u8, size: usize) {
        if let Some(id) = self.live.remove(&(ptr as usize)) {
            self.ends_live[id] = false;
            self.events.push((id, -(size as isize)));
        }
    }

    fn while_active<T>(&mut self, operation: impl FnOnce() -> T) -> T {
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                ACTIVE_TRACE.set(null_mut());
            }
        }

        assert!(ACTIVE_TRACE.replace(self).is_null());
        let _reset = Reset;
        operation()
    }

    fn peak_live_bytes(&self) -> usize {
        let mut live = 0isize;
        let mut peak = 0isize;
        for &(_, delta) in &self.events {
            live += delta;
            peak = peak.max(live);
        }
        peak as usize
    }

    fn peaks(&self) -> (usize, usize) {
        let mut temporary = 0isize;
        let mut temporary_peak = 0isize;
        let mut retained = 0isize;
        for &(id, delta) in &self.events {
            if self.ends_live[id] {
                retained += delta;
            } else {
                temporary += delta;
                temporary_peak = temporary_peak.max(temporary);
            }
        }
        assert_eq!(temporary, 0);
        (temporary_peak as usize, retained as usize)
    }
}

#[derive(Clone, Copy, Default)]
struct Measurements {
    calls: usize,
    temporary_peak: usize,
    largest_retained_result: usize,
}

thread_local! {
    static ACTIVE_TRACE: Cell<*mut Trace> = const { Cell::new(null_mut()) };
    static MEASUREMENTS: Cell<Option<Measurements>> = const { Cell::new(None) };
}

#[global_allocator]
static ALLOCATOR: TracingSystem = TracingSystem;
struct TracingSystem;

fn record(update: impl FnOnce(&mut Trace)) {
    let _ = ACTIVE_TRACE.try_with(|active| {
        let trace = active.get();
        if !trace.is_null() {
            active.set(null_mut());
            // Installed on this thread for one decode or the full signing run.
            // Clearing the slot prevents reentry through the trace's own allocations.
            update(unsafe { &mut *trace });
            active.set(trace);
        }
    });
}

unsafe impl GlobalAlloc for TracingSystem {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            record(|trace| trace.alloc(ptr, layout.size()));
        }
        ptr
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if !ptr.is_null() {
            record(|trace| trace.alloc(ptr, layout.size()));
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        record(|trace| trace.free(ptr, layout.size()));
        unsafe { System.dealloc(ptr, layout) };
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        let new = unsafe { System.realloc(ptr, layout, size) };
        if !new.is_null() {
            record(|trace| {
                if new != ptr {
                    trace.free(ptr, layout.size());
                    trace.alloc(new, size);
                } else if let Some(&id) = trace.live.get(&(ptr as usize)) {
                    trace
                        .events
                        .push((id, size as isize - layout.size() as isize));
                }
            });
        }
        new
    }
}

pub(crate) fn measure_decode<T>(decode: impl FnOnce() -> T) -> T {
    let Some(mut summary) = MEASUREMENTS.get() else {
        return decode();
    };
    let mut trace = Trace::default();
    let result = trace.while_active(decode);
    let (temporary, retained) = trace.peaks();
    summary.calls += 1;
    summary.temporary_peak = summary.temporary_peak.max(temporary);
    summary.largest_retained_result = summary.largest_retained_result.max(retained);
    MEASUREMENTS.set(Some(summary));
    result
}

#[test]
fn temporary_peak_excludes_later_retained_allocation() {
    MEASUREMENTS.set(Some(Measurements::default()));
    let retained = measure_decode(|| {
        let scratch = vec![7u8; 1234];
        std::hint::black_box(&scratch);
        drop(scratch);
        vec![9u8; 4096]
    });
    std::hint::black_box(&retained);
    let result = MEASUREMENTS.take().unwrap();
    assert_eq!(result.temporary_peak, 1234);
    assert_eq!(result.largest_retained_result, 4096);
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "full 2-of-3 batch with per-allocation receive/decode measurement"]
async fn batch20_decode_memory() {
    const BATCH: usize = 20;
    let members = HashSet::from([1, 2, 3]);
    let db = Arc::new(DashMap::new());
    let mut tasks = Vec::new();
    for &i in &members {
        let parties = members.clone();
        let messenger = ToyMessenger::new(db.clone());
        tasks.push(tokio::spawn(async move {
            crate::keygen(
                messenger,
                "decode-memory/keygen".into(),
                parties,
                i,
                2,
                None,
                None,
            )
            .await
            .unwrap()
        }));
    }
    let mut keys = Vec::new();
    for task in tasks {
        keys.push(task.await.unwrap());
    }
    let pubkey = keys[0].public_key();
    let messages: Vec<Vec<u8>> = (0..BATCH).map(|i| vec![i as u8 + 1; 32]).collect();
    let signers = HashSet::from([1, 3]);
    let mut parties = Vec::new();
    // The current-thread scheduler prevents overlap between synchronous decode
    // calls, including when both parties are active in the same signing round.
    MEASUREMENTS.set(Some(Measurements::default()));
    for key in keys.into_iter().filter(|k| signers.contains(&k.i)) {
        let messenger = ToyMessenger::new(db.clone());
        let signers = signers.clone();
        let messages = messages.clone();
        parties.push(tokio::spawn(async move {
            crate::sign_batch(
                messenger,
                "decode-memory/batch".into(),
                signers,
                &key,
                vec![Scalar::default(); BATCH],
                messages,
            )
            .await
            .unwrap()
        }));
    }
    let mut reference = None;
    for party in parties {
        let signatures = party.await.unwrap();
        assert_eq!(signatures.len(), BATCH);
        let mut encoded = Vec::new();
        for (message, signature) in messages.iter().zip(signatures) {
            signature.verify(&pubkey, message).unwrap();
            encoded.push(signature.to_rsv());
        }
        if let Some(first) = reference.as_ref() {
            assert_eq!(&encoded, first);
        } else {
            reference = Some(encoded);
        }
    }
    let results = MEASUREMENTS.take().unwrap();
    assert!(results.temporary_peak > 0 && results.largest_retained_result > 0);
    println!(
        "batch={BATCH} threshold=2/3 signatures_verified={BATCH} matching_parties=2 decode_calls={} temporary_heap_peak_bytes={} largest_single_decode_retained_bytes={}",
        results.calls, results.temporary_peak, results.largest_retained_result
    );
}

#[test]
#[ignore = "tracks live Rust heap allocations across both signers for a 20-message batch"]
fn batch20_signing_peak() {
    const BATCH: usize = 20;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let keys = runtime.block_on(crate::tests::run_keygen(HashSet::from([1, 2, 3]), 2));
    let messages: Vec<_> = (1..=BATCH).map(|i| vec![i as u8; 32]).collect();
    let db = Arc::new(DashMap::new());
    let sign = |key| {
        crate::sign_batch(
            ToyMessenger::new(db.clone()),
            "heap-peak/sign".into(),
            HashSet::from([1, 3]),
            key,
            vec![Scalar::default(); BATCH],
            messages.clone(),
        )
    };
    let first = sign(&keys[0]);
    let third = sign(&keys[2]);
    let mut trace = Trace::default();
    // Track the whole session on one thread, including transport and runtime.
    // Setup, output checks and the trace's own allocations are excluded.
    let (a, b) = trace.while_active(|| runtime.block_on(async { tokio::join!(first, third) }));
    let (a, b) = (a.unwrap(), b.unwrap());
    assert_eq!(a, b);
    assert_eq!(a.len(), BATCH);
    let pk = keys[0].public_key();
    for (signature, message) in a.iter().zip(messages) {
        signature.verify(&pk, &message).unwrap();
    }
    println!(
        "batch={BATCH} threshold=2/3 signing_peak_live_bytes={}",
        trace.peak_live_bytes()
    );
}
