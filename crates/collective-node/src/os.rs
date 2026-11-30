//! What the sans-IO protocol takes from the system, here taken: random
//! bytes from the OS (getrandom) and the wall clock. A failing OS random
//! source is not something to carry on without: it panics.

use std::time::{SystemTime, UNIX_EPOCH};

pub fn random<const N: usize>() -> [u8; N] {
    let mut b = [0; N];
    getrandom::fill(&mut b).expect("OS random source");
    b
}

/// Unix time, in milliseconds
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
