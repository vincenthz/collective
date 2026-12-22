//! Randomness, from bytes the caller gives: nothing here asks the system.
//!
//! What is made once takes its random bytes as an array (a key, an invite's
//! token, a handshake's ephemeral key). What keeps running (a [`Core`],
//! a call to the relay, the relay) takes a 32-byte seed when it is made and
//! draws from a [`Random`] on it: BLAKE2b (512-bit), keyed, in counter mode,
//! its key replaced at every draw (fast key erasure), so what was drawn can't
//! be found again from its state.
//!
//! [`Core`]: crate::core::Core

use cryptoxide::hashing::blake2b::ContextDyn;
use hiss::rand_core::{Infallible, TryCryptoRng, TryRng};
use hiss::zeroize::zeroize_array;

/// The size of a seed
pub const SEED: usize = 32;

/// A generator on a seed (which must be random: from the OS, say)
pub struct Random {
    key: [u8; 64],
}

impl Drop for Random {
    fn drop(&mut self) {
        zeroize_array(&mut self.key);
    }
}

impl std::fmt::Debug for Random {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Random")
    }
}

impl Random {
    pub fn new(seed: [u8; SEED]) -> Random {
        let mut key = [0u8; 64];
        ContextDyn::new_keyed(64, &seed)
            .update(b"collective rng init 1")
            .finalize_at(&mut key);
        Random { key }
    }

    fn block(&self, tag: u8, counter: u64) -> [u8; 64] {
        let mut out = [0u8; 64];
        ContextDyn::new_keyed(64, &self.key)
            .update(&[tag])
            .update(&counter.to_le_bytes())
            .finalize_at(&mut out);
        out
    }

    pub fn fill(&mut self, dest: &mut [u8]) {
        let next = self.block(0, 0);
        for (i, chunk) in dest.chunks_mut(64).enumerate() {
            let mut b = self.block(1, i as u64);
            chunk.copy_from_slice(&b[..chunk.len()]);
            zeroize_array(&mut b);
        }
        self.key = next;
    }

    pub fn bytes<const N: usize>(&mut self) -> [u8; N] {
        let mut b = [0; N];
        self.fill(&mut b);
        b
    }

    pub fn vec(&mut self, len: usize) -> Vec<u8> {
        let mut b = vec![0; len];
        self.fill(&mut b);
        b
    }

    pub fn u32(&mut self) -> u32 {
        u32::from_le_bytes(self.bytes())
    }

    /// A generator of its own (for a session), apart from this one
    pub fn fork(&mut self) -> Random {
        Random::new(self.bytes())
    }
}

/// A `CryptoRng` adapter over `&mut Random` (or owned `Random`) for hiss
/// handshakes and ML-DSA signing.
pub(crate) struct RandomRng(pub(crate) Random);

impl TryRng for RandomRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        Ok(self.0.u32())
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        Ok(u64::from_le_bytes(self.0.bytes()))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        self.0.fill(dst);
        Ok(())
    }
}

impl TryCryptoRng for RandomRng {}

/// The given bytes, once: for hiss, which draws a handshake's ephemeral
/// key from a `CryptoRng`. Drawing more than they are is a bug.
pub(crate) struct Given<const N: usize> {
    bytes: [u8; N],
    used: usize,
}

impl<const N: usize> Given<N> {
    pub(crate) fn new(bytes: [u8; N]) -> Self {
        Given { bytes, used: 0 }
    }
}

impl<const N: usize> TryRng for Given<N> {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut b = [0; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut b = [0; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        let end = self.used + dst.len();
        assert!(end <= N, "more random bytes drawn than given");
        dst.copy_from_slice(&self.bytes[self.used..end]);
        self.used = end;
        Ok(())
    }
}

impl<const N: usize> TryCryptoRng for Given<N> {}

impl<const N: usize> Drop for Given<N> {
    fn drop(&mut self) {
        zeroize_array(&mut self.bytes);
    }
}

/// For tests: random bytes from the OS
#[cfg(test)]
pub(crate) fn os<const N: usize>() -> [u8; N] {
    let mut b = [0; N];
    getrandom::fill(&mut b).unwrap();
    b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn draws() {
        let mut a = Random::new([7; 32]);
        let mut b = Random::new([7; 32]);
        let x: [u8; 80] = a.bytes();
        assert_eq!(x, b.bytes::<80>());
        // never the same twice
        assert_ne!(a.bytes::<32>(), Random::new([7; 32]).bytes::<32>());
        assert_ne!(&x[..32], &x[8..40]);
        let mut f = a.fork();
        assert_ne!(f.bytes::<16>(), a.bytes::<16>());
    }
}
