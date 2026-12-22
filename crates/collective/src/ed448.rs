//! RFC 8032 Ed448 (pure Ed448, with optional context) built on
//! `eccoxide::curve::curve448` (edwards448) and `cryptoxide` SHAKE256.

use cryptoxide::hashing::shake::Context256;
use eccoxide::curve::curve448::{FieldElement, Point, Scalar};
use eccoxide::curve::field::Sign;
use hiss::zeroize::zeroize_array;

pub const SEED_SIZE: usize = 57;
pub const PUBLIC_KEY_SIZE: usize = 57;
pub const SIGNATURE_SIZE: usize = 114;

/// A validated 57-byte Ed448 public key
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Ed448PublicKey {
    bytes: [u8; PUBLIC_KEY_SIZE],
}

impl std::fmt::Debug for Ed448PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Ed448PublicKey")
            .field(&crate::b32::encode(&self.bytes)[..8].to_string())
            .finish()
    }
}

impl Ed448PublicKey {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        let arr: [u8; PUBLIC_KEY_SIZE] = bytes
            .try_into()
            .map_err(|_| format!("an Ed448 public key is 57 bytes, not {}", bytes.len()))?;
        let p = decode_point(&arr).ok_or_else(|| "invalid Ed448 public key".to_string())?;
        if p.is_small_order() {
            return Err("not a usable Ed448 key (small-order point)".into());
        }
        Ok(Self { bytes: arr })
    }

    pub fn as_bytes(&self) -> &[u8; PUBLIC_KEY_SIZE] {
        &self.bytes
    }

    /// RFC 8032 §5.2.7 Ed448 verification (empty context)
    pub fn verify(&self, msg: &[u8], sig: &[u8; SIGNATURE_SIZE]) -> bool {
        self.verify_with_context(msg, b"", sig)
    }

    /// RFC 8032 §5.2.7 Ed448 verification with context (0..=255 bytes)
    pub fn verify_with_context(&self, msg: &[u8], ctx: &[u8], sig: &[u8; SIGNATURE_SIZE]) -> bool {
        if ctx.len() > 255 || sig[113] != 0 {
            return false;
        }
        let Some(a) = decode_point(&self.bytes) else {
            return false;
        };
        let Some(r) = decode_point(&sig[..57]) else {
            return false;
        };
        // S must be strictly less than q (canonical)
        let Some(s) = decode_canonical_scalar(&sig[57..113]) else {
            return false;
        };
        let k = hash_to_scalar(ctx, &sig[..57], &self.bytes, msg);
        // Cofactored verification: [4]([S]B - R - [k]A) == IDENTITY
        let diff = Point::double_scalar_mul_base_vartime(&s, &(-k), &a) - r;
        diff.mul_by_cofactor().is_identity()
    }
}

/// An Ed448 private key (57-byte seed), wiped on drop
pub struct Ed448PrivateKey {
    seed: [u8; SEED_SIZE],
    scalar: Scalar,
    prefix: [u8; 57],
    public: Ed448PublicKey,
}

impl Drop for Ed448PrivateKey {
    fn drop(&mut self) {
        zeroize_array(&mut self.seed);
        zeroize_array(&mut self.prefix);
        self.scalar = Scalar::zero();
    }
}

impl Clone for Ed448PrivateKey {
    fn clone(&self) -> Self {
        Self::from_seed(self.seed)
    }
}

impl Ed448PrivateKey {
    pub fn from_seed(seed: [u8; SEED_SIZE]) -> Self {
        let mut h = [0u8; 114];
        let mut xof = Context256::new();
        xof.update_mut(&seed);
        xof.finalize_xof().fill(&mut h);

        let mut s_bytes = [0u8; 57];
        s_bytes.copy_from_slice(&h[..57]);
        s_bytes[0] &= 0xfc;
        s_bytes[55] |= 0x80;
        s_bytes[56] = 0x00;

        let mut wide = [0u8; 112];
        wide[..56].copy_from_slice(&s_bytes[..56]);
        let scalar = Scalar::init_from_wide_bytes_le(wide);
        zeroize_array(&mut wide);
        zeroize_array(&mut s_bytes);

        let mut prefix = [0u8; 57];
        prefix.copy_from_slice(&h[57..114]);
        zeroize_array(&mut h);

        let a = Point::mul_base(&scalar);
        let public = Ed448PublicKey {
            bytes: encode_point(&a),
        };
        Self {
            seed,
            scalar,
            prefix,
            public,
        }
    }

    pub fn seed(&self) -> &[u8; SEED_SIZE] {
        &self.seed
    }

    pub fn public_key(&self) -> &Ed448PublicKey {
        &self.public
    }

    /// RFC 8032 §5.2.6 Ed448 signature (empty context)
    pub fn sign(&self, msg: &[u8]) -> [u8; SIGNATURE_SIZE] {
        self.sign_with_context(msg, b"")
    }

    /// RFC 8032 §5.2.6 Ed448 signature with context (0..=255 bytes)
    pub fn sign_with_context(&self, msg: &[u8], ctx: &[u8]) -> [u8; SIGNATURE_SIZE] {
        assert!(ctx.len() <= 255, "Ed448 context exceeds 255 bytes");
        let mut r_hash = [0u8; 114];
        let mut xof = Context256::new();
        update_dom4(&mut xof, ctx);
        xof.update_mut(&self.prefix);
        xof.update_mut(msg);
        xof.finalize_xof().fill(&mut r_hash);

        let r = reduce_114_le(&r_hash);
        zeroize_array(&mut r_hash);

        let r_point = Point::mul_base(&r);
        let r_bytes = encode_point(&r_point);

        let k = hash_to_scalar(ctx, &r_bytes, &self.public.bytes, msg);
        let s = r + k * self.scalar.clone();

        let mut sig = [0u8; SIGNATURE_SIZE];
        sig[..57].copy_from_slice(&r_bytes);
        s.to_slice_le(&mut sig[57..113]);
        sig[113] = 0;
        sig
    }
}

fn update_dom4(xof: &mut Context256, ctx: &[u8]) {
    xof.update_mut(b"SigEd448");
    xof.update_mut(&[0u8, ctx.len() as u8]);
    xof.update_mut(ctx);
}

fn hash_to_scalar(ctx: &[u8], r_bytes: &[u8], pk_bytes: &[u8], msg: &[u8]) -> Scalar {
    let mut h = [0u8; 114];
    let mut xof = Context256::new();
    update_dom4(&mut xof, ctx);
    xof.update_mut(r_bytes);
    xof.update_mut(pk_bytes);
    xof.update_mut(msg);
    xof.finalize_xof().fill(&mut h);
    reduce_114_le(&h)
}

/// Exact constant-time reduction of a 114-byte little-endian integer modulo q
fn reduce_114_le(bytes: &[u8; 114]) -> Scalar {
    let mut lo_buf = [0u8; 112];
    lo_buf.copy_from_slice(&bytes[..112]);
    let lo = Scalar::init_from_wide_bytes_le(lo_buf);

    // 2^896 = 2^384 * 2^512
    let mut b512 = [0u8; 112];
    b512[64] = 1;
    let two_512 = Scalar::init_from_wide_bytes_le(b512);

    let mut hi_shifted = [0u8; 112];
    hi_shifted[48] = bytes[112];
    hi_shifted[49] = bytes[113];
    let hi_384 = Scalar::init_from_wide_bytes_le(hi_shifted);

    lo + hi_384 * two_512
}

fn encode_point(p: &Point) -> [u8; PUBLIC_KEY_SIZE] {
    let (y, sign) = p.compress();
    let mut out = [0u8; PUBLIC_KEY_SIZE];
    y.to_slice_le(&mut out[..56]);
    out[56] = match sign {
        Sign::Negative => 0x80,
        Sign::Positive => 0x00,
    };
    out
}

fn decode_point(bytes: &[u8]) -> Option<Point> {
    if bytes.len() != PUBLIC_KEY_SIZE || bytes[56] & 0x7f != 0 {
        return None;
    }
    let y = FieldElement::from_slice_le(&bytes[..56])?;
    // Ensure y was canonical (< p)
    let mut canon = [0u8; 56];
    y.to_slice_le(&mut canon);
    if canon != bytes[..56] {
        return None;
    }
    let sign = if bytes[56] & 0x80 != 0 {
        Sign::Negative
    } else {
        Sign::Positive
    };
    Point::decompress(&y, sign)
}

fn decode_canonical_scalar(bytes: &[u8]) -> Option<Scalar> {
    let s = Scalar::from_slice_le(bytes)?;
    let mut canon = [0u8; 56];
    s.to_slice_le(&mut canon);
    (canon == bytes).then_some(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// Official RFC 8032 Section 7.4 test vectors for Ed448
    #[test]
    fn rfc8032_vectors() {
        // Test 1: empty message, empty context
        let sk: [u8; 57] = unhex(
            "6c82a562cb808d10d632be89c8513ebf6c929f34ddfa8c9f63c9960ef6e348a3\
             528c8a3fcc2f044e39a3fc5b94492f8f032e7549a20098f95b",
        )
        .try_into()
        .unwrap();
        let expected_pk = unhex(
            "5fd7449b59b461fd2ce787ec616ad46a1da1342485a70e1f8a0ea75d80e96778\
             edf124769b46c7061bd6783df1e50f6cd1fa1abeafe8256180",
        );
        let expected_sig = unhex(
            "533a37f6bbe457251f023c0d88f976ae2dfb504a843e34d2074fd823d41a591f\
             2b233f034f628281f2fd7a22ddd47d7828c59bd0a21bfd3980ff0d2028d4b18a\
             9df63e006c5d1c2d345b925d8dc00b4104852db99ac5c7cdda8530a113a0f4db\
             b61149f05a7363268c71d95808ff2e652600",
        );

        let key = Ed448PrivateKey::from_seed(sk);
        assert_eq!(key.public_key().as_bytes().as_slice(), expected_pk.as_slice());
        let sig = key.sign(b"");
        assert_eq!(sig.as_slice(), expected_sig.as_slice());
        assert!(key.public_key().verify(b"", &sig));
        assert!(!key.public_key().verify(b"x", &sig));

        // Test 2: 1-byte message 0x03, empty context
        let sk2: [u8; 57] = unhex(
            "c4eab05d357007c632f3dbb48489924d552b08fe0c353a0d4a1f00acda2c463a\
             fbea67c5e8d2877c5e3bc397a659949ef8021e954e0a12274e",
        )
        .try_into()
        .unwrap();
        let expected_pk2 = unhex(
            "43ba28f430cdff456ae531545f7ecd0ac834a55d9358c0372bfa0c6c6798c086\
             6aea01eb00742802b8438ea4cb82169c235160627b4c3a9480",
        );
        let expected_sig2 = unhex(
            "26b8f91727bd62897af15e41eb43c377efb9c610d48f2335cb0bd0087810f435\
             2541b143c4b981b7e18f62de8ccdf633fc1bf037ab7cd779805e0dbcc0aae1cb\
             cee1afb2e027df36bc04dcecbf154336c19f0af7e0a6472905e799f1953d2a0f\
             f3348ab21aa4adafd1d234441cf807c03a00",
        );
        let key2 = Ed448PrivateKey::from_seed(sk2);
        assert_eq!(key2.public_key().as_bytes().as_slice(), expected_pk2.as_slice());
        let sig2 = key2.sign(&[0x03]);
        assert_eq!(sig2.as_slice(), expected_sig2.as_slice());
        assert!(key2.public_key().verify(&[0x03], &sig2));

        // Test 3: 1-byte message 0x03, context "foo"
        let expected_sig3 = unhex(
            "d4f8f6131770dd46f40867d6fd5d5055de43541f8c5e35abbcd001b32a89f7d2\
             151f7647f11d8ca2ae279fb842d607217fce6e042f6815ea000c85741de5c8da\
             1144a6a1aba7f96de42505d7a7298524fda538fccbbb754f578c1cad10d54d0d\
             5428407e85dcbc98a49155c13764e66c3c00",
        );
        let sig3 = key2.sign_with_context(&[0x03], b"foo");
        assert_eq!(sig3.as_slice(), expected_sig3.as_slice());
        assert!(key2.public_key().verify_with_context(&[0x03], b"foo", &sig3));
        assert!(!key2.public_key().verify(&[0x03], &sig3));

        // Reject non-canonical S (high byte non-zero)
        let mut bad = sig;
        bad[113] = 1;
        assert!(!key.public_key().verify(b"", &bad));
    }
}
