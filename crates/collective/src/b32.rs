//! How people see keys, ids and invites: base32 (RFC 4648, lowercase, no
//! padding) in groups of 5 characters joined by `-`. Reading ignores case,
//! the `-` and spaces, so a key can be typed back in any of these forms.
//! The encoding itself is cryptoxide's, constant time (it reads secret
//! keys' files too).

use cryptoxide::constant_time::base32;

/// Characters between two `-`
pub const GROUP: usize = 5;

/// Base32, no groups (file names, short forms)
pub fn encode(data: &[u8]) -> String {
    let mut out = vec![0; base32::encoded_len_unpadded(data.len())];
    base32::encode_unpadded_slice(data, &mut out);
    out.make_ascii_lowercase();
    String::from_utf8(out).expect("base32 is ascii")
}

/// Base32 in groups: `abcde-fghij-...`
pub fn grouped(data: &[u8]) -> String {
    let plain = encode(data);
    let mut out = String::with_capacity(plain.len() + plain.len() / GROUP);
    for (i, c) in plain.chars().enumerate() {
        if i > 0 && i % GROUP == 0 {
            out.push('-');
        }
        out.push(c);
    }
    out
}

/// Grouped or not, any case; None if it isn't base32 of whole bytes (the
/// unused bits of the last character must be zero: one text per value)
pub fn decode(s: &str) -> Option<Vec<u8>> {
    // the separators out, upper case (what base32 decodes)
    let text: Vec<u8> = s
        .bytes()
        .filter(|c| *c != b'-' && !c.is_ascii_whitespace())
        .map(|c| c.to_ascii_uppercase())
        .collect();
    let len = text.len() * 5 / 8;
    // a length no bytes encode to (a character too many)
    if base32::encoded_len_unpadded(len) != text.len() {
        return None;
    }
    let mut out = vec![0; len];
    base32::decode_unpadded_slice(&text, &mut out).is_true().then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc4648_vectors() {
        for (data, text) in [
            ("", ""),
            ("f", "my"),
            ("fo", "mzxq"),
            ("foo", "mzxw6"),
            ("foob", "mzxw6yq"),
            ("fooba", "mzxw6ytb"),
            ("foobar", "mzxw6ytboi"),
        ] {
            assert_eq!(encode(data.as_bytes()), text);
            assert_eq!(decode(text).unwrap(), data.as_bytes());
            assert_eq!(decode(&text.to_uppercase()).unwrap(), data.as_bytes());
        }
    }

    #[test]
    fn groups() {
        let key = [0xa5u8; 32];
        let g = grouped(&key);
        assert_eq!(g.len(), 52 + 10);
        assert!(g.split('-').take(10).all(|p| p.len() == 5));
        assert_eq!(g.rsplit('-').next().unwrap().len(), 2);
        assert_eq!(decode(&g).unwrap(), key);
        assert_eq!(decode(&encode(&key)).unwrap(), key);
        assert_eq!(decode(&g.to_uppercase().replace('-', " ")).unwrap(), key);
    }

    #[test]
    fn refused() {
        assert_eq!(decode("mzxw1"), None);
        assert_eq!(decode("my======"), None);
        // "f" is "my": "mz" has a non-zero unused bit
        assert_eq!(decode("mz"), None);
        // 3 characters: 15 bits, one byte and 7 left over
        assert_eq!(decode("mzx"), None);
    }
}
