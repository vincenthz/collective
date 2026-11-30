//! Bytes in state files: base64 (RFC 4648, standard alphabet, padded),
//! constant time (cryptoxide's), strict: one text per value.

use cryptoxide::constant_time::base64;

pub fn encode(data: &[u8]) -> String {
    let mut out = vec![0; base64::encoded_len(data.len())];
    base64::encode_slice(data, &mut out);
    String::from_utf8(out).expect("base64 is ascii")
}

/// None if it isn't the padded base64 of some bytes (a symbol out of the
/// alphabet, padding not where it goes, unused bits not zero)
pub fn decode(s: &str) -> Option<Vec<u8>> {
    let s = s.as_bytes();
    if !s.len().is_multiple_of(4) {
        return None;
    }
    // the length, from the padding (anything else wrong, decoding says)
    let pad = s.iter().rev().take(2).take_while(|&&c| c == b'=').count();
    let mut out = vec![0; s.len() / 4 * 3 - pad];
    base64::decode_slice(s, &mut out).is_true().then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc4648_vectors() {
        for (data, text) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(encode(data.as_bytes()), text);
            assert_eq!(decode(text).unwrap(), data.as_bytes());
        }
        let all: Vec<u8> = (0..=255).collect();
        assert_eq!(decode(&encode(&all)).unwrap(), all);
    }

    #[test]
    fn refused() {
        // no padding, too much, out of place
        assert_eq!(decode("Zg"), None);
        assert_eq!(decode("Z==="), None);
        assert_eq!(decode("===="), None);
        assert_eq!(decode("Zg==Zm8="), None);
        // "f" is "Zg==": "Zh==" has a non-zero unused bit
        assert_eq!(decode("Zh=="), None);
        // the URL-safe alphabet, spaces
        assert_eq!(decode("-_8="), None);
        assert_eq!(decode("Zm9 v"), None);
    }
}
