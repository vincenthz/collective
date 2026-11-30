//! The part of MessagePack the control messages use, and no more: nil,
//! booleans, unsigned integers, UTF-8 strings, binary, arrays and maps
//! (any of the widths the spec gives each). Negative integers, floats,
//! timestamps and extensions are refused, as are maps of more than
//! [`MAX_FIELDS`] entries, duplicate keys and nesting deeper than
//! [`MAX_DEPTH`].
//!
//! Every length is checked against the bytes left before anything is
//! allocated, so a message can't ask for more memory than its own size.

use std::fmt;

/// Nesting deeper is refused
pub const MAX_DEPTH: usize = 8;
/// A map with more entries is refused (messages have a handful of fields;
/// this bounds the duplicate check)
pub const MAX_FIELDS: usize = 64;

/// Malformed, or not what was expected
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bad;

impl fmt::Display for Bad {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("malformed message")
    }
}

pub type R<T> = std::result::Result<T, Bad>;

// ---- writing

#[derive(Default)]
pub struct Writer {
    pub buf: Vec<u8>,
}

impl Writer {
    /// A length: in the type byte when `fix` allows (its tag, its
    /// largest), else after the 8, 16 or 32-bit form's
    fn head(&mut self, fix: Option<(u8, usize)>, m8: Option<u8>, m16: u8, m32: u8, n: usize) {
        if let Some((tag, _)) = fix.filter(|&(_, max)| n <= max) {
            self.buf.push(tag | n as u8);
        } else if let Some(m8) = m8.filter(|_| n <= 0xff) {
            self.buf.extend_from_slice(&[m8, n as u8]);
        } else if n <= 0xffff {
            self.buf.push(m16);
            self.buf.extend_from_slice(&(n as u16).to_be_bytes());
        } else {
            let n = u32::try_from(n).expect("msgpack: longer than 4 GiB");
            self.buf.push(m32);
            self.buf.extend_from_slice(&n.to_be_bytes());
        }
    }

    pub fn nil(&mut self) {
        self.buf.push(0xc0);
    }

    pub fn bool(&mut self, v: bool) {
        self.buf.push(if v { 0xc3 } else { 0xc2 });
    }

    pub fn uint(&mut self, v: u64) {
        if v < 0x80 {
            self.buf.push(v as u8);
        } else if v <= 0xff {
            self.buf.extend_from_slice(&[0xcc, v as u8]);
        } else if v <= 0xffff {
            self.buf.push(0xcd);
            self.buf.extend_from_slice(&(v as u16).to_be_bytes());
        } else if v <= 0xffff_ffff {
            self.buf.push(0xce);
            self.buf.extend_from_slice(&(v as u32).to_be_bytes());
        } else {
            self.buf.push(0xcf);
            self.buf.extend_from_slice(&v.to_be_bytes());
        }
    }

    pub fn str(&mut self, s: &str) {
        self.head(Some((0xa0, 31)), Some(0xd9), 0xda, 0xdb, s.len());
        self.buf.extend_from_slice(s.as_bytes());
    }

    pub fn bin(&mut self, b: &[u8]) {
        self.head(None, Some(0xc4), 0xc5, 0xc6, b.len());
        self.buf.extend_from_slice(b);
    }

    pub fn array(&mut self, n: usize) {
        self.head(Some((0x90, 15)), None, 0xdc, 0xdd, n);
    }

    pub fn map(&mut self, n: usize) {
        self.head(Some((0x80, 15)), None, 0xde, 0xdf, n);
    }
}

/// A value that can be written
pub trait Write {
    fn write(&self, w: &mut Writer);
}

impl Write for u64 {
    fn write(&self, w: &mut Writer) {
        w.uint(*self)
    }
}

impl Write for bool {
    fn write(&self, w: &mut Writer) {
        w.bool(*self)
    }
}

impl Write for str {
    fn write(&self, w: &mut Writer) {
        w.str(self)
    }
}

impl Write for String {
    fn write(&self, w: &mut Writer) {
        w.str(self)
    }
}

impl Write for Vec<u8> {
    fn write(&self, w: &mut Writer) {
        w.bin(self)
    }
}

impl<const N: usize> Write for [u8; N] {
    fn write(&self, w: &mut Writer) {
        w.bin(self)
    }
}

impl<T: Write> Write for [T] {
    fn write(&self, w: &mut Writer) {
        w.array(self.len());
        for x in self {
            x.write(w);
        }
    }
}

/// An array (a `Vec<u8>` is binary: `u8` is not [`Write`])
impl<T: Write> Write for Vec<T> {
    fn write(&self, w: &mut Writer) {
        self.as_slice().write(w)
    }
}

/// A map: its fields are added with [`Fields::field`], the ones that are
/// `None` left out
pub struct Fields<'a> {
    w: &'a mut Writer,
    at: usize,
    n: usize,
}

impl<'a> Fields<'a> {
    /// A map of at most 15 fields, starting with the tag `key: tag`
    pub fn tagged(w: &'a mut Writer, key: &str, tag: &str) -> Fields<'a> {
        let at = w.buf.len();
        w.buf.push(0x80);
        let mut f = Fields { w, at, n: 0 };
        f.field(key, tag);
        f
    }

    pub fn new(w: &'a mut Writer) -> Fields<'a> {
        let at = w.buf.len();
        w.buf.push(0x80);
        Fields { w, at, n: 0 }
    }

    pub fn field(&mut self, key: &str, v: &(impl Write + ?Sized)) -> &mut Self {
        assert!(self.n < 15, "msgpack: too many fields");
        self.n += 1;
        self.w.buf[self.at] = 0x80 | self.n as u8;
        self.w.str(key);
        v.write(self.w);
        self
    }

    pub fn opt(&mut self, key: &str, v: &Option<impl Write>) -> &mut Self {
        if let Some(v) = v {
            self.field(key, v);
        }
        self
    }
}

// ---- reading

/// Bytes to read from; every read fails cleanly past the end
pub struct Reader<'a> {
    buf: &'a [u8],
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Reader<'a> {
        Reader { buf }
    }

    pub fn left(&self) -> usize {
        self.buf.len()
    }

    fn take(&mut self, n: usize) -> R<&'a [u8]> {
        if self.buf.len() < n {
            return Err(Bad);
        }
        let (a, b) = self.buf.split_at(n);
        self.buf = b;
        Ok(a)
    }

    fn byte(&mut self) -> R<u8> {
        Ok(self.take(1)?[0])
    }

    fn be(&mut self, n: usize) -> R<u64> {
        Ok(self.take(n)?.iter().fold(0, |v, &b| (v << 8) | b as u64))
    }

    fn peek(&self) -> R<u8> {
        self.buf.first().copied().ok_or(Bad)
    }

    /// A length, which `unit` bytes each of its items take at least: it
    /// must fit what is left
    fn len(&mut self, n: u64, unit: usize) -> R<usize> {
        let n = usize::try_from(n).map_err(|_| Bad)?;
        if n.checked_mul(unit).is_none_or(|b| b > self.left()) {
            return Err(Bad);
        }
        Ok(n)
    }

    pub fn is_nil(&self) -> bool {
        self.buf.first() == Some(&0xc0)
    }

    pub fn nil(&mut self) -> R<()> {
        (self.byte()? == 0xc0).then_some(()).ok_or(Bad)
    }

    pub fn bool(&mut self) -> R<bool> {
        match self.byte()? {
            0xc2 => Ok(false),
            0xc3 => Ok(true),
            _ => Err(Bad),
        }
    }

    pub fn uint(&mut self) -> R<u64> {
        match self.byte()? {
            b @ 0x00..=0x7f => Ok(b as u64),
            0xcc => self.be(1),
            0xcd => self.be(2),
            0xce => self.be(4),
            0xcf => self.be(8),
            _ => Err(Bad),
        }
    }

    pub fn str(&mut self) -> R<&'a str> {
        let n = match self.byte()? {
            b @ 0xa0..=0xbf => (b & 0x1f) as u64,
            0xd9 => self.be(1)?,
            0xda => self.be(2)?,
            0xdb => self.be(4)?,
            _ => return Err(Bad),
        };
        let n = self.len(n, 1)?;
        std::str::from_utf8(self.take(n)?).map_err(|_| Bad)
    }

    pub fn bin(&mut self) -> R<&'a [u8]> {
        let n = match self.byte()? {
            0xc4 => self.be(1)?,
            0xc5 => self.be(2)?,
            0xc6 => self.be(4)?,
            _ => return Err(Bad),
        };
        let n = self.len(n, 1)?;
        self.take(n)
    }

    /// The number of items of an array
    pub fn array(&mut self) -> R<usize> {
        let n = match self.byte()? {
            b @ 0x90..=0x9f => (b & 0x0f) as u64,
            0xdc => self.be(2)?,
            0xdd => self.be(4)?,
            _ => return Err(Bad),
        };
        self.len(n, 1)
    }

    /// The number of entries of a map
    pub fn map(&mut self) -> R<usize> {
        let n = match self.byte()? {
            b @ 0x80..=0x8f => (b & 0x0f) as u64,
            0xde => self.be(2)?,
            0xdf => self.be(4)?,
            _ => return Err(Bad),
        };
        if n > MAX_FIELDS as u64 {
            return Err(Bad);
        }
        self.len(n, 2)
    }

    /// Past one value, checking that it is well-formed; `depth` is how
    /// deep it is
    fn skip(&mut self, depth: usize) -> R<()> {
        if depth > MAX_DEPTH {
            return Err(Bad);
        }
        match self.peek()? {
            0xc0 => self.nil(),
            0xc2 | 0xc3 => self.bool().map(drop),
            0x00..=0x7f | 0xcc..=0xcf => self.uint().map(drop),
            0xa0..=0xbf | 0xd9..=0xdb => self.str().map(drop),
            0xc4..=0xc6 => self.bin().map(drop),
            0x90..=0x9f | 0xdc | 0xdd => {
                for _ in 0..self.array()? {
                    self.skip(depth + 1)?;
                }
                Ok(())
            }
            0x80..=0x8f | 0xde | 0xdf => Map::read_at(self, depth).map(drop),
            _ => Err(Bad),
        }
    }

    /// One whole value, and nothing after it
    pub fn whole<T: Read<'a>>(buf: &'a [u8]) -> R<T> {
        let mut r = Reader::new(buf);
        // checked all through first: depth, every length, every map
        r.skip(0)?;
        if r.left() != 0 {
            return Err(Bad);
        }
        T::read(&mut Reader::new(buf))
    }
}

/// A value that can be read
pub trait Read<'a>: Sized {
    fn read(r: &mut Reader<'a>) -> R<Self>;
}

impl Read<'_> for u64 {
    fn read(r: &mut Reader<'_>) -> R<u64> {
        r.uint()
    }
}

impl Read<'_> for bool {
    fn read(r: &mut Reader<'_>) -> R<bool> {
        r.bool()
    }
}

impl Read<'_> for String {
    fn read(r: &mut Reader<'_>) -> R<String> {
        r.str().map(String::from)
    }
}

impl Read<'_> for Vec<u8> {
    fn read(r: &mut Reader<'_>) -> R<Vec<u8>> {
        r.bin().map(<[u8]>::to_vec)
    }
}

/// Exactly N bytes of binary
impl<const N: usize> Read<'_> for [u8; N] {
    fn read(r: &mut Reader<'_>) -> R<[u8; N]> {
        r.bin()?.try_into().map_err(|_| Bad)
    }
}

/// An array (a `Vec<u8>` is binary: `u8` is not [`Read`])
impl<'a, T: Read<'a>> Read<'a> for Vec<T> {
    fn read(r: &mut Reader<'a>) -> R<Vec<T>> {
        // the length was checked against what is left: one byte an item
        let n = r.array()?;
        let mut v = Vec::with_capacity(n);
        for _ in 0..n {
            v.push(T::read(r)?);
        }
        Ok(v)
    }
}

/// A map's entries, by key: the values are read as they are asked for,
/// those not asked for are ignored
pub struct Map<'a> {
    fields: Vec<(&'a str, &'a [u8])>,
}

impl<'a> Map<'a> {
    fn read_at(r: &mut Reader<'a>, depth: usize) -> R<Map<'a>> {
        let n = r.map()?;
        let mut fields: Vec<(&'a str, &'a [u8])> = Vec::with_capacity(n);
        for _ in 0..n {
            let k = r.str()?;
            if fields.iter().any(|(f, _)| *f == k) {
                return Err(Bad);
            }
            let start = r.buf;
            r.skip(depth + 1)?;
            fields.push((k, &start[..start.len() - r.left()]));
        }
        Ok(Map { fields })
    }

    fn value(&self, key: &str) -> Option<Reader<'a>> {
        self.fields
            .iter()
            .find(|(k, _)| *k == key)
            .map(|(_, v)| Reader::new(v))
    }

    /// A field that must be there
    pub fn req<T: Read<'a>>(&self, key: &str) -> R<T> {
        self.opt(key)?.ok_or(Bad)
    }

    /// A field that may be missing, or nil
    pub fn opt<T: Read<'a>>(&self, key: &str) -> R<Option<T>> {
        match self.value(key) {
            Some(r) if r.is_nil() => Ok(None),
            Some(mut r) => T::read(&mut r).map(Some),
            None => Ok(None),
        }
    }

    /// A field that may be missing, or nil, for its default
    pub fn or_default<T: Read<'a> + Default>(&self, key: &str) -> R<T> {
        Ok(self.opt(key)?.unwrap_or_default())
    }

    /// The string a map is tagged with (`t` in a message)
    pub fn tag(&self, key: &str) -> R<&'a str> {
        self.value(key).ok_or(Bad)?.str()
    }
}

impl<'a> Read<'a> for Map<'a> {
    fn read(r: &mut Reader<'a>) -> R<Map<'a>> {
        // the depth was checked when the whole message was
        Map::read_at(r, 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes(f: impl FnOnce(&mut Writer)) -> Vec<u8> {
        let mut w = Writer::default();
        f(&mut w);
        w.buf
    }

    #[test]
    fn uints() {
        for (v, len) in [
            (0, 1),
            (127, 1),
            (128, 2),
            (255, 2),
            (256, 3),
            (65535, 3),
            (65536, 5),
            (u32::MAX as u64, 5),
            (u32::MAX as u64 + 1, 9),
            (u64::MAX, 9),
        ] {
            let b = bytes(|w| w.uint(v));
            assert_eq!(b.len(), len, "{v}");
            assert_eq!(Reader::whole::<u64>(&b), Ok(v));
        }
        // wider than needed is still a uint
        assert_eq!(Reader::whole::<u64>(&[0xcd, 0, 5]), Ok(5));
        // negative, float: refused
        assert!(Reader::whole::<u64>(&[0xff]).is_err());
        assert!(Reader::whole::<u64>(&[0xd0, 1]).is_err());
        assert!(Reader::whole::<u64>(&[0xcb, 0, 0, 0, 0, 0, 0, 0, 0]).is_err());
    }

    #[test]
    fn strings_and_bins() {
        for n in [0, 31, 32, 255, 256, 65535, 65536] {
            let s = "x".repeat(n);
            let b = bytes(|w| w.str(&s));
            assert_eq!(Reader::whole::<String>(&b).unwrap(), s);
            let v = vec![7u8; n];
            let b = bytes(|w| w.bin(&v));
            assert_eq!(Reader::whole::<Vec<u8>>(&b).unwrap(), v);
        }
        assert_eq!(bytes(|w| w.bin(&[])), [0xc4, 0]);
        assert_eq!(bytes(|w| w.bin(&[1])), [0xc4, 1, 1]);
        assert!(Reader::whole::<[u8; 2]>(&[0xc4, 1, 1]).is_err());
        assert_eq!(Reader::whole::<[u8; 1]>(&[0xc4, 1, 1]), Ok([1]));
        // not UTF-8
        assert!(Reader::whole::<String>(&[0xa1, 0xff]).is_err());
        // a str is not a bin, nor the other way
        assert!(Reader::whole::<Vec<u8>>(&[0xa1, b'a']).is_err());
        assert!(Reader::whole::<String>(&[0xc4, 1, b'a']).is_err());
        // longer than what is there
        assert!(Reader::whole::<Vec<u8>>(&[0xc6, 0xff, 0xff, 0xff, 0xff, 0]).is_err());
    }

    #[test]
    fn arrays() {
        for n in [0, 15, 16, 70000] {
            let v: Vec<u64> = (0..n).collect();
            let b = bytes(|w| v.write(w));
            assert_eq!(Reader::whole::<Vec<u64>>(&b).unwrap(), v);
        }
        // a huge count, few bytes: refused before allocating
        assert!(Reader::whole::<Vec<u64>>(&[0xdd, 0xff, 0xff, 0xff, 0xff, 0]).is_err());
        // trailing bytes
        assert!(Reader::whole::<Vec<u64>>(&[0x91, 1, 2]).is_err());
    }

    #[test]
    fn maps() {
        let b = bytes(|w| {
            Fields::tagged(w, "t", "x")
                .field("a", &5u64)
                .opt("b", &None::<u64>)
                .field("c", &vec!["s".to_string()])
                .field("d", &true);
        });
        let m = Reader::whole::<Map>(&b).unwrap();
        assert_eq!(m.tag("t"), Ok("x"));
        assert_eq!(m.req::<u64>("a"), Ok(5));
        assert_eq!(m.opt::<u64>("b"), Ok(None));
        assert!(m.req::<u64>("b").is_err());
        assert_eq!(m.or_default::<u64>("b"), Ok(0));
        assert_eq!(m.req::<Vec<String>>("c"), Ok(vec!["s".into()]));
        assert_eq!(m.req::<bool>("d"), Ok(true));
        // the wrong type
        assert!(m.req::<String>("a").is_err());
        // nil is missing
        let b = bytes(|w| {
            Fields::new(w).field("a", &5u64);
        });
        let mut b2 = b.clone();
        *b2.last_mut().unwrap() = 0xc0;
        assert_eq!(Reader::whole::<Map>(&b2).unwrap().opt::<u64>("a"), Ok(None));
        // duplicate keys
        assert!(Reader::whole::<Map>(&[0x82, 0xa1, b'a', 1, 0xa1, b'a', 2]).is_err());
        // keys are strings
        assert!(Reader::whole::<Map>(&[0x81, 1, 1]).is_err());
        // too many entries
        let mut big = vec![0xde, 0, MAX_FIELDS as u8 + 1];
        for i in 0..=MAX_FIELDS {
            big.extend_from_slice(&bytes(|w| w.str(&i.to_string())));
            big.push(0);
        }
        assert!(Reader::whole::<Map>(&big).is_err());
        // unknown fields of any (known) type are skipped, but checked
        let b = [
            0x82, 0xa1, b'a', 1, 0xa1, b'z', 0x92, 0x81, 0xa1, b'q', 0xc0, 0xc4, 0,
        ];
        assert_eq!(Reader::whole::<Map>(&b).unwrap().req::<u64>("a"), Ok(1));
        let mut b2 = b;
        b2[10] = 0xc1; // never used
        assert!(Reader::whole::<Map>(&b2).is_err());
    }

    #[test]
    fn depth() {
        let nest = |d: usize| {
            let mut b = vec![0x91; d];
            b.push(0);
            b
        };
        assert!(Reader::new(&nest(MAX_DEPTH)).skip(0).is_ok());
        assert!(Reader::new(&nest(MAX_DEPTH + 1)).skip(0).is_err());
        // refused long before the stack runs out
        assert!(Reader::new(&nest(100_000)).skip(0).is_err());
    }

    #[test]
    fn garbage() {
        let mut x = 12345u32;
        for len in 0..300 {
            let g: Vec<u8> = (0..len)
                .map(|_| {
                    x = x.wrapping_mul(1103515245).wrapping_add(12345);
                    (x >> 16) as u8
                })
                .collect();
            let _ = Reader::whole::<Map>(&g);
            let _ = Reader::whole::<Vec<u64>>(&g);
        }
    }
}
