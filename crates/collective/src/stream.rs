//! The two halves of a stream: what we send (kept until acked, sent again
//! when lost) and what we receive (put back in order, given to the reader,
//! within the window we grant).

use std::collections::{BTreeMap, VecDeque};

use crate::ranges::Ranges;

/// What a reader may have outstanding per stream: the stream receive window
pub const WINDOW: u64 = 1 << 20;
/// What a reader may have outstanding across all application streams combined
pub const CONN_WINDOW: u64 = 4 << 20;
/// What a writer may have unacked per stream
pub const SEND_BUFFER: usize = 1 << 20;

#[derive(Debug, Default)]
pub struct SendHalf {
    /// the bytes from `base`, not all acked
    buf: VecDeque<u8>,
    base: u64,
    /// the next byte never sent
    next: u64,
    lost: Ranges,
    acked: Ranges,
    /// the peer lets us send up to there
    pub peer_max: u64,
    /// no more writes: a fin follows the data
    pub finishing: bool,
    fin_sent: bool,
    fin_lost: bool,
    pub fin_acked: bool,
    /// we reset it, with this code
    pub reset: Option<u64>,
    /// the peer asked us to stop, with this code
    pub stopped: Option<u64>,
}

impl SendHalf {
    pub fn new(peer_max: u64) -> SendHalf {
        SendHalf {
            peer_max,
            ..Default::default()
        }
    }

    fn end(&self) -> u64 {
        self.base + self.buf.len() as u64
    }

    /// Room for writes
    pub fn capacity(&self) -> usize {
        if self.closed() {
            return 0;
        }
        SEND_BUFFER.saturating_sub(self.buf.len())
    }

    /// Can't be written any more
    pub fn closed(&self) -> bool {
        self.finishing || self.reset.is_some() || self.stopped.is_some()
    }

    pub fn write(&mut self, data: &[u8]) -> usize {
        let n = data.len().min(self.capacity());
        self.buf.extend(&data[..n]);
        n
    }

    pub fn finish(&mut self) {
        self.finishing = true;
    }

    /// The bytes not yet acked
    pub fn unacked(&self) -> usize {
        self.buf.len()
    }

    /// Total bytes ever sent on this stream (the `final_size` if reset now)
    pub fn next_offset(&self) -> u64 {
        self.next
    }

    fn fin_pending(&self) -> bool {
        self.finishing && !self.fin_acked && (!self.fin_sent || self.fin_lost)
    }

    pub fn wants_send(&self) -> bool {
        self.wants_send_with(u64::MAX)
    }

    /// Like [`Self::wants_send`], respecting a connection-level send credit
    /// (`conn_avail`) for fresh data. Retransmissions and `FIN` need no credit.
    pub fn wants_send_with(&self, conn_avail: u64) -> bool {
        if self.reset.is_some() {
            return false;
        }
        !self.lost.is_empty()
            || (self.next < self.end() && self.next < self.peer_max && conn_avail > 0)
            || (self.fin_pending() && self.next == self.end())
    }

    /// The next piece to send, at most `max` bytes: (offset, data, fin)
    pub fn next_frame(&mut self, max: usize) -> Option<(u64, Vec<u8>, bool)> {
        self.next_frame_with(max, u64::MAX)
            .map(|(off, data, fin, _)| (off, data, fin))
    }

    /// The next piece to send, at most `max` bytes and at most `conn_avail`
    /// fresh bytes: `(offset, data, fin, new_bytes_sent)`.
    /// Retransmissions consume 0 fresh bytes.
    pub fn next_frame_with(
        &mut self,
        max: usize,
        conn_avail: u64,
    ) -> Option<(u64, Vec<u8>, bool, usize)> {
        if self.reset.is_some() {
            return None;
        }
        let end = self.end();
        let (off, len, fresh) = if let Some(r) = self.lost.pop_first(max as u64) {
            (r.start, (r.end - r.start) as usize, 0)
        } else {
            let limit = end.min(self.peer_max);
            let len = (limit.saturating_sub(self.next).min(conn_avail) as usize).min(max);
            if len == 0 && !(self.fin_pending() && self.next == end) {
                return None;
            }
            let off = self.next;
            self.next += len as u64;
            (off, len, len)
        };
        let start = (off - self.base) as usize;
        let data: Vec<u8> = self.buf.range(start..start + len).copied().collect();
        let fin = self.finishing && off + len as u64 == end && !self.fin_acked;
        if fin {
            self.fin_sent = true;
            self.fin_lost = false;
        }
        Some((off, data, fin, fresh))
    }

    pub fn on_acked(&mut self, off: u64, len: usize, fin: bool) {
        // what is below `base` was acked already (a late duplicate)
        self.acked.insert(off.max(self.base)..off + len as u64);
        self.lost.remove(off..off + len as u64);
        if fin {
            self.fin_acked = true;
        }
        if let Some(r) = self.acked.first()
            && r.start <= self.base
            && r.end > self.base
        {
            let n = (r.end - self.base) as usize;
            self.buf.drain(..n.min(self.buf.len()));
            self.base = r.end;
            self.acked.remove_below(self.base);
        }
    }

    pub fn on_lost(&mut self, off: u64, len: usize, fin: bool) {
        let from = off.max(self.base);
        let to = off + len as u64;
        if from < to {
            for r in self.acked.missing(from..to) {
                self.lost.insert(r);
            }
        }
        if fin && !self.fin_acked {
            self.fin_lost = true;
        }
    }

    /// All sent and acked, or abandoned
    pub fn done(&self) -> bool {
        self.reset.is_some() || (self.fin_acked && self.buf.is_empty())
    }

    pub fn do_reset(&mut self, code: u64) {
        self.reset = Some(code);
        self.buf.clear();
        self.lost = Ranges::new();
    }
}

/// What a read gives
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Read {
    Data(usize),
    /// nothing now, more may come
    Blocked,
    /// the stream ended
    End,
    Reset(u64),
}

/// Maximum out-of-order pending chunks per stream
const MAX_PENDING_CHUNKS: usize = 1024;

#[derive(Debug, Default)]
pub struct RecvHalf {
    /// out of order, non-overlapping, by offset
    pending: BTreeMap<u64, Vec<u8>>,
    pending_bytes: usize,
    /// in order, for the reader
    ready: VecDeque<u8>,
    /// all bytes before this one received
    next: u64,
    /// highest byte offset ever received on this stream
    highest: u64,
    consumed: u64,
    /// what we granted
    max: u64,
    fin: Option<u64>,
    pub reset: Option<u64>,
    /// we asked the peer to stop
    pub stopped: bool,
}

/// The peer went past what it may send, or changed the end
#[derive(Debug)]
pub struct FlowError;

impl RecvHalf {
    pub fn new() -> RecvHalf {
        RecvHalf {
            max: WINDOW,
            ..Default::default()
        }
    }

    pub fn highest(&self) -> u64 {
        self.highest
    }

    pub fn has_final_size(&self) -> bool {
        self.fin.is_some() || self.reset.is_some()
    }

    /// Processes a stream data frame. Returns `(highest_delta, consumed_delta)`
    /// for connection-level flow control accounting.
    pub fn on_data(&mut self, off: u64, data: &[u8], fin: bool) -> Result<(u64, u64), FlowError> {
        let end = off.checked_add(data.len() as u64).ok_or(FlowError)?;
        if end > self.max {
            return Err(FlowError);
        }
        if let Some(f) = self.fin
            && (end > f || (fin && end != f))
        {
            return Err(FlowError);
        }
        if fin && end < self.highest {
            return Err(FlowError);
        }
        if self.reset.is_some() {
            // Final size was fixed at reset; reject anything beyond it.
            if end > self.highest || (fin && end != self.highest) {
                return Err(FlowError);
            }
            return Ok((0, 0));
        }
        if fin {
            self.fin = Some(end);
        }
        let highest_delta = end.saturating_sub(self.highest);
        if highest_delta > 0 {
            self.highest = end;
        }
        if self.stopped {
            let consumed_delta = self.highest.saturating_sub(self.consumed);
            self.consumed = self.highest;
            return Ok((highest_delta, consumed_delta));
        }
        if end <= self.next {
            return Ok((highest_delta, 0));
        }
        let skip = self.next.saturating_sub(off) as usize;
        let off = off + skip as u64;
        let data = &data[skip..];
        if !data.is_empty() {
            // Trim any overlap with existing pending segments so pending_bytes
            // never exceeds the receive window (prevents overlapping-chunk OOM).
            let mut seg_off = off;
            let mut seg_data = data;
            while !seg_data.is_empty() {
                // Skip overlap with a preceding segment
                if let Some((&po, pd)) = self.pending.range(..=seg_off).next_back() {
                    let pe = po + pd.len() as u64;
                    if pe > seg_off {
                        let advance = ((pe - seg_off) as usize).min(seg_data.len());
                        seg_off += advance as u64;
                        seg_data = &seg_data[advance..];
                        continue;
                    }
                }
                // Limit before the next segment if it overlaps the tail
                let take = match self.pending.range(seg_off..).next() {
                    Some((&no, _)) if no < seg_off + seg_data.len() as u64 => {
                        (no - seg_off) as usize
                    }
                    _ => seg_data.len(),
                };
                if take > 0 {
                    if self.pending.len() >= MAX_PENDING_CHUNKS
                        || self.pending_bytes + take > WINDOW as usize
                    {
                        return Err(FlowError);
                    }
                    self.pending.insert(seg_off, seg_data[..take].to_vec());
                    self.pending_bytes += take;
                    seg_off += take as u64;
                    seg_data = &seg_data[take..];
                }
            }
        }
        while let Some((&o, _)) = self.pending.first_key_value() {
            if o > self.next {
                break;
            }
            let d = self.pending.pop_first().unwrap().1;
            self.pending_bytes -= d.len();
            let e = o + d.len() as u64;
            if e > self.next {
                self.ready.extend(&d[(self.next - o) as usize..]);
                self.next = e;
            }
        }
        Ok((highest_delta, 0))
    }

    /// Processes a peer `RESET_STREAM` with `final_size`.
    /// Returns `(highest_delta, consumed_delta)` for connection-level flow control.
    pub fn on_reset(&mut self, code: u64, final_size: u64) -> Result<(u64, u64), FlowError> {
        if final_size > self.max || final_size < self.highest {
            return Err(FlowError);
        }
        if let Some(f) = self.fin
            && f != final_size
        {
            return Err(FlowError);
        }
        if self.reset.is_some() {
            if final_size != self.highest {
                return Err(FlowError);
            }
            return Ok((0, 0));
        }
        let highest_delta = final_size - self.highest;
        let consumed_delta = final_size - self.consumed;
        self.highest = final_size;
        self.consumed = final_size;
        self.reset = Some(code);
        self.pending.clear();
        self.pending_bytes = 0;
        self.ready.clear();
        Ok((highest_delta, consumed_delta))
    }

    pub fn readable(&self) -> bool {
        !self.ready.is_empty() || self.reset.is_some() || self.ended()
    }

    fn ended(&self) -> bool {
        self.fin == Some(self.consumed)
    }

    pub fn read(&mut self, buf: &mut [u8]) -> Read {
        if let Some(c) = self.reset {
            return Read::Reset(c);
        }
        if self.ready.is_empty() {
            return if self.ended() {
                Read::End
            } else {
                Read::Blocked
            };
        }
        let n = buf.len().min(self.ready.len());
        for (b, x) in buf.iter_mut().zip(self.ready.drain(..n)) {
            *b = x;
        }
        self.consumed += n as u64;
        Read::Data(n)
    }

    /// A new limit to grant, once the reader consumed half the window
    pub fn window_update(&mut self) -> Option<u64> {
        if self.fin.is_some() || self.reset.is_some() || self.stopped {
            return None;
        }
        if self.max - self.consumed < WINDOW / 2 {
            self.max = self.consumed + WINDOW;
            return Some(self.max);
        }
        None
    }

    pub fn max(&self) -> u64 {
        self.max
    }

    /// Nothing more will come, or we don't want it
    pub fn done(&self) -> bool {
        self.reset.is_some() || self.stopped || self.ended()
    }

    /// Discards buffered data and returns bytes newly marked consumed for
    /// connection-level flow control.
    pub fn do_stop(&mut self) -> u64 {
        self.stopped = true;
        self.pending.clear();
        self.pending_bytes = 0;
        self.ready.clear();
        let delta = self.highest.saturating_sub(self.consumed);
        self.consumed = self.highest;
        delta
    }
}

#[derive(Debug)]
pub struct Stream {
    pub send: SendHalf,
    pub recv: RecvHalf,
    /// the application let go of it
    pub released: bool,
}

impl Default for Stream {
    fn default() -> Stream {
        Stream::new()
    }
}

impl Stream {
    pub fn new() -> Stream {
        Stream {
            send: SendHalf::new(WINDOW),
            recv: RecvHalf::new(),
            released: false,
        }
    }

    /// Can be forgotten
    pub fn done(&self) -> bool {
        self.released && self.send.done() && self.recv.done()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn send_lost_acked() {
        let mut s = SendHalf::new(WINDOW);
        assert_eq!(s.write(b"hello world"), 11);
        let (o, d, f) = s.next_frame(5).unwrap();
        assert_eq!((o, d.as_slice(), f), (0, &b"hello"[..], false));
        let (o, d, _) = s.next_frame(100).unwrap();
        assert_eq!((o, d.as_slice()), (5, &b" world"[..]));
        assert!(s.next_frame(100).is_none());
        s.on_lost(0, 5, false);
        s.on_acked(5, 6, false);
        let (o, d, _) = s.next_frame(100).unwrap();
        assert_eq!((o, d.as_slice()), (0, &b"hello"[..]));
        s.on_acked(0, 5, false);
        assert_eq!(s.unacked(), 0);
        s.finish();
        let (o, d, f) = s.next_frame(100).unwrap();
        assert_eq!((o, d.len(), f), (11, 0, true));
        s.on_lost(11, 0, true);
        assert!(s.wants_send());
        let (_, _, f) = s.next_frame(100).unwrap();
        assert!(f);
        s.on_acked(11, 0, true);
        assert!(s.done());
    }

    #[test]
    fn late_duplicate_ack() {
        let mut s = SendHalf::new(WINDOW);
        s.write(&[1; 300]);
        s.next_frame(100).unwrap();
        s.next_frame(100).unwrap();
        s.next_frame(100).unwrap();
        s.on_acked(0, 100, false);
        s.on_acked(100, 100, false);
        // the first ack again, late: it must not stick
        s.on_acked(0, 100, false);
        s.on_acked(200, 100, false);
        assert_eq!(s.unacked(), 0);
    }

    #[test]
    fn flow_limit() {
        let mut s = SendHalf::new(4);
        s.write(b"abcdef");
        let (_, d, _) = s.next_frame(100).unwrap();
        assert_eq!(d, b"abcd");
        assert!(!s.wants_send());
        s.peer_max = 10;
        assert!(s.wants_send());
    }

    #[test]
    fn recv_order() {
        let mut r = RecvHalf::new();
        let mut buf = [0; 32];
        r.on_data(5, b"world", true).unwrap();
        assert_eq!(r.read(&mut buf), Read::Blocked);
        r.on_data(0, b"hello", false).unwrap();
        r.on_data(2, b"llo", false).unwrap();
        assert_eq!(r.read(&mut buf), Read::Data(10));
        assert_eq!(&buf[..10], b"helloworld");
        assert_eq!(r.read(&mut buf), Read::End);
        assert!(r.on_data(8, b"xxxxx", false).is_err());
        let mut r = RecvHalf::new();
        assert!(r.on_data(WINDOW, b"x", false).is_err());
    }

    #[test]
    fn window_grows() {
        let mut r = RecvHalf::new();
        let chunk = vec![1u8; 1000];
        let mut off = 0;
        let mut buf = vec![0; 4096];
        let mut updates = 0;
        while off < 3 * WINDOW {
            if off + 1000 > r.max() {
                break;
            }
            r.on_data(off, &chunk, false).unwrap();
            off += 1000;
            while let Read::Data(_) = r.read(&mut buf) {}
            if r.window_update().is_some() {
                updates += 1;
            }
        }
        assert!(off >= 3 * WINDOW - 1000, "{off}");
        assert!(updates >= 5);
    }

    #[test]
    fn conn_credit_and_retransmits() {
        let mut s = SendHalf::new(WINDOW);
        s.write(b"abcdefghij");
        // Only 4 bytes of connection credit
        let (off, d, fin, fresh) = s.next_frame_with(100, 4).unwrap();
        assert_eq!((off, d.as_slice(), fin, fresh), (0, &b"abcd"[..], false, 4));
        assert!(!s.wants_send_with(0));
        assert!(s.next_frame_with(100, 0).is_none());

        // Lost data retransmits even with 0 connection credit and consumes 0 fresh bytes
        s.on_lost(0, 4, false);
        assert!(s.wants_send_with(0));
        let (off, d, fin, fresh) = s.next_frame_with(100, 0).unwrap();
        assert_eq!((off, d.as_slice(), fin, fresh), (0, &b"abcd"[..], false, 0));

        // Grant rest, then FIN sends even at 0 connection credit
        let (off, d, fin, fresh) = s.next_frame_with(100, 100).unwrap();
        assert_eq!((off, d.as_slice(), fin, fresh), (4, &b"efghij"[..], false, 6));
        s.finish();
        assert!(s.wants_send_with(0));
        let (off, d, fin, fresh) = s.next_frame_with(100, 0).unwrap();
        assert_eq!((off, d.len(), fin, fresh), (10, 0, true, 0));
    }

    #[test]
    fn recv_reset_and_stop_accounting() {
        let mut r = RecvHalf::new();
        assert_eq!(r.on_data(0, b"hello", false).unwrap(), (5, 0));
        // Out of order bytes at offset 10..15 advance highest to 15
        assert_eq!(r.on_data(10, b"world", false).unwrap(), (10, 0));
        let mut buf = [0; 3];
        assert_eq!(r.read(&mut buf), Read::Data(3));
        // Reset with final_size=20: highest_delta=5 (15->20), consumed_delta=17 (3->20)
        assert_eq!(r.on_reset(7, 20).unwrap(), (5, 17));
        // Duplicate matching reset is a no-op; conflicting reset is an error
        assert_eq!(r.on_reset(7, 20).unwrap(), (0, 0));
        assert!(r.on_reset(7, 21).is_err());

        // Stop followed by late data and reset
        let mut r = RecvHalf::new();
        assert_eq!(r.on_data(0, b"abcde", false).unwrap(), (5, 0));
        assert_eq!(r.do_stop(), 5);
        assert_eq!(r.on_data(5, b"fgh", false).unwrap(), (3, 3));
        assert_eq!(r.on_reset(0, 12).unwrap(), (4, 4));
    }
}
