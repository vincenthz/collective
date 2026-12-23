//! RTT estimation, NewReno congestion control, and packet pacing, after RFC 9002.

use std::time::{Duration, Instant};

/// How long a peer may wait before acking
pub const MAX_ACK_DELAY: Duration = Duration::from_millis(25);
const INITIAL_RTT: Duration = Duration::from_millis(333);
const INITIAL_WINDOW: usize = 10;
const MIN_WINDOW: usize = 2;
/// Pacing rate gain N = 1.25 (RFC 9002 §7.7): rate = (5/4) * cwnd / srtt
const PACING_NUM: u128 = 5;
const PACING_DEN: u128 = 4;
/// Maximum consecutive packets sent in a single unpaced burst
pub const PACING_BURST_PACKETS: usize = 4;

#[derive(Debug, Clone)]
pub struct Rtt {
    pub srtt: Duration,
    pub rttvar: Duration,
    pub min: Duration,
    pub latest: Duration,
    sampled: bool,
}

impl Default for Rtt {
    fn default() -> Rtt {
        Rtt {
            srtt: INITIAL_RTT,
            rttvar: INITIAL_RTT / 2,
            min: INITIAL_RTT,
            latest: INITIAL_RTT,
            sampled: false,
        }
    }
}

impl Rtt {
    pub fn sampled(&self) -> bool {
        self.sampled
    }

    pub fn update(&mut self, sample: Duration, ack_delay: Duration) {
        self.latest = sample;
        if !self.sampled {
            self.sampled = true;
            self.min = sample;
            self.srtt = sample;
            self.rttvar = sample / 2;
            return;
        }
        self.min = self.min.min(sample);
        let ack_delay = ack_delay.min(MAX_ACK_DELAY);
        let adjusted = if sample >= self.min + ack_delay {
            sample - ack_delay
        } else {
            sample
        };
        let diff = self.srtt.abs_diff(adjusted);
        self.rttvar = (self.rttvar * 3 + diff) / 4;
        self.srtt = (self.srtt * 7 + adjusted) / 8;
    }

    /// The probe timeout
    pub fn pto(&self) -> Duration {
        self.srtt + (self.rttvar * 4).max(Duration::from_millis(1)) + MAX_ACK_DELAY
    }

    /// A packet this much older than one acked is lost
    pub fn loss_delay(&self) -> Duration {
        (self.srtt.max(self.latest) * 9 / 8).max(Duration::from_millis(1))
    }
}

#[derive(Debug, Clone)]
pub struct NewReno {
    pub window: usize,
    ssthresh: usize,
    recovery_start: Option<Instant>,
    mss: usize,
    /// bytes acked in congestion avoidance, not yet a whole packet
    acked: usize,
}

impl NewReno {
    pub fn new(mss: usize) -> NewReno {
        NewReno {
            window: INITIAL_WINDOW * mss,
            ssthresh: usize::MAX,
            recovery_start: None,
            mss,
            acked: 0,
        }
    }

    fn in_recovery(&self, sent: Instant) -> bool {
        self.recovery_start.is_some_and(|r| sent <= r)
    }

    pub fn on_ack(&mut self, bytes: usize, sent: Instant) {
        if self.in_recovery(sent) {
            return;
        }
        if self.window < self.ssthresh {
            self.window += bytes;
        } else {
            self.acked += bytes;
            if self.acked >= self.window {
                self.acked -= self.window;
                self.window += self.mss;
            }
        }
    }

    /// Packets were lost, the latest of them sent at `sent`
    pub fn on_loss(&mut self, sent: Instant, now: Instant) {
        if self.in_recovery(sent) {
            return;
        }
        self.recovery_start = Some(now);
        self.window = (self.window / 2).max(MIN_WINDOW * self.mss);
        self.ssthresh = self.window;
        self.acked = 0;
    }

    /// Nothing got through for several probe timeouts
    pub fn on_persistent_congestion(&mut self) {
        self.window = MIN_WINDOW * self.mss;
        self.acked = 0;
    }
}

/// Token-bucket packet pacer (RFC 9002 §7.7): allows small bursts up to
/// [`PACING_BURST_PACKETS`] packets, then spaces further congestion-controlled
/// packets at `1.25 * cwnd / srtt`.
#[derive(Debug, Clone)]
pub struct Pacer {
    mss: usize,
    capacity: usize,
    tokens: usize,
    last_update: Instant,
}

impl Pacer {
    pub fn new(mss: usize, now: Instant) -> Pacer {
        let capacity = PACING_BURST_PACKETS * mss;
        Pacer {
            mss,
            capacity,
            tokens: capacity,
            last_update: now,
        }
    }

    pub fn reset(&mut self, now: Instant) {
        self.tokens = self.capacity;
        self.last_update = now;
    }

    fn refill(&mut self, now: Instant, cwnd: usize, srtt: Duration) {
        let srtt_ns = srtt.as_nanos();
        if srtt_ns == 0 || cwnd == 0 {
            self.tokens = self.capacity;
            self.last_update = now;
            return;
        }
        let elapsed_ns = now.saturating_duration_since(self.last_update).as_nanos();
        if elapsed_ns == 0 {
            return;
        }
        let rate_num = (cwnd as u128).saturating_mul(PACING_NUM);
        let rate_den = srtt_ns.saturating_mul(PACING_DEN);
        let added = elapsed_ns.saturating_mul(rate_num) / rate_den;
        if added == 0 {
            return;
        }
        if (self.tokens as u128).saturating_add(added) >= self.capacity as u128 {
            self.tokens = self.capacity;
            self.last_update = now;
        } else {
            self.tokens += added as usize;
            let consumed_ns = added.saturating_mul(rate_den) / rate_num;
            let step = Duration::from_nanos(consumed_ns.min(u64::MAX as u128) as u64);
            self.last_update = (self.last_update + step).min(now);
        }
    }

    /// Returns `None` if a packet may be sent now, or `Some(t)` for the
    /// earliest `Instant` when enough pacing tokens will have accrued.
    pub fn delay(&mut self, now: Instant, cwnd: usize, srtt: Duration) -> Option<Instant> {
        let srtt_ns = srtt.as_nanos();
        if srtt_ns == 0 || cwnd == 0 {
            self.tokens = self.capacity;
            self.last_update = now;
            return None;
        }
        self.refill(now, cwnd, srtt);
        if self.tokens >= self.mss {
            return None;
        }
        let deficit = (self.mss - self.tokens) as u128;
        let rate_num = (cwnd as u128).saturating_mul(PACING_NUM);
        let rate_den = srtt_ns.saturating_mul(PACING_DEN);
        let wait_ns = deficit.saturating_mul(rate_den).div_ceil(rate_num);
        if wait_ns == 0 {
            return None;
        }
        let target = self.last_update + Duration::from_nanos(wait_ns.min(u64::MAX as u128) as u64);
        if target <= now { None } else { Some(target) }
    }

    /// Records a sent congestion-controlled packet of `bytes`.
    pub fn on_sent(&mut self, now: Instant, bytes: usize, cwnd: usize, srtt: Duration) {
        self.refill(now, cwnd, srtt);
        self.tokens = self.tokens.saturating_sub(bytes);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rtt() {
        let mut r = Rtt::default();
        r.update(Duration::from_millis(100), Duration::ZERO);
        assert_eq!(r.srtt, Duration::from_millis(100));
        for _ in 0..50 {
            r.update(Duration::from_millis(20), Duration::from_millis(5));
        }
        assert!(r.srtt < Duration::from_millis(25), "{:?}", r.srtt);
        assert!(r.pto() > r.srtt);
    }

    #[test]
    fn window() {
        let t0 = Instant::now();
        let mut c = NewReno::new(1000);
        assert_eq!(c.window, 10_000);
        c.on_ack(1000, t0);
        assert_eq!(c.window, 11_000);
        let t1 = t0 + Duration::from_millis(10);
        c.on_loss(t0, t1);
        assert_eq!(c.window, 5_500);
        // one reduction per round
        c.on_loss(t0, t1 + Duration::from_millis(1));
        assert_eq!(c.window, 5_500);
        c.on_ack(1000, t0);
        assert_eq!(c.window, 5_500);
        c.on_ack(5_500, t1 + Duration::from_millis(5));
        assert_eq!(c.window, 6_500);
    }

    #[test]
    fn pacer_burst_and_rate() {
        let t0 = Instant::now();
        let mss = 1200;
        let cwnd = 10 * mss; // 12_000 bytes
        let srtt = Duration::from_millis(20);
        let mut p = Pacer::new(mss, t0);

        // First PACING_BURST_PACKETS (4) packets send immediately without delay
        for _ in 0..PACING_BURST_PACKETS {
            assert_eq!(p.delay(t0, cwnd, srtt), None);
            p.on_sent(t0, mss, cwnd, srtt);
        }

        // Next packet is paced: rate = 1.25 * 12000 / 20ms = 750_000 B/s => 1.6 ms per 1200 B
        let next = p.delay(t0, cwnd, srtt).expect("must pace after burst");
        assert_eq!(next - t0, Duration::from_micros(1600));

        // Before deadline it is still paced; at exact deadline it is ready
        assert!(p.delay(t0 + Duration::from_micros(1599), cwnd, srtt).is_some());
        assert_eq!(p.delay(next, cwnd, srtt), None);
        p.on_sent(next, mss, cwnd, srtt);
        assert!(p.delay(next, cwnd, srtt).is_some());

        // Long idle caps tokens at PACING_BURST_PACKETS (never accumulates unbounded burst)
        let later = next + Duration::from_secs(10);
        for _ in 0..PACING_BURST_PACKETS {
            assert_eq!(p.delay(later, cwnd, srtt), None);
            p.on_sent(later, mss, cwnd, srtt);
        }
        assert!(p.delay(later, cwnd, srtt).is_some());

        // Zero RTT bypasses pacing
        assert_eq!(p.delay(later, cwnd, Duration::ZERO), None);
    }
}
