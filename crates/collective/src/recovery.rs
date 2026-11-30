//! RTT estimation and NewReno congestion control, after RFC 9002.

use std::time::{Duration, Instant};

/// How long a peer may wait before acking
pub const MAX_ACK_DELAY: Duration = Duration::from_millis(25);
const INITIAL_RTT: Duration = Duration::from_millis(333);
const INITIAL_WINDOW: usize = 10;
const MIN_WINDOW: usize = 2;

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
}
