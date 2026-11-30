//! Sets of u64s kept as disjoint ranges: packet numbers seen, stream bytes
//! acked or lost.

use std::collections::BTreeMap;
use std::ops::Range;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ranges {
    /// start → end (exclusive), disjoint and not touching
    map: BTreeMap<u64, u64>,
}

impl Ranges {
    pub fn new() -> Ranges {
        Ranges::default()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn contains(&self, x: u64) -> bool {
        self.map
            .range(..=x)
            .next_back()
            .is_some_and(|(_, &end)| x < end)
    }

    pub fn insert(&mut self, r: Range<u64>) {
        if r.is_empty() {
            return;
        }
        let (mut start, mut end) = (r.start, r.end);
        // merge with the ones it touches
        if let Some((&s, &e)) = self.map.range(..=start).next_back()
            && e >= start
        {
            start = s;
            end = end.max(e);
        }
        let touching: Vec<u64> = self.map.range(start..=end).map(|(&s, _)| s).collect();
        for s in touching {
            let e = self.map.remove(&s).unwrap();
            end = end.max(e);
        }
        self.map.insert(start, end);
    }

    pub fn remove(&mut self, r: Range<u64>) {
        if r.is_empty() {
            return;
        }
        let mut cut: Vec<(u64, u64)> = Vec::new();
        if let Some((&s, &e)) = self.map.range(..r.start).next_back()
            && e > r.start
        {
            cut.push((s, e));
        }
        cut.extend(self.map.range(r.start..r.end).map(|(&s, &e)| (s, e)));
        for (s, e) in cut {
            self.map.remove(&s);
            if s < r.start {
                self.map.insert(s, r.start);
            }
            if e > r.end {
                self.map.insert(r.end, e);
            }
        }
    }

    /// Everything below `x` is dropped
    pub fn remove_below(&mut self, x: u64) {
        self.remove(0..x);
    }

    pub fn first(&self) -> Option<Range<u64>> {
        self.map.iter().next().map(|(&s, &e)| s..e)
    }

    pub fn max(&self) -> Option<u64> {
        self.map.iter().next_back().map(|(_, &e)| e - 1)
    }

    /// The lowest at most `len` of them, removed
    pub fn pop_first(&mut self, len: u64) -> Option<Range<u64>> {
        let r = self.first()?;
        let r = r.start..r.end.min(r.start + len);
        self.remove(r.clone());
        Some(r)
    }

    pub fn iter(&self) -> impl DoubleEndedIterator<Item = Range<u64>> + '_ {
        self.map.iter().map(|(&s, &e)| s..e)
    }

    /// The parts of `r` not in the set
    pub fn missing(&self, r: Range<u64>) -> Vec<Range<u64>> {
        let mut out = Vec::new();
        let mut at = r.start;
        if let Some((_, &e)) = self.map.range(..=at).next_back()
            && e > at
        {
            at = e;
        }
        if at >= r.end {
            return out;
        }
        for (&s, &e) in self.map.range(at..r.end) {
            if s > at {
                out.push(at..s);
            }
            at = e;
        }
        if at < r.end {
            out.push(at..r.end);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges() {
        let mut r = Ranges::new();
        r.insert(10..20);
        r.insert(30..40);
        r.insert(20..25);
        assert_eq!(r.iter().collect::<Vec<_>>(), vec![10..25, 30..40]);
        r.insert(5..35);
        assert_eq!(r.iter().collect::<Vec<_>>(), vec![5..40]);
        r.remove(10..12);
        assert_eq!(r.iter().collect::<Vec<_>>(), vec![5..10, 12..40]);
        assert!(r.contains(5) && !r.contains(10) && r.contains(39) && !r.contains(40));
        assert_eq!(r.missing(0..50), vec![0..5, 10..12, 40..50]);
        assert_eq!(r.missing(13..20), vec![]);
        assert_eq!(r.pop_first(3), Some(5..8));
        assert_eq!(r.max(), Some(39));
        r.remove_below(20);
        assert_eq!(r.iter().collect::<Vec<_>>(), vec![20..40]);
    }
}
