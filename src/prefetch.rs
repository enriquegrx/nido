//! Blocks whose filters matched, requested ahead of the moment they are applied. Moved
//! from Nido's bdk_kyoto fork, which official bdk_kyoto does not have.
//!
//! Matching blocks are applied in order once every filter is synced. Requesting each one only
//! then leaves the connection idle between blocks and serialises their download after the
//! filters. Instead, the first [`WINDOW`] blocks not yet applied are requested as soon as their
//! filters match, so their downloads overlap the filters and one another, while at most
//! [`WINDOW`] downloaded blocks wait in memory.
use std::collections::VecDeque;

use bip157::BlockHash;

/// Blocks requested ahead of the one being applied.
pub const WINDOW: usize = 16;

/// Blocks requested ahead in Tor mode, where each block takes its own circuit and arrives in
/// tens of seconds: only many downloads at once keep the scan near the clearnet pace.
pub const TOR_WINDOW: usize = 64;

/// Matching blocks in the order they are applied, the first `window` of them requested.
#[derive(Debug)]
pub struct Prefetch<R> {
    window: usize,
    blocks: VecDeque<(BlockHash, Option<R>)>,
}

impl<R> Default for Prefetch<R> {
    fn default() -> Self {
        Self::new()
    }
}

impl<R> Prefetch<R> {
    /// An empty list with the default window.
    pub fn new() -> Self {
        Self::with_window(WINDOW)
    }

    /// An empty list that requests `window` blocks ahead.
    pub fn with_window(window: usize) -> Self {
        Self {
            window,
            blocks: VecDeque::new(),
        }
    }

    /// Add a matching block after the others, and request blocks up to the window.
    pub fn push(&mut self, hash: BlockHash, request: impl FnMut(BlockHash) -> Option<R>) {
        self.blocks.push_back((hash, None));
        self.fill(request);
    }

    /// The next block to apply, with its request if one was sent. Requests the next block
    /// beyond the window, so the window stays full while blocks are applied.
    pub fn pop(
        &mut self,
        request: impl FnMut(BlockHash) -> Option<R>,
    ) -> Option<(BlockHash, Option<R>)> {
        let next = self.blocks.pop_front();
        self.fill(request);
        next
    }

    /// The next block to apply, if its download already came: `poll` tells, without waiting,
    /// and gives what came. Blocks are applied in order, so only the first one is looked at.
    /// Requests the next block beyond the window, so the window moves on while the filters
    /// are still being checked.
    pub fn pop_ready<T>(
        &mut self,
        mut poll: impl FnMut(&mut R) -> Option<T>,
        request: impl FnMut(BlockHash) -> Option<R>,
    ) -> Option<(BlockHash, T)> {
        let (_, pending) = self.blocks.front_mut()?;
        let came = poll(pending.as_mut()?)?;
        let (hash, _) = self.blocks.pop_front()?;
        self.fill(request);
        Some((hash, came))
    }

    /// Put back a block taken out but not applied, to come out first. Its request was used up.
    pub fn push_front(&mut self, hash: BlockHash) {
        self.blocks.push_front((hash, None));
    }

    /// The blocks still to apply, in order.
    pub fn hashes(&self) -> impl Iterator<Item = BlockHash> + '_ {
        self.blocks.iter().map(|(hash, _)| *hash)
    }

    fn fill(&mut self, mut request: impl FnMut(BlockHash) -> Option<R>) {
        for (hash, pending) in self.blocks.iter_mut().take(self.window) {
            if pending.is_none() {
                *pending = request(*hash);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use bdk_wallet::bitcoin::hashes::Hash;

    use super::*;

    fn hash(n: u8) -> BlockHash {
        BlockHash::from_byte_array([n; 32])
    }

    #[test]
    fn matching_blocks_are_requested_up_to_the_window() {
        let mut requested = Vec::new();
        let mut prefetch = Prefetch::with_window(2);
        for n in 1..=4 {
            prefetch.push(hash(n), |h| {
                requested.push(h);
                Some(h)
            });
        }
        assert_eq!(requested, vec![hash(1), hash(2)]);
    }

    #[test]
    fn blocks_come_out_in_the_order_they_matched_and_the_window_moves_on() {
        let mut requested = Vec::new();
        let mut prefetch = Prefetch::with_window(2);
        for n in 1..=3 {
            prefetch.push(hash(n), Some);
        }
        let first = prefetch.pop(|h| {
            requested.push(h);
            Some(h)
        });
        assert_eq!(first, Some((hash(1), Some(hash(1)))));
        // The third enters the window as the first leaves it.
        assert_eq!(requested, vec![hash(3)]);
        assert_eq!(prefetch.pop(Some), Some((hash(2), Some(hash(2)))));
        assert_eq!(prefetch.pop(Some), Some((hash(3), Some(hash(3)))));
        assert_eq!(prefetch.pop(Some), None);
    }

    #[test]
    fn a_block_put_back_comes_out_first_and_every_block_is_listed_in_order() {
        let mut prefetch = Prefetch::with_window(1);
        for n in 1..=3 {
            prefetch.push(hash(n), Some);
        }
        let (first, _) = prefetch.pop(Some).unwrap();
        prefetch.push_front(first);
        assert_eq!(
            prefetch.hashes().collect::<Vec<_>>(),
            vec![hash(1), hash(2), hash(3)]
        );
        assert_eq!(
            prefetch.pop(Some),
            Some((hash(1), None)),
            "asked for again when applied"
        );
    }

    #[test]
    fn a_request_that_could_not_be_sent_is_tried_again_later() {
        let mut prefetch = Prefetch::with_window(2);
        prefetch.push(hash(1), |_| None);
        assert_eq!(prefetch.pop(Some), Some((hash(1), None)));
    }

    #[test]
    fn only_a_first_block_that_already_came_is_taken_without_waiting_and_the_window_moves_on() {
        // A request is the hash and whether its block came.
        let mut prefetch = Prefetch::with_window(2);
        for n in 1..=3 {
            prefetch.push(hash(n), |h| Some((h, n == 2)));
        }
        let came = |r: &mut (BlockHash, bool)| r.1.then_some(r.0);
        // The second came, but the first did not: blocks are applied in order.
        assert_eq!(prefetch.pop_ready(came, |h| Some((h, true))), None);
        assert_eq!(prefetch.hashes().count(), 3, "nothing taken");
        let mut requested = Vec::new();
        prefetch.push_front(hash(0));
        // A block put back has no request: it is not ready, and asked for again on the next push.
        assert_eq!(prefetch.pop_ready(came, |h| Some((h, true))), None);
        prefetch.push(hash(4), |h| {
            requested.push(h);
            Some((h, true))
        });
        assert_eq!(requested, vec![hash(0)], "the window holds the first two");
        assert_eq!(
            prefetch.pop_ready(came, |h| Some((h, false))),
            Some((hash(0), hash(0)))
        );
        assert_eq!(
            prefetch.hashes().collect::<Vec<_>>(),
            vec![hash(1), hash(2), hash(3), hash(4)]
        );
    }
}
