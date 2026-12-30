//! The block header chain as Nido keeps it, outside Kyoto.
//!
//! Headers live in an append-only file of 80-byte consensus-encoded records; record
//! `i` is the header at height `i + 1` (genesis is implied by the network). They are
//! read back by position, so the chain is never held in memory: only a compact
//! index from block hash to height is. Without a data directory the records are
//! kept in memory instead. On load every header must link to the previous one and
//! satisfy its proof of work; the file is cut at the first one that does not, and
//! the node downloads again from there. A reorg cuts the stored tail.
//!
//! A write that fails (disk full, say) does not stop the chain: the headers not yet on
//! disk are kept in memory and written, in order, when a later write succeeds.

use std::collections::{HashMap, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};

use anyhow::{Result, anyhow};
use bdk_wallet::bitcoin::block::Header;
use bdk_wallet::bitcoin::blockdata::constants::genesis_block;
use bdk_wallet::bitcoin::hashes::Hash;
use bdk_wallet::bitcoin::{BlockHash, Network, consensus};
use bip157::chain::IndexedHeader;

const RECORD: u64 = 80;

pub fn path_for(dir: &Path, network: Network) -> PathBuf {
    dir.join(format!("headers-{network}.dat"))
}

enum Records {
    File(File),
    Memory(Vec<Header>),
}

/// The verified header chain: tip, headers by height and heights by hash.
pub struct HeaderStore {
    records: Records,
    // A failed append or truncation leaves the disk-backed prefix readable. The rest
    // of the verified chain lives here until all its records can be written in order.
    persisted_tip: u32,
    pending: VecDeque<Header>,
    needs_truncate: bool,
    genesis: Header,
    /// Height of the last stored header (0 = only genesis).
    tip: u32,
    /// First 8 bytes of each block hash -> height. A prefix collision only makes a
    /// lookup miss, because `height_of` checks the full hash against the record.
    by_hash: HashMap<u64, u32>,
}

impl HeaderStore {
    /// A chain kept in memory, starting at genesis.
    pub fn in_memory(network: Network) -> HeaderStore {
        HeaderStore::new(Records::Memory(Vec::new()), network)
    }

    /// Open the chain stored at `path` (created if missing), verifying every header
    /// and removing invalid trailing data.
    pub fn open(path: &Path, network: Network) -> Result<HeaderStore> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?;
        let file_len = file.metadata()?.len();
        let mut store = HeaderStore::new(Records::File(file.try_clone()?), network);
        // Limit the initial reservation even if the file is sparse or damaged.
        store
            .by_hash
            .reserve((file_len / RECORD).min(1_000_000) as usize);
        let mut reader = BufReader::new(file);
        let mut prev = store.genesis.block_hash();
        let mut buf = [0u8; RECORD as usize];
        while reader.read_exact(&mut buf).is_ok() {
            let Ok(header) = consensus::deserialize::<Header>(&buf) else {
                break;
            };
            if header.prev_blockhash != prev {
                break;
            }
            // validate_pow already returns the hash of the verified header.
            let Ok(hash) = header.validate_pow(header.target()) else {
                break;
            };
            prev = hash;
            store.tip += 1;
            store.by_hash.insert(key(&prev), store.tip);
        }
        let valid_len = store.tip as u64 * RECORD;
        if valid_len != file_len {
            tracing::warn!(target: crate::logs::SAFE, "cabeceras en disco: descarto lo que sigue a la altura {}", store.tip);
            store.file()?.set_len(valid_len)?;
        }
        store.persisted_tip = store.tip;
        Ok(store)
    }

    fn new(records: Records, network: Network) -> HeaderStore {
        let genesis = genesis_block(network).header;
        let mut by_hash = HashMap::new();
        by_hash.insert(key(&genesis.block_hash()), 0);
        HeaderStore {
            records,
            genesis,
            tip: 0,
            by_hash,
            persisted_tip: 0,
            pending: VecDeque::new(),
            needs_truncate: false,
        }
    }

    pub fn tip(&self) -> u32 {
        self.tip
    }

    /// Header at `height`, if the chain reaches it.
    pub fn header_at(&self, height: u32) -> Option<Header> {
        if height == 0 {
            return Some(self.genesis);
        }
        if height > self.tip {
            return None;
        }
        match &self.records {
            Records::Memory(v) => v.get(height as usize - 1).copied(),
            Records::File(_) if height > self.persisted_tip => self
                .pending
                .get((height - self.persisted_tip - 1) as usize)
                .copied(),
            Records::File(f) => {
                let mut buf = [0u8; RECORD as usize];
                read_at(f, &mut buf, (height as u64 - 1) * RECORD).ok()?;
                consensus::deserialize(&buf).ok()
            }
        }
    }

    /// Height of the block with `hash`, if it is in the chain.
    pub fn height_of(&self, hash: BlockHash) -> Option<u32> {
        let height = *self.by_hash.get(&key(&hash))?;
        (self.header_at(height)?.block_hash() == hash).then_some(height)
    }

    /// Headers from `from` to the tip, to seed a Kyoto node (the first is its root).
    pub fn snapshot(&self, from: u32) -> Vec<IndexedHeader> {
        self.snapshot_to(from, self.tip)
    }

    /// Headers from `from` to `to` (at most the tip, at least the root).
    pub fn snapshot_to(&self, from: u32, to: u32) -> Vec<IndexedHeader> {
        let from = from.min(self.tip);
        (from..=to.clamp(from, self.tip))
            .filter_map(|height| {
                Some(IndexedHeader {
                    height,
                    header: self.header_at(height)?,
                })
            })
            .collect()
    }

    /// Record a header the chain now holds at `ih.height`, replacing the stored
    /// header at that height and everything above it.
    pub fn stage(&mut self, ih: &IndexedHeader) -> Result<()> {
        if ih.height == 0 {
            return Ok(());
        }
        if ih.height > self.tip + 1
            || self
                .header_at(ih.height - 1)
                .is_none_or(|prev| prev.block_hash() != ih.header.prev_blockhash)
        {
            return Err(anyhow!(
                "cabecera {} sin enlace con la cadena local",
                ih.height
            ));
        }
        if self.header_at(ih.height) == Some(ih.header) {
            return Ok(());
        }
        if ih.height <= self.tip {
            self.truncate(ih.height - 1);
        }
        match &mut self.records {
            Records::Memory(v) => v.push(ih.header),
            Records::File(_) => self.pending.push_back(ih.header),
        }
        self.tip = ih.height;
        self.by_hash.insert(key(&ih.header.block_hash()), ih.height);
        Ok(())
    }

    pub fn pending_writes(&self) -> bool {
        self.needs_truncate || !self.pending.is_empty()
    }

    /// Repeating a partial write rewrites the complete 80-byte record at the same offset.
    pub fn flush(&mut self) -> Result<()> {
        let Records::File(file) = &self.records else {
            return Ok(());
        };
        if self.needs_truncate {
            file.set_len(self.persisted_tip as u64 * RECORD)?;
            self.needs_truncate = false;
        }
        while let Some(header) = self.pending.front() {
            write_at(
                file,
                &consensus::serialize(header),
                self.persisted_tip as u64 * RECORD,
            )?;
            self.persisted_tip += 1;
            self.pending.pop_front();
        }
        Ok(())
    }

    #[cfg(test)]
    fn put(&mut self, ih: &IndexedHeader) -> Result<()> {
        self.stage(ih)?;
        self.flush()
    }

    /// Make every later write to the file at `path` fail, as a full disk does.
    #[cfg(test)]
    pub(crate) fn refuse_writes(&mut self, path: &Path) {
        self.records = Records::File(File::open(path).unwrap());
    }

    /// Drop every header above `height`; on disk once the next `flush` succeeds.
    fn truncate(&mut self, height: u32) {
        for h in height + 1..=self.tip {
            if let Some(header) = self.header_at(h) {
                let k = key(&header.block_hash());
                if self.by_hash.get(&k) == Some(&h) {
                    self.by_hash.remove(&k);
                }
            }
        }
        match &mut self.records {
            Records::Memory(v) => v.truncate(height as usize),
            Records::File(_) => {
                self.pending
                    .truncate(height.saturating_sub(self.persisted_tip) as usize);
                if self.persisted_tip > height {
                    self.persisted_tip = height;
                    self.needs_truncate = true;
                }
            }
        }
        self.tip = height;
    }

    fn file(&self) -> Result<&File> {
        match &self.records {
            Records::File(f) => Ok(f),
            Records::Memory(_) => Err(anyhow!("cadena en memoria")),
        }
    }
}

fn key(hash: &BlockHash) -> u64 {
    let bytes = hash.as_byte_array();
    u64::from_le_bytes(bytes[..8].try_into().expect("8 bytes"))
}

#[cfg(unix)]
pub(crate) fn read_at(f: &File, buf: &mut [u8], offset: u64) -> std::io::Result<()> {
    std::os::unix::fs::FileExt::read_exact_at(f, buf, offset)
}

#[cfg(unix)]
pub(crate) fn write_at(f: &File, buf: &[u8], offset: u64) -> std::io::Result<()> {
    std::os::unix::fs::FileExt::write_all_at(f, buf, offset)
}

#[cfg(windows)]
pub(crate) fn read_at(f: &File, mut buf: &mut [u8], mut offset: u64) -> std::io::Result<()> {
    use std::os::windows::fs::FileExt;
    while !buf.is_empty() {
        match f.seek_read(buf, offset)? {
            0 => return Err(std::io::ErrorKind::UnexpectedEof.into()),
            n => {
                buf = &mut buf[n..];
                offset += n as u64;
            }
        }
    }
    Ok(())
}

#[cfg(windows)]
pub(crate) fn write_at(f: &File, mut buf: &[u8], mut offset: u64) -> std::io::Result<()> {
    use std::os::windows::fs::FileExt;
    while !buf.is_empty() {
        let n = f.seek_write(buf, offset)?;
        buf = &buf[n..];
        offset += n as u64;
    }
    Ok(())
}

/// A regtest chain of `n` headers on top of `prev`, with valid (easy) PoW.
/// `salt` makes a different chain from the same parent.
#[cfg(test)]
pub(crate) fn test_chain(
    prev: BlockHash,
    first_height: u32,
    n: u32,
    salt: u32,
) -> Vec<IndexedHeader> {
    use bdk_wallet::bitcoin::block::Version;
    use bdk_wallet::bitcoin::{CompactTarget, TxMerkleNode};
    let mut out = Vec::new();
    let mut prev = prev;
    for i in 0..n {
        let mut header = Header {
            version: Version::TWO,
            prev_blockhash: prev,
            merkle_root: TxMerkleNode::from_byte_array([salt as u8; 32]),
            time: 1_700_000_000 + i,
            bits: CompactTarget::from_consensus(0x207fffff),
            nonce: 0,
        };
        while header.validate_pow(header.target()).is_err() {
            header.nonce += 1;
        }
        prev = header.block_hash();
        out.push(IndexedHeader {
            height: first_height + i,
            header,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chain_from(prev: BlockHash, first_height: u32, n: u32, salt: u32) -> Vec<IndexedHeader> {
        test_chain(prev, first_height, n, salt)
    }

    fn genesis_hash() -> BlockHash {
        genesis_block(Network::Regtest).block_hash()
    }

    /// A scratch directory removed when the test ends.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(name: &str) -> Scratch {
            let dir =
                std::env::temp_dir().join(format!("nido-headers-{}-{name}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Scratch(dir)
        }

        fn path(&self) -> PathBuf {
            path_for(&self.0, Network::Regtest)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn open(path: &Path) -> HeaderStore {
        HeaderStore::open(path, Network::Regtest).unwrap()
    }

    fn put_all(s: &mut HeaderStore, headers: &[IndexedHeader]) {
        headers.iter().for_each(|ih| s.put(ih).unwrap());
    }

    /// (height, hash) of every header above genesis, read back by height.
    fn stored(s: &HeaderStore) -> Vec<(u32, BlockHash)> {
        (1..=s.tip())
            .map(|h| (h, s.header_at(h).unwrap().block_hash()))
            .collect()
    }

    fn heights_and_hashes(v: &[IndexedHeader]) -> Vec<(u32, BlockHash)> {
        v.iter()
            .map(|ih| (ih.height, ih.header.block_hash()))
            .collect()
    }

    #[test]
    fn write_failure_keeps_connections_and_reorgs_visible_and_retries_the_tail() {
        let dir = Scratch::new("degraded");
        let path = dir.path();
        let mut s = open(&path);
        let original = chain_from(genesis_hash(), 1, 5, 1);
        put_all(&mut s, &original[..3]);
        s.refuse_writes(&path);
        for ih in &original[3..] {
            s.stage(ih).unwrap();
        }
        assert!(s.flush().is_err());
        assert_eq!(stored(&s), heights_and_hashes(&original));
        let replacement = chain_from(original[0].header.block_hash(), 2, 4, 2);
        for ih in &replacement {
            s.stage(ih).unwrap();
        }
        assert!(s.flush().is_err());
        assert!(s.pending_writes());
        assert_eq!(s.height_of(original[2].header.block_hash()), None);
        assert_eq!(s.header_at(5), Some(replacement[3].header));
        s.records = Records::File(
            OpenOptions::new()
                .read(true)
                .write(true)
                .open(&path)
                .unwrap(),
        );
        s.flush().unwrap();
        assert!(!s.pending_writes());
        assert_eq!(stored(&open(&path)), stored(&s));
    }

    #[test]
    fn a_failed_write_keeps_the_chain_in_memory_and_is_written_later() {
        let dir = Scratch::new("write-fails");
        let path = dir.path();
        let mut s = open(&path);
        let chain = chain_from(genesis_hash(), 1, 5, 1);
        put_all(&mut s, &chain[..3]);
        // The disk refuses writes (full, read-only): the headers still count.
        s.refuse_writes(&path);
        for ih in &chain[3..] {
            assert!(s.put(ih).is_err());
        }
        assert_eq!(s.tip(), 5);
        assert_eq!(stored(&s), heights_and_hashes(&chain));
        assert_eq!(s.height_of(chain[4].header.block_hash()), Some(5));
        assert!(s.pending_writes());
        // A reorg from height 2 while the disk still refuses.
        let branch = chain_from(chain[0].header.block_hash(), 2, 5, 2);
        for ih in &branch {
            assert!(s.put(ih).is_err());
        }
        assert_eq!(s.tip(), 6);
        assert_eq!(
            s.height_of(chain[2].header.block_hash()),
            None,
            "the replaced block is gone"
        );
        assert_eq!(s.header_at(6), Some(branch[4].header));
        assert_eq!(open(&path).tip(), 3, "the disk still has the old chain");
        // The disk is back: the retry writes what was missing, in order.
        s.records = Records::File(
            OpenOptions::new()
                .read(true)
                .write(true)
                .open(&path)
                .unwrap(),
        );
        s.flush().unwrap();
        assert!(!s.pending_writes());
        let mut expected = heights_and_hashes(&chain[..1]);
        expected.extend(heights_and_hashes(&branch));
        assert_eq!(stored(&s), expected);
        assert_eq!(stored(&open(&path)), expected);
    }

    #[test]
    #[ignore = "local startup benchmark on synthetic regtest data"]
    fn measure_header_reload() {
        let scratch = Scratch::new("reload-time");
        let path = scratch.path();
        let count = 100_000;
        let chain = chain_from(genesis_hash(), 1, count, 7);
        let mut file = std::io::BufWriter::new(File::create(&path).unwrap());
        for item in &chain {
            use bdk_wallet::bitcoin::consensus::Encodable;
            item.header.consensus_encode(&mut file).unwrap();
        }
        drop(file);
        for _ in 0..3 {
            let start = std::time::Instant::now();
            let store = open(&path);
            assert_eq!(store.tip(), count);
            eprintln!("Reloaded {count} headers in {:?}", start.elapsed());
        }
    }

    #[test]
    fn missing_file_opens_at_genesis() {
        let dir = Scratch::new("missing");
        let s = open(&dir.path());
        assert_eq!(s.tip(), 0);
        assert_eq!(s.header_at(0).unwrap().block_hash(), genesis_hash());
        assert_eq!(s.header_at(1), None);
    }

    #[test]
    fn stored_headers_reload_by_height_and_hash() {
        let dir = Scratch::new("roundtrip");
        let chain = chain_from(genesis_hash(), 1, 50, 1);
        put_all(&mut open(&dir.path()), &chain);

        let s = open(&dir.path());
        assert_eq!(s.tip(), 50);
        assert_eq!(stored(&s), heights_and_hashes(&chain));
        assert_eq!(s.height_of(chain[29].header.block_hash()), Some(30));
        assert_eq!(s.height_of(genesis_hash()), Some(0));
        assert_eq!(s.height_of(BlockHash::all_zeros()), None);
    }

    #[test]
    fn reopened_store_appends_after_the_loaded_tip() {
        let dir = Scratch::new("append");
        let chain = chain_from(genesis_hash(), 1, 30, 1);
        put_all(&mut open(&dir.path()), &chain[..20]);
        put_all(&mut open(&dir.path()), &chain[20..]);

        assert_eq!(stored(&open(&dir.path())), heights_and_hashes(&chain));
    }

    #[test]
    fn reorg_replaces_the_stored_tail() {
        let dir = Scratch::new("reorg");
        let chain = chain_from(genesis_hash(), 1, 30, 1);
        let fork = chain_from(chain[24].header.block_hash(), 26, 8, 2);
        let mut s = open(&dir.path());
        put_all(&mut s, &chain);
        put_all(&mut s, &fork);

        let mut expected = heights_and_hashes(&chain[..25]);
        expected.extend(heights_and_hashes(&fork));
        assert_eq!(stored(&s), expected);
        assert_eq!(
            s.height_of(chain[27].header.block_hash()),
            None,
            "reorganized away"
        );
        assert_eq!(s.height_of(fork[2].header.block_hash()), Some(28));
        assert_eq!(stored(&open(&dir.path())), expected, "and on disk");
    }

    #[test]
    fn invalid_data_is_cut_at_the_first_bad_header() {
        let dir = Scratch::new("corrupt");
        let p = dir.path();
        let chain = chain_from(genesis_hash(), 1, 40, 1);
        put_all(&mut open(&p), &chain);
        // Break the link at height 31 and leave a partial record at the end.
        let mut bytes = std::fs::read(&p).unwrap();
        bytes[30 * RECORD as usize + 4] ^= 0xff;
        bytes.extend_from_slice(&[1, 2, 3]);
        std::fs::write(&p, &bytes).unwrap();

        let s = open(&p);
        assert_eq!(stored(&s), heights_and_hashes(&chain[..30]));
        assert_eq!(
            std::fs::metadata(&p).unwrap().len(),
            30 * RECORD,
            "bad tail removed"
        );
    }

    #[test]
    fn headers_from_another_chain_are_rejected() {
        let dir = Scratch::new("other");
        let p = dir.path();
        let other = chain_from(BlockHash::all_zeros(), 1, 10, 1);
        std::fs::write(
            &p,
            other
                .iter()
                .flat_map(|ih| consensus::serialize(&ih.header))
                .collect::<Vec<_>>(),
        )
        .unwrap();
        assert_eq!(open(&p).tip(), 0);
        assert_eq!(std::fs::metadata(&p).unwrap().len(), 0);
    }

    #[test]
    fn snapshot_starts_at_the_requested_root() {
        let dir = Scratch::new("snapshot");
        let chain = chain_from(genesis_hash(), 1, 20, 1);
        let mut s = open(&dir.path());
        put_all(&mut s, &chain);

        let snap = s.snapshot(15);
        assert_eq!(heights_and_hashes(&snap), heights_and_hashes(&chain[14..]));
        assert_eq!(s.snapshot(0)[0].header.block_hash(), genesis_hash());
        assert_eq!(s.snapshot(99).len(), 1, "a root past the tip is the tip");
    }

    #[test]
    fn snapshot_to_stops_below_the_tip() {
        let dir = Scratch::new("snapshot-to");
        let chain = chain_from(genesis_hash(), 1, 20, 1);
        let mut s = open(&dir.path());
        put_all(&mut s, &chain);

        let snap = s.snapshot_to(15, 17);
        assert_eq!(
            heights_and_hashes(&snap),
            heights_and_hashes(&chain[14..17])
        );
        assert_eq!(
            s.snapshot_to(15, 99).len(),
            6,
            "an end past the tip is the tip"
        );
        assert_eq!(
            s.snapshot_to(15, 10).len(),
            1,
            "an end below the root is the root"
        );
    }

    #[test]
    fn in_memory_chain_behaves_like_the_file() {
        let chain = chain_from(genesis_hash(), 1, 30, 1);
        let fork = chain_from(chain[24].header.block_hash(), 26, 8, 2);
        let mut s = HeaderStore::in_memory(Network::Regtest);
        put_all(&mut s, &chain);
        put_all(&mut s, &fork);

        let mut expected = heights_and_hashes(&chain[..25]);
        expected.extend(heights_and_hashes(&fork));
        assert_eq!(stored(&s), expected);
        assert_eq!(s.height_of(fork[7].header.block_hash()), Some(33));
        assert_eq!(s.height_of(chain[29].header.block_hash()), None);
    }
}
