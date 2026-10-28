//! On-disk copy of the block header chain, so a restart does not download it again.
//!
//! Append-only file of 80-byte consensus-encoded headers; record `i` is the header at
//! height `i + 1` (genesis is implied by the network). Headers are written as the
//! node connects them and the file is cut back on a reorg. On load every header must
//! link to the previous one and satisfy its proof of work; the file is truncated at
//! the first one that does not, and the node re-downloads from there.

use std::fs::{File, OpenOptions};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

use anyhow::Result;
use bdk_wallet::bitcoin::block::Header;
use bdk_wallet::bitcoin::blockdata::constants::genesis_block;
use bdk_wallet::bitcoin::{consensus, Network};
use bip157::chain::IndexedHeader;

const RECORD: u64 = 80;

pub fn path_for(dir: &Path, network: Network) -> PathBuf {
    dir.join(format!("headers-{network}.dat"))
}

/// Read and verify the stored chain. Returns it as a snapshot starting at genesis
/// (Kyoto takes the first entry as the root, so genesis must lead), or None if
/// there is nothing usable. Invalid trailing data is removed from the file.
pub fn load(path: &Path, network: Network) -> Result<Option<Vec<IndexedHeader>>> {
    let file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let file_len = file.metadata()?.len();
    let mut reader = BufReader::new(file);
    let genesis = genesis_block(network).header;
    let mut prev = genesis.block_hash();
    let mut out = vec![IndexedHeader { height: 0, header: genesis }];
    let mut buf = [0u8; RECORD as usize];
    while reader.read_exact(&mut buf).is_ok() {
        let Ok(header) = consensus::deserialize::<Header>(&buf) else { break };
        if header.prev_blockhash != prev || header.validate_pow(header.target()).is_err() {
            break;
        }
        prev = header.block_hash();
        out.push(IndexedHeader { height: out.len() as u32, header });
    }
    let valid_len = (out.len() as u64 - 1) * RECORD;
    if valid_len != file_len {
        tracing::warn!("cabeceras en disco: descarto lo que sigue a la altura {}", out.len() - 1);
        OpenOptions::new().write(true).open(path)?.set_len(valid_len)?;
    }
    Ok(if out.len() > 1 { Some(out) } else { None })
}

/// Appends headers as they are connected and cuts the file back on a reorg.
pub struct HeaderStore {
    file: BufWriter<File>,
    /// Height of the last stored header (0 = only genesis).
    tip: u32,
}

impl HeaderStore {
    /// Open the file for appending after `tip`, the last height `load` returned.
    pub fn open(path: &Path, tip: u32) -> Result<HeaderStore> {
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        Ok(HeaderStore { file: BufWriter::new(file), tip })
    }

    /// Record a header the chain now holds at `ih.height`, replacing the stored
    /// header at that height and everything above it.
    pub fn put(&mut self, ih: &IndexedHeader) -> Result<()> {
        if ih.height == 0 {
            return Ok(());
        }
        if ih.height <= self.tip {
            self.file.flush()?;
            self.file.get_ref().set_len((ih.height as u64 - 1) * RECORD)?;
            self.tip = ih.height - 1;
        }
        if ih.height != self.tip + 1 {
            tracing::warn!("cabecera {} no sigue a la guardada {}; no se guarda", ih.height, self.tip);
            return Ok(());
        }
        self.file.write_all(&consensus::serialize(&ih.header))?;
        self.tip = ih.height;
        Ok(())
    }

    pub fn flush(&mut self) -> Result<()> {
        self.file.flush()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bdk_wallet::bitcoin::block::Version;
    use bdk_wallet::bitcoin::hashes::Hash;
    use bdk_wallet::bitcoin::{BlockHash, CompactTarget, TxMerkleNode};

    /// A regtest chain of `n` headers on top of genesis, with valid (easy) PoW.
    /// `salt` makes a different chain from the same parent.
    fn chain_from(prev: BlockHash, first_height: u32, n: u32, salt: u32) -> Vec<IndexedHeader> {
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
            out.push(IndexedHeader { height: first_height + i, header });
        }
        out
    }

    fn genesis_hash() -> BlockHash {
        genesis_block(Network::Regtest).block_hash()
    }

    fn tmp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("nido-headers-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        path_for(&dir, Network::Regtest)
    }

    fn store(path: &Path, headers: &[IndexedHeader]) {
        let mut s = HeaderStore::open(path, 0).unwrap();
        for ih in headers {
            s.put(ih).unwrap();
        }
        s.flush().unwrap();
    }

    fn heights_and_hashes(v: &[IndexedHeader]) -> Vec<(u32, BlockHash)> {
        v.iter().map(|ih| (ih.height, ih.header.block_hash())).collect()
    }

    #[test]
    fn missing_file_loads_nothing() {
        let p = tmp("missing");
        assert!(load(&p, Network::Regtest).unwrap().is_none());
    }

    #[test]
    fn stored_headers_reload_after_genesis() {
        let p = tmp("roundtrip");
        let chain = chain_from(genesis_hash(), 1, 50, 1);
        store(&p, &chain);

        let snap = load(&p, Network::Regtest).unwrap().expect("snapshot");
        assert_eq!(snap.len(), 51);
        assert_eq!(snap[0].height, 0);
        assert_eq!(snap[0].header.block_hash(), genesis_hash());
        assert_eq!(heights_and_hashes(&snap[1..]), heights_and_hashes(&chain));
    }

    #[test]
    fn reopened_store_appends_after_the_loaded_tip() {
        let p = tmp("append");
        let chain = chain_from(genesis_hash(), 1, 30, 1);
        store(&p, &chain[..20]);
        let mut s = HeaderStore::open(&p, 20).unwrap();
        for ih in &chain[20..] {
            s.put(ih).unwrap();
        }
        s.flush().unwrap();

        let snap = load(&p, Network::Regtest).unwrap().unwrap();
        assert_eq!(heights_and_hashes(&snap[1..]), heights_and_hashes(&chain));
    }

    #[test]
    fn reorg_replaces_the_stored_tail() {
        let p = tmp("reorg");
        let chain = chain_from(genesis_hash(), 1, 30, 1);
        let fork = chain_from(chain[24].header.block_hash(), 26, 8, 2);
        let mut s = HeaderStore::open(&p, 0).unwrap();
        for ih in chain.iter().chain(fork.iter()) {
            s.put(ih).unwrap();
        }
        s.flush().unwrap();

        let snap = load(&p, Network::Regtest).unwrap().unwrap();
        let mut expected = heights_and_hashes(&chain[..25]);
        expected.extend(heights_and_hashes(&fork));
        assert_eq!(heights_and_hashes(&snap[1..]), expected);
    }

    #[test]
    fn invalid_data_is_cut_at_the_first_bad_header() {
        let p = tmp("corrupt");
        let chain = chain_from(genesis_hash(), 1, 40, 1);
        store(&p, &chain);
        // Break the link at height 31 and leave a partial record at the end.
        let mut bytes = std::fs::read(&p).unwrap();
        bytes[30 * RECORD as usize + 4] ^= 0xff;
        bytes.extend_from_slice(&[1, 2, 3]);
        std::fs::write(&p, &bytes).unwrap();

        let snap = load(&p, Network::Regtest).unwrap().unwrap();
        assert_eq!(heights_and_hashes(&snap[1..]), heights_and_hashes(&chain[..30]));
        assert_eq!(std::fs::metadata(&p).unwrap().len(), 30 * RECORD, "bad tail removed");
    }

    #[test]
    fn headers_from_another_chain_are_rejected() {
        let p = tmp("other");
        let other = chain_from(BlockHash::all_zeros(), 1, 10, 1);
        store(&p, &other);
        assert!(load(&p, Network::Regtest).unwrap().is_none());
        assert_eq!(std::fs::metadata(&p).unwrap().len(), 0);
    }
}
