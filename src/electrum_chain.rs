//! Electrum's headers and inclusion proofs use Nido's active header chain and
//! only blocks already identified by a watched wallet.

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail, ensure};
use bdk_wallet::bitcoin::block::Header;
use bdk_wallet::bitcoin::consensus::encode::serialize_hex;
use bdk_wallet::bitcoin::hashes::{Hash, HashEngine};
use bdk_wallet::bitcoin::{Block, BlockHash, TxMerkleNode, Txid, Weight};
use bip157::error::FetchBlockError;
use bip157::{AddrV2, ServiceFlags};
use safelog::DisplayRedacted;
use serde_json::{Value, json};
use tokio::sync::Mutex;

use crate::headers::HeaderChain;
use crate::state::AppState;
use crate::tor::Target;

const MAX_HEADERS: u32 = 2016;
const CACHED_BLOCKS: usize = 4;
const FETCH_TIMEOUT: Duration = Duration::from_secs(135);

fn chain(state: &AppState) -> Result<&HeaderChain> {
    state.headers.as_ref().context("Header chain unavailable")
}

pub async fn tip(state: &AppState) -> Result<Value> {
    let (height, header) = chain(state)?
        .tip_header()
        .context("Chain tip unavailable")?;
    Ok(json!({"height": height, "hex": serialize_hex(&header)}))
}

fn at_height(state: &AppState, height: u32) -> Result<Header> {
    chain(state)?
        .header_range(height, 1)
        .context("Header read failed")?
        .pop()
        .context("Unknown block height")
}

pub fn header(state: &AppState, height: u32) -> Result<Value> {
    Ok(json!(serialize_hex(&at_height(state, height)?)))
}

pub fn headers(state: &AppState, start: u32, count: u32) -> Result<Value> {
    let batch = chain(state)?
        .header_range(start, count.min(MAX_HEADERS))
        .context("Header read failed")?;
    let mut hex = String::with_capacity(batch.len() * 160);
    for header in &batch {
        hex.push_str(&serialize_hex(header));
    }
    Ok(json!({"count": batch.len(), "hex": hex, "max": MAX_HEADERS}))
}

/// The peer can supply the transactions, but their identities and order must
/// reconstruct the Merkle root committed by the locally verified header.
struct Tree {
    levels: Vec<Vec<TxMerkleNode>>,
    positions: HashMap<Txid, usize>,
}

fn parent(left: TxMerkleNode, right: TxMerkleNode) -> TxMerkleNode {
    let mut engine = TxMerkleNode::engine();
    engine.input(left.as_byte_array());
    engine.input(right.as_byte_array());
    TxMerkleNode::from_engine(engine)
}

impl Tree {
    fn verified(block: &Block, expected: BlockHash) -> Result<Self> {
        ensure!(
            block.block_hash() == expected,
            "Peer returned a different block"
        );
        ensure!(
            !block.txdata.is_empty() && block.weight() <= Weight::MAX_BLOCK,
            "Invalid block size"
        );
        let mut positions = HashMap::with_capacity(block.txdata.len());
        let mut leaves = Vec::with_capacity(block.txdata.len());
        for (index, tx) in block.txdata.iter().enumerate() {
            let id = tx.compute_txid();
            ensure!(
                positions.insert(id, index).is_none(),
                "Duplicate transaction"
            );
            leaves.push(TxMerkleNode::from_raw_hash(id.to_raw_hash()));
        }
        let mut levels = vec![leaves];
        while levels.last().expect("leaf level").len() > 1 {
            let children = levels.last().expect("leaf level");
            let next = children
                .chunks(2)
                .map(|pair| parent(pair[0], *pair.get(1).unwrap_or(&pair[0])))
                .collect();
            levels.push(next);
        }
        ensure!(
            levels.last().expect("root level")[0] == block.header.merkle_root,
            "Transactions do not match the verified header"
        );
        Ok(Self { levels, positions })
    }

    fn position(&self, txid: &Txid) -> Result<usize> {
        self.positions
            .get(txid)
            .copied()
            .context("Transaction missing from confirmed block")
    }

    fn branch(&self, mut pos: usize) -> Vec<TxMerkleNode> {
        let mut siblings = Vec::with_capacity(self.levels.len() - 1);
        for level in &self.levels[..self.levels.len() - 1] {
            // Bitcoin duplicates the last hash at any odd level.
            siblings.push(*level.get(pos ^ 1).unwrap_or(&level[pos]));
            pos >>= 1;
        }
        siblings
    }
}

#[derive(Default)]
pub struct Proofs {
    // Serializing cache fills coalesces simultaneous requests for the same
    // block and limits the extra downloads to one at a time across all clients.
    trees: Mutex<VecDeque<(BlockHash, Arc<Tree>)>>,
}

impl Proofs {
    /// `wallet_block` must come from the confirmed wallet entry for this txid.
    pub async fn merkle(
        &self,
        state: &AppState,
        txid: Txid,
        height: u32,
        wallet_block: BlockHash,
    ) -> Result<Value> {
        let tree = self.tree(state, height, wallet_block).await?;
        let pos = tree.position(&txid)?;
        Ok(json!({"block_height":height, "pos":pos, "merkle":tree.branch(pos)}))
    }

    /// The caller has already checked these wallet entries belong to this block.
    pub async fn positions(
        &self,
        state: &AppState,
        height: u32,
        wallet_block: BlockHash,
        txids: &[Txid],
    ) -> Result<Vec<usize>> {
        let tree = self.tree(state, height, wallet_block).await?;
        txids.iter().map(|txid| tree.position(txid)).collect()
    }

    async fn tree(&self, state: &AppState, height: u32, expected: BlockHash) -> Result<Arc<Tree>> {
        let verify_anchor = || -> Result<()> {
            ensure!(!state.locked(), "Wallet is locked");
            ensure!(
                at_height(state, height)?.block_hash() == expected,
                "Wallet confirmation is not on the active chain"
            );
            Ok(())
        };
        verify_anchor()?;
        let tree = tokio::time::timeout(FETCH_TIMEOUT, async {
            let mut trees = self.trees.lock().await;
            if let Some((_, tree)) = trees.iter().find(|(hash, _)| *hash == expected) {
                return Ok(tree.clone());
            }
            // A waiter may have seen the old chain just before a reorganisation.
            verify_anchor()?;
            let block = fetch(state, height, expected).await?;
            let tree = Arc::new(Tree::verified(&block, expected)?);
            if trees.len() == CACHED_BLOCKS {
                trees.pop_front();
            }
            trees.push_back((expected, tree.clone()));
            Ok::<_, anyhow::Error>(tree)
        })
        .await
        .context("Timed out waiting for wallet block")??;
        verify_anchor()?;
        Ok(tree)
    }
}

async fn fetch(state: &AppState, height: u32, hash: BlockHash) -> Result<Block> {
    match state.scanner.wallet_block(hash).await {
        Ok(block) => {
            ensure!(
                block.height == height,
                "Block height differs from the wallet confirmation"
            );
            return Ok(block.block);
        }
        Err(FetchBlockError::UnknownHash) => {}
        Err(_) => bail!("Wallet scanner cannot fetch block"),
    }

    // After restarting near the tip Kyoto may no longer have the historical
    // header in memory. Nido's verified header store still authenticates it.
    let link = state.scanner.link();
    let block = if let Some(tor) = link.tor() {
        tor.block(hash)
            .await
            .context("Wallet block unavailable through Tor")?
    } else {
        let peer = match state
            .peer_book
            .own_node
            .as_ref()
            .or(state.peer_book.preferred.as_ref())
        {
            Some(node) => node.target(),
            None => {
                let requester = link.requester().context("Wallet scanner is offline")?;
                let port = crate::own_node::default_port(state.network_kind);
                requester
                    .peer_info()
                    .await?
                    .into_iter()
                    .filter(|(_, services)| services.has(ServiceFlags::NETWORK))
                    .find_map(|(addr, _)| match addr {
                        AddrV2::Ipv4(ip) => Some(Target::Ip(SocketAddr::new(ip.into(), port))),
                        AddrV2::Ipv6(ip) => Some(Target::Ip(SocketAddr::new(ip.into(), port))),
                        AddrV2::TorV3(key) if state.socks5.is_some() => Some(Target::Name(
                            tor_hscrypto::pk::HsId::from(key)
                                .display_unredacted()
                                .to_string(),
                            port,
                        )),
                        _ => None,
                    })
                    .ok_or_else(|| anyhow!("No connected peer serves historical blocks"))?
            }
        };
        crate::tor_p2p::block_from_peer(state.network_kind, &peer, state.socks5, hash)
            .await
            .map_err(|_| anyhow!("Historical wallet block unavailable via the selected peer"))?
    };
    crate::traffic::DOWNLOADED.add(block.total_size() as u64);
    Ok(block)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bdk_wallet::bitcoin::{Network, absolute, constants::genesis_block};

    fn block_with_transactions(count: u32) -> Block {
        let mut block = genesis_block(Network::Regtest);
        let template = block.txdata[0].clone();
        block.txdata = (0..count)
            .map(|i| {
                let mut tx = template.clone();
                tx.lock_time = absolute::LockTime::from_consensus(i);
                tx
            })
            .collect();
        block.header.merkle_root = block.compute_merkle_root().unwrap();
        block
    }

    #[test]
    fn inclusion_proofs_match_bitcoin_for_single_and_odd_levels() {
        for count in [1, 2, 3, 5, 9] {
            let block = block_with_transactions(count);
            let tree = Tree::verified(&block, block.block_hash()).unwrap();
            for (index, tx) in block.txdata.iter().enumerate() {
                let txid = tx.compute_txid();
                assert_eq!(tree.position(&txid).unwrap(), index);
                let mut pos = index;
                let mut current = TxMerkleNode::from_raw_hash(txid.to_raw_hash());
                for sibling in tree.branch(index) {
                    current = if pos & 1 != 0 {
                        parent(sibling, current)
                    } else {
                        parent(current, sibling)
                    };
                    pos >>= 1;
                }
                assert_eq!(current, block.header.merkle_root);
            }
            assert!(tree.position(&Txid::all_zeros()).is_err());
        }
    }

    #[test]
    fn inconsistent_and_mutated_blocks_cannot_produce_a_proof() {
        let mut block = block_with_transactions(3);
        let hash = block.block_hash();
        assert!(Tree::verified(&block, BlockHash::all_zeros()).is_err());
        // Duplicating an odd last transaction gives exactly the same Merkle root.
        block.txdata.push(block.txdata[2].clone());
        assert_eq!(
            block.compute_merkle_root().unwrap(),
            block.header.merkle_root
        );
        assert!(Tree::verified(&block, hash).is_err());
        block.txdata.pop();
        block.txdata.swap(0, 1);
        assert!(Tree::verified(&block, hash).is_err());
        block.txdata.clear();
        assert!(Tree::verified(&block, hash).is_err());
    }
}
