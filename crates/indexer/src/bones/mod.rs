//! Bones (github.com/bonesprotocol/bones-ord): the Relics protocol on Dogecoin. Fungible tokens
//! ("Bones") whose tickers are sealed by inscriptions, minted at a fixed price in BONE, and swapped
//! afterwards in a built-in constant-product pool; BONE itself is minted by burning one of the
//! 3,670,709 bonestone inscriptions (delegates of `babc46e7…ebi0`) to an OP_RETURN output.
//!
//! The reference is a full ord indexer: it decides what a transaction does from where every
//! inscription sits at the end of its block. This index does not rebuild that. A background task
//! follows the main index block by block from the first bonestone block (5,431,819) and carries
//! only the inscriptions Bones can ever read: the bonestones (found by reading the envelope of
//! every inscription the main index lists in the bonestone blocks, as the reference does) and
//! the inscriptions a sealing reveals. Their moves are worked out with ord-dogecoin's flow, exactly
//! as the reference's inscription updater does it (inputs in order, offsets into outputs, fees to
//! the coinbase after the block's other transactions, the reference's subsidy), so the tracked
//! inscriptions end each block where the reference has them. From 5,543,210 the reference's
//! `RelicUpdater` runs on every transaction after that pass. Syndicates and Chests are read (they
//! change which messages are valid) but never run: mainnet never switched them on.
//!
//! Each block is written in one batch with its undo record and the next height, so a crash never
//! leaves half a block and a reorg puts back exactly what the block changed.

pub mod proto;

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use dogeord_core::Config;
use serde::{Deserialize, Serialize};
use serde_json::Value as Json;
use sha2::Digest;
use tokio::time::sleep;
use tracing::{info, warn};

use crate::insc_index as ii;
use crate::store::{self, Batch, Tree};
use crate::{RpcBlock, indexer_rpc_client};
use proto::*;

const STATE_KEY: &[u8] = b"bones_state_v1";
/// The rules this index was built with. Raising it clears the Bones trees and replays.
const RULES: u64 = 1;
const RULES_KEY: &[u8] = b"bones_rules";
/// Undo records and block hashes kept for reorgs.
const KEEP: u64 = 200;
/// Blocks fetched ahead while catching up.
const WINDOW: u64 = 48;

const KIND_STONE: u8 = 1;
const KIND_SEALED: u8 = 2;
/// Revealed by a sealing this block; dropped at the end of the block unless the sealing worked.
const KIND_PENDING: u8 = 3;

// ---------------------------------------------------------------------------
// Blocks

#[derive(Debug, Clone)]
pub struct BIn {
  pub prev: Option<(String, u32)>,
  pub script_sig: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct BOut {
  pub value: u64,
  pub script: Vec<u8>,
  pub address: Option<String>,
}

#[derive(Debug, Clone)]
pub struct BTx {
  pub txid: String,
  pub inputs: Vec<BIn>,
  pub outputs: Vec<BOut>,
}

#[derive(Debug, Clone)]
pub struct BBlock {
  pub height: u64,
  pub hash: String,
  pub time: u64,
  pub txs: Vec<BTx>,
}

fn bblock(height: u64, b: &RpcBlock) -> Result<BBlock> {
  let mut txs = Vec::with_capacity(b.tx.len());
  for tx in &b.tx {
    let inputs = tx
      .vin
      .iter()
      .map(|v| BIn {
        prev: v.txid.clone().zip(v.vout),
        script_sig: v.script_sig.as_ref().and_then(|s| hex::decode(&s.hex).ok()).unwrap_or_default(),
      })
      .collect();
    let mut outputs = Vec::with_capacity(tx.vout.len());
    for o in &tx.vout {
      outputs.push(BOut {
        value: crate::to_satoshis(o.value)?,
        script: hex::decode(o.script_pub_key.hex.as_deref().unwrap_or("")).unwrap_or_default(),
        address: crate::vout_address(o),
      });
    }
    txs.push(BTx { txid: tx.txid.clone(), inputs, outputs });
  }
  Ok(BBlock { height, hash: b.hash.clone(), time: b.time.unwrap_or(0), txs })
}

// ---------------------------------------------------------------------------
// Keys and records

fn be8(n: u64) -> [u8; 8] {
  n.to_be_bytes()
}

fn cat(parts: &[&[u8]]) -> Vec<u8> {
  parts.concat()
}

/// An outpoint as 36 bytes: the txid as displayed, then the vout big-endian.
type Op = [u8; 36];

fn op_of(txid: &str, vout: u32) -> Result<Op> {
  let t = hex::decode(txid).context("txid hex")?;
  if t.len() != 32 {
    bail!("txid {txid} is not 32 bytes");
  }
  let mut o = [0u8; 36];
  o[..32].copy_from_slice(&t);
  o[32..].copy_from_slice(&vout.to_be_bytes());
  Ok(o)
}

fn op_str(o: &Op) -> String {
  format!("{}:{}", hex::encode(&o[..32]), u32::from_be_bytes(o[32..].try_into().unwrap()))
}

const NULL_OP: Op = {
  let mut o = [0u8; 36];
  o[32] = 0xff;
  o[33] = 0xff;
  o[34] = 0xff;
  o[35] = 0xff;
  o
};

/// A fast, collision-tolerant key for the in-memory "might hold something" counters.
fn op_hash(o: &Op) -> u64 {
  u64::from_le_bytes(o[..8].try_into().unwrap()) ^ (u32::from_be_bytes(o[32..].try_into().unwrap()) as u64).rotate_left(29)
}

fn hash160(script: &[u8]) -> [u8; 20] {
  let sha = sha2::Sha256::digest(script);
  let r = ripemd::Ripemd160::digest(sha);
  r.into()
}

fn holder_label(address: &Option<String>, script: &[u8]) -> String {
  match address {
    Some(a) => a.clone(),
    None => format!("script:{}", hex::encode(hash160(script))),
  }
}

// Trees
const T_LOC: u8 = 0;
const T_BAL: u8 = 1;
const T_REL: u8 = 2;
const T_IDX: u8 = 3;
/// bonestones by reveal: height ‖ tx index → id; `#` → how many
const T_STONE: u8 = 4;
const TREE_NAMES: [&str; 5] = ["bones_loc", "bones_bal", "bones_relic", "bones_idx", "bones_stone"];

/// Where a carried inscription is: key `i` + id → this; key `o` + outpoint + offset → id ‖ kind.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Loc {
  pub op: String,
  pub offset: u64,
  pub kind: u8,
  pub burned: bool,
  /// hash160 of the output script (the reference's `RelicOwner`); none when lost
  pub owner: Option<String>,
  pub address: Option<String>,
  pub height: u64,
}

fn k_loc_i(id: &str) -> Vec<u8> {
  cat(&[b"i", id.as_bytes()])
}
fn k_loc_o(op: &Op, offset: u64) -> Vec<u8> {
  cat(&[b"o", op, &be8(offset)])
}
fn k_loc_o_prefix(op: &Op) -> Vec<u8> {
  cat(&[b"o", op])
}

/// Bones held by an output: key `b` + outpoint.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BalRec {
  pub holder: String,
  pub balances: Vec<(RelicId, u128)>,
}

fn k_bal(op: &Op) -> Vec<u8> {
  cat(&[b"b", op])
}

fn k_entry(id: RelicId) -> Vec<u8> {
  cat(&[b"e", &id.key()])
}
fn k_name(relic: u128) -> Vec<u8> {
  cat(&[b"n", &relic.to_be_bytes()])
}
fn k_sealed_name(relic: u128) -> Vec<u8> {
  cat(&[b"s", &relic.to_be_bytes()])
}
fn k_sealed_insc(id: &str) -> Vec<u8> {
  cat(&[b"q", id.as_bytes()])
}
fn k_tx_relic(txid: &str) -> Vec<u8> {
  cat(&[b"t", txid.as_bytes()])
}
fn k_claim(owner: &[u8; 20]) -> Vec<u8> {
  cat(&[b"c", owner])
}
const K_COUNT: &[u8] = b"#";

fn k_act(h: u64, ti: u32) -> Vec<u8> {
  cat(&[b"x", &be8(h), &ti.to_be_bytes()])
}
fn k_act_tx(txid: &str) -> Vec<u8> {
  cat(&[b"X", txid.as_bytes()])
}
fn k_bone_act(id: RelicId, h: u64, ti: u32) -> Vec<u8> {
  cat(&[b"r", &id.key(), &be8(h), &ti.to_be_bytes()])
}
fn k_addr_act(addr: &str, h: u64, ti: u32) -> Vec<u8> {
  cat(&[b"a", addr.as_bytes(), &[0], &be8(h), &ti.to_be_bytes()])
}
fn k_holder(id: RelicId, addr: &str) -> Vec<u8> {
  cat(&[b"H", &id.key(), addr.as_bytes()])
}
fn k_holdings(addr: &str, id: RelicId) -> Vec<u8> {
  cat(&[b"A", addr.as_bytes(), &[0], &id.key()])
}
fn k_holder_count(id: RelicId) -> Vec<u8> {
  cat(&[b"C", &id.key()])
}
fn k_addr_out(addr: &str, op: &Op) -> Vec<u8> {
  cat(&[b"O", addr.as_bytes(), &[0], op])
}
fn k_sealing(relic: u128) -> Vec<u8> {
  cat(&[b"z", &relic.to_be_bytes()])
}

fn u128_of(b: &[u8]) -> u128 {
  u128::from_be_bytes(b.try_into().unwrap_or([0; 16]))
}
fn u64_of(b: &[u8]) -> u64 {
  u64::from_be_bytes(b.try_into().unwrap_or([0; 8]))
}

/// One thing a transaction did.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Event {
  /// BONE minted by burning bonestones
  StonesBurned { stones: u64, amount: String },
  Sealed { ticker: String, inscription: String, fee: String },
  Deployed { id: RelicId },
  Minted { id: RelicId, amount: String, price: String },
  Swapped { id: RelicId, base_amount: String, quote_amount: String, fee: String, sell: bool, exact_input: bool },
  Claimed { amount: String },
  Transferred { id: RelicId, amount: String, output: u32, address: Option<String> },
  Burned { id: RelicId, amount: String },
  Spent { id: RelicId, amount: String, address: String },
  Received { id: RelicId, amount: String, address: String },
  PoolOpened { id: RelicId, base: String, quote: String },
  Error { operation: String, message: String },
  Cenotaph { flaw: String },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TxRecord {
  pub txid: String,
  pub height: u64,
  pub index: u32,
  pub time: u64,
  pub events: Vec<Event>,
  /// Bones this transaction touched
  pub bones: Vec<RelicId>,
  /// addresses whose balances it changed
  pub addresses: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct State {
  next_height: u64,
  hashes: VecDeque<(u64, String)>,
}

struct Trees {
  /// this index's state (the main index's meta tree, except in a dry run)
  meta: Tree,
  /// where the main index keeps `indexed_height`
  main_meta: Tree,
  t: Vec<Tree>,
  undo: Tree,
  /// the main index's trees this one reads
  seq: Tree,
  by_id: Tree,
}

impl Trees {
  fn open(db: &store::Db) -> Result<Self> {
    Self::open_split(db, db)
  }

  /// Bones trees in `own`, the main index read from `main`.
  fn open_split(own: &store::Db, main: &store::Db) -> Result<Self> {
    Ok(Self {
      meta: own.open_tree("meta")?,
      main_meta: main.open_tree("meta")?,
      t: TREE_NAMES.iter().map(|n| own.open_tree(n)).collect::<Result<_>>()?,
      undo: own.open_tree("bones_undo")?,
      seq: main.open_tree("inscription_seq")?,
      by_id: main.open_tree("inscriptions_by_id")?,
    })
  }

  fn get(&self, tree: u8, key: &[u8]) -> Result<Option<Vec<u8>>> {
    Ok(self.t[tree as usize].get(key)?.map(|v| v.to_vec()))
  }

  fn scan(&self, tree: u8, prefix: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
    let mut out = Vec::new();
    self.t[tree as usize].for_each_prefix(prefix, |k, v| {
      out.push((k.to_vec(), v.to_vec()));
      Ok(true)
    })?;
    Ok(out)
  }
}

/// Every write of one block. Reads see the block's own writes.
struct Writes<'a> {
  t: &'a Trees,
  pending: BTreeMap<(u8, Vec<u8>), Option<Vec<u8>>>,
}

impl<'a> Writes<'a> {
  fn new(t: &'a Trees) -> Self {
    Self { t, pending: BTreeMap::new() }
  }
  fn get(&self, tree: u8, key: &[u8]) -> Result<Option<Vec<u8>>> {
    match self.pending.get(&(tree, key.to_vec())) {
      Some(v) => Ok(v.clone()),
      None => self.t.get(tree, key),
    }
  }
  fn scan(&self, tree: u8, prefix: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
    let mut m: BTreeMap<Vec<u8>, Vec<u8>> = self.t.scan(tree, prefix)?.into_iter().collect();
    for ((tr, k), v) in self.pending.range((tree, prefix.to_vec())..) {
      if *tr != tree || !k.starts_with(prefix) {
        break;
      }
      match v {
        Some(v) => m.insert(k.clone(), v.clone()),
        None => m.remove(k),
      };
    }
    Ok(m.into_iter().collect())
  }
  fn put(&mut self, tree: u8, key: Vec<u8>, val: Option<Vec<u8>>) {
    self.pending.insert((tree, key), val);
  }
  fn put_json<T: Serialize>(&mut self, tree: u8, key: Vec<u8>, v: &T) -> Result<()> {
    self.put(tree, key, Some(serde_json::to_vec(v)?));
    Ok(())
  }
  fn get_json<T: for<'de> Deserialize<'de>>(&self, tree: u8, key: &[u8]) -> Result<Option<T>> {
    match self.get(tree, key)? {
      Some(raw) => Ok(Some(serde_json::from_slice(&raw).context("decode bones record")?)),
      None => Ok(None),
    }
  }
  fn add_u128(&mut self, tree: u8, key: Vec<u8>, delta: i128) -> Result<u128> {
    let cur = self.get(tree, &key)?.map(|v| u128_of(&v)).unwrap_or(0);
    let next = if delta >= 0 { cur.checked_add(delta as u128) } else { cur.checked_sub(delta.unsigned_abs()) }.ok_or_else(|| anyhow!("bones counter out of range"))?;
    self.put(tree, key, if next == 0 { None } else { Some(next.to_be_bytes().to_vec()) });
    Ok(next)
  }
}

/// In-memory counts of the outpoints that may hold a carried inscription or a balance, so the
/// hundreds of millions of inputs that hold neither cost no lookup.
#[derive(Default)]
struct Hot {
  loc: HashMap<u64, u32>,
  bal: HashMap<u64, u32>,
}

impl Hot {
  fn bump(m: &mut HashMap<u64, u32>, h: u64, up: bool) {
    if up {
      *m.entry(h).or_default() += 1;
    } else if let Some(c) = m.get_mut(&h) {
      *c -= 1;
      if *c == 0 {
        m.remove(&h);
      }
    }
  }

  fn load(t: &Trees) -> Result<Hot> {
    let mut hot = Hot::default();
    t.t[T_LOC as usize].for_each_prefix(b"o", |k, v| {
      let op: Op = k[1..37].try_into().unwrap();
      // burned and lost inscriptions can never be spent
      if v.get(1) != Some(&1) {
        Self::bump(&mut hot.loc, op_hash(&op), true);
      }
      Ok(true)
    })?;
    t.t[T_BAL as usize].for_each_prefix(b"b", |k, _| {
      let op: Op = k[1..37].try_into().unwrap();
      Self::bump(&mut hot.bal, op_hash(&op), true);
      Ok(true)
    })?;
    Ok(hot)
  }

  /// Follows what a committed block wrote.
  fn apply(&mut self, pending: &BTreeMap<(u8, Vec<u8>), Option<Vec<u8>>>, before: &HashMap<(u8, Vec<u8>), bool>) {
    for ((tree, key), new) in pending {
      let was = before.get(&(*tree, key.clone())).copied().unwrap_or(false);
      let now = match (tree, new) {
        (&T_LOC, Some(v)) if key.first() == Some(&b'o') => v.get(1) != Some(&1),
        (&T_BAL, Some(_)) if key.first() == Some(&b'b') => true,
        _ => false,
      };
      let relevant = (*tree == T_LOC || *tree == T_BAL) && key.first().is_some_and(|c| *c == b'o' || *c == b'b');
      if !relevant || was == now {
        continue;
      }
      let op: Op = key[1..37].try_into().unwrap();
      let m = if *tree == T_LOC { &mut self.loc } else { &mut self.bal };
      Self::bump(m, op_hash(&op), now);
    }
  }
}

// ---------------------------------------------------------------------------
// The inscription pass: where the carried inscriptions are at the end of the block

/// `o` row value: kind at [0], burned flag at [1], the output's value at [2..10] (so spending it
/// needs no call to the node), then the inscription id.
fn o_val(kind: u8, burned: bool, value: u64, id: &str) -> Vec<u8> {
  cat(&[&[kind, burned as u8], &be8(value), id.as_bytes()])
}

#[derive(Debug, Clone)]
struct Flot {
  offset: u64,
  id: String,
  kind: u8,
  burned: bool,
  /// where it was, for an inscription that already existed
  old: Option<(Op, u64)>,
}

/// An inscription carried at the end of the block on an output of one of the block's transactions.
#[derive(Debug, Clone)]
struct Placed {
  vout: u32,
  offset: u64,
  id: String,
  kind: u8,
  burned: bool,
}

/// Output values of transactions outside the block, fetched from the node as needed.
struct Values<'a> {
  config: &'a Config,
  in_block: HashMap<&'a str, &'a BTx>,
  /// outputs of recent blocks' transactions
  recent: &'a Recent,
  cache: HashMap<String, Vec<u64>>,
  /// values of carried outputs, from their rows
  known: HashMap<(String, u32), u64>,
}

/// Output values of the transactions of the last few blocks, so the common case of spending a
/// recent output needs no call to the node.
#[derive(Default)]
pub(crate) struct Recent {
  by_txid: HashMap<String, Vec<u64>>,
  order: VecDeque<(u64, Vec<String>)>,
}

impl Recent {
  const BLOCKS: usize = 30;

  fn push(&mut self, b: &BBlock) {
    let txids: Vec<String> = b.txs.iter().map(|t| t.txid.clone()).collect();
    for t in &b.txs {
      self.by_txid.insert(t.txid.clone(), t.outputs.iter().map(|o| o.value).collect());
    }
    self.order.push_back((b.height, txids));
    while self.order.len() > Self::BLOCKS {
      if let Some((_, old)) = self.order.pop_front() {
        for t in old {
          self.by_txid.remove(&t);
        }
      }
    }
  }

  fn clear(&mut self) {
    self.by_txid.clear();
    self.order.clear();
  }
}

impl<'a> Values<'a> {
  fn new(config: &'a Config, b: &'a BBlock, recent: &'a Recent) -> Self {
    Self { config, in_block: b.txs.iter().map(|t| (t.txid.as_str(), t)).collect(), recent, cache: HashMap::new(), known: HashMap::new() }
  }

  /// The values of these outpoints, in order.
  fn of(&mut self, prevs: &[(String, u32)]) -> Result<Vec<u64>> {
    let missing: Vec<String> = {
      let mut seen = HashSet::new();
      prevs
        .iter()
        .filter(|(t, v)| !self.known.contains_key(&(t.clone(), *v)) && !self.in_block.contains_key(t.as_str()) && !self.recent.by_txid.contains_key(t) && !self.cache.contains_key(t))
        .filter(|(t, _)| seen.insert(t.clone()))
        .map(|(t, _)| t.clone())
        .collect()
    };
    if !missing.is_empty() {
      let config = self.config.clone();
      let fetched = tokio::runtime::Handle::current().block_on(fetch_values(config, missing))?;
      self.cache.extend(fetched);
    }
    prevs
      .iter()
      .map(|(t, v)| {
        if let Some(known) = self.known.get(&(t.clone(), *v)) {
          return Ok(*known);
        }
        let vals: Vec<u64> = match self.in_block.get(t.as_str()) {
          Some(tx) => tx.outputs.iter().map(|o| o.value).collect(),
          None => self.recent.by_txid.get(t).or_else(|| self.cache.get(t)).cloned().ok_or_else(|| anyhow!("no outputs for {t}"))?,
        };
        vals.get(*v as usize).copied().ok_or_else(|| anyhow!("{t}:{v} has no such output"))
      })
      .collect()
  }
}

async fn fetch_values(config: Config, txids: Vec<String>) -> Result<HashMap<String, Vec<u64>>> {
  let client = indexer_rpc_client()?;
  let mut out = HashMap::new();
  for chunk in txids.chunks(32) {
    let mut set = tokio::task::JoinSet::new();
    for t in chunk {
      let (cfg, t) = (config.clone(), t.clone());
      set.spawn(async move {
        let tx: Json = crate::rpc_call(client, &cfg, "getrawtransaction", serde_json::json!([t, true])).await?;
        let vals = tx["vout"]
          .as_array()
          .ok_or_else(|| anyhow!("getrawtransaction {t}: no vout"))?
          .iter()
          .map(|o| crate::to_satoshis(o["value"].as_f64().unwrap_or(-1.0)))
          .collect::<Result<Vec<u64>>>()?;
        Ok::<_, anyhow::Error>((t, vals))
      });
    }
    while let Some(r) = set.join_next().await {
      let (t, v) = r.context("join value fetch")??;
      out.insert(t, v);
    }
  }
  Ok(out)
}

/// The carried inscriptions on an output: (offset, kind, burned, id), and the output's value.
#[allow(clippy::type_complexity)]
fn read_o_rows(w: &Writes, op: &Op) -> Result<(Vec<(u64, u8, bool, String)>, Option<u64>)> {
  let mut out = Vec::new();
  let mut value = None;
  for (k, v) in w.scan(T_LOC, &k_loc_o_prefix(op))? {
    let offset = u64_of(&k[37..45]);
    value = Some(u64_of(&v[2..10]));
    out.push((offset, v[0], v[1] == 1, String::from_utf8_lossy(&v[10..]).into_owned()));
  }
  Ok((out, value))
}

/// Moves the carried inscriptions through block `b` in ord-dogecoin's order (every transaction
/// but the coinbase, then the coinbase with the fees' inscriptions). `reveals` are the carried
/// inscriptions this block makes: transaction index → (id, kind).
fn inscription_pass(w: &mut Writes, hot: &Hot, b: &BBlock, reveals: &HashMap<u32, (String, u8)>, values: &mut Values) -> Result<HashMap<String, Vec<Placed>>> {
  let h = b.height;
  let subsidy = ord_subsidy(h);
  let mut block_flotsam: Vec<Flot> = Vec::new();
  // fees of the transactions before index i (non-coinbase), once anything has needed them
  let mut fees: Vec<u64> = Vec::new();
  let order = (1..b.txs.len()).chain(std::iter::once(0));
  for ti in order {
    let tx = &b.txs[ti];
    let is_cb = ti == 0;
    let mut flots: Vec<Flot> = Vec::new();
    if !is_cb {
      let mut found: Vec<(usize, Vec<(u64, u8, bool, String)>, Op)> = Vec::new();
      for (ii, vin) in tx.inputs.iter().enumerate() {
        let Some((pt, pv)) = &vin.prev else { continue };
        let op = op_of(pt, *pv)?;
        // outputs made earlier in this block are not counted in `hot` until it commits
        let (rows, value) = if hot.loc.contains_key(&op_hash(&op)) || values.in_block.contains_key(pt.as_str()) { read_o_rows(w, &op)? } else { (Vec::new(), None) };
        if let Some(v) = value {
          values.known.insert((pt.clone(), *pv), v);
        }
        let rows: Vec<_> = rows.into_iter().filter(|r| !r.2).collect();
        if !rows.is_empty() {
          found.push((ii, rows, op));
        }
      }
      if let Some(last) = found.last().map(|f| f.0) {
        let prevs: Vec<(String, u32)> = tx.inputs[..last].iter().map(|i| i.prev.clone().unwrap()).collect();
        let vals = values.of(&prevs)?;
        for (ii, rows, op) in found {
          let base: u64 = vals[..ii].iter().sum();
          for (offset, kind, burned, id) in rows {
            flots.push(Flot { offset: base + offset, id, kind, burned, old: Some((op, offset)) });
          }
        }
      }
    }
    if let Some((id, kind)) = reveals.get(&(ti as u32)) {
      if flots.iter().any(|f| f.offset == 0) {
        warn!("bones: block {h} tx {ti}: the reveal of {id} lands on an inscribed sat; skipped as the reference would");
      } else {
        flots.push(Flot { offset: 0, id: id.clone(), kind: *kind, burned: false, old: None });
      }
    }
    if is_cb {
      flots.append(&mut block_flotsam);
    }
    if flots.is_empty() {
      continue;
    }
    flots.sort_by_key(|f| f.offset);
    let out_total: u64 = tx.outputs.iter().map(|o| o.value).sum();
    let mut output_value = 0u64;
    let mut it = flots.into_iter().peekable();
    for (vout, out) in tx.outputs.iter().enumerate() {
      let end = output_value + out.value;
      while let Some(f) = it.peek() {
        if f.offset >= end {
          break;
        }
        let f = it.next().unwrap();
        let op = op_of(&tx.txid, vout as u32)?;
        place(w, f, op, output_value, out, h)?;
      }
      output_value = end;
    }
    let rest: Vec<Flot> = it.collect();
    if rest.is_empty() {
      continue;
    }
    if is_cb {
      for f in rest {
        lose(w, f, h)?;
      }
      continue;
    }
    // into the fees: the offset in the block's reward stream (the subsidy, then each earlier
    // transaction's fee in block order)
    while fees.len() < ti {
      let j = fees.len();
      if j == 0 {
        fees.push(0);
        continue;
      }
      let t = &b.txs[j];
      let prevs: Vec<(String, u32)> = t.inputs.iter().filter_map(|i| i.prev.clone()).collect();
      let input: u64 = values.of(&prevs)?.iter().sum();
      let output: u64 = t.outputs.iter().map(|o| o.value).sum();
      fees.push(input.saturating_sub(output));
    }
    let reward_before: u64 = subsidy + fees[1..ti].iter().sum::<u64>();
    for f in rest {
      block_flotsam.push(Flot { offset: reward_before + f.offset - out_total, ..f });
    }
  }
  // the carried inscriptions now on this block's outputs
  let mut placed: HashMap<String, Vec<Placed>> = HashMap::new();
  for ((tree, key), v) in &w.pending {
    if *tree != T_LOC || key.first() != Some(&b'o') {
      continue;
    }
    let Some(v) = v else { continue };
    let op: Op = key[1..37].try_into().unwrap();
    let txid = hex::encode(&op[..32]);
    if !values.in_block.contains_key(txid.as_str()) {
      continue;
    }
    placed.entry(txid).or_default().push(Placed {
      vout: u32::from_be_bytes(op[32..].try_into().unwrap()),
      offset: u64_of(&key[37..45]),
      kind: v[0],
      burned: v[1] == 1,
      id: String::from_utf8_lossy(&v[10..]).into_owned(),
    });
  }
  for v in placed.values_mut() {
    v.sort_by_key(|p| (p.vout, p.offset));
  }
  Ok(placed)
}

fn place(w: &mut Writes, f: Flot, op: Op, output_start: u64, out: &BOut, h: u64) -> Result<()> {
  if let Some((old_op, old_offset)) = f.old {
    w.put(T_LOC, k_loc_o(&old_op, old_offset), None);
  }
  let burned = f.burned || is_op_return(&out.script);
  let offset = f.offset - output_start;
  w.put(T_LOC, k_loc_o(&op, offset), Some(o_val(f.kind, burned, out.value, &f.id)));
  let loc = Loc { op: op_str(&op), offset, kind: f.kind, burned, owner: Some(hex::encode(hash160(&out.script))), address: out.address.clone(), height: h };
  w.put_json(T_LOC, k_loc_i(&f.id), &loc)
}

fn lose(w: &mut Writes, f: Flot, h: u64) -> Result<()> {
  if let Some((old_op, old_offset)) = f.old {
    w.put(T_LOC, k_loc_o(&old_op, old_offset), None);
  }
  let loc = Loc { op: op_str(&NULL_OP), offset: 0, kind: f.kind, burned: f.burned, owner: None, address: None, height: h };
  w.put_json(T_LOC, k_loc_i(&f.id), &loc)
}

// ---------------------------------------------------------------------------
// The Bones pass (the reference's RelicUpdater)

struct Balances {
  total: HashMap<RelicId, u128>,
  safe: HashMap<RelicId, u128>,
  burned: HashMap<RelicId, u128>,
  allocated: Vec<HashMap<RelicId, u128>>,
  incoming: HashMap<(String, RelicId), u128>,
}

fn sub(a: u128, b: u128) -> Result<u128> {
  a.checked_sub(b).ok_or_else(|| anyhow!("bones balance underflow"))
}

impl Balances {
  fn get(&self, id: RelicId) -> u128 {
    self.total.get(&id).copied().unwrap_or(0)
  }
  fn get_safe(&self, id: RelicId) -> u128 {
    self.safe.get(&id).copied().unwrap_or(0)
  }
  fn remove(&mut self, id: RelicId, amount: u128) -> Result<()> {
    let total = self.total.entry(id).or_default();
    *total = sub(*total, amount)?;
    let t = *total;
    let safe = self.safe.entry(id).or_default();
    if t < *safe {
      *safe = t;
    }
    Ok(())
  }
  fn remove_safe(&mut self, id: RelicId, amount: u128) -> Result<()> {
    let total = self.total.entry(id).or_default();
    *total = sub(*total, amount)?;
    let safe = self.safe.entry(id).or_default();
    *safe = sub(*safe, amount)?;
    Ok(())
  }
  fn add(&mut self, id: RelicId, amount: u128) {
    *self.total.entry(id).or_default() += amount;
  }
  fn add_safe(&mut self, id: RelicId, amount: u128) {
    *self.total.entry(id).or_default() += amount;
    *self.safe.entry(id).or_default() += amount;
  }
  fn burn(&mut self, id: RelicId, amount: u128) {
    *self.burned.entry(id).or_default() += amount;
  }
  fn burn_all(&mut self) {
    for (id, balance) in self.total.clone() {
      self.burn(id, balance);
    }
    self.total.clear();
    self.safe.clear();
  }
  fn allocate_all(&mut self, output: usize) {
    for (id, balance) in self.total.clone() {
      self.allocate(output, id, balance);
    }
    self.total.clear();
    self.safe.clear();
  }
  fn allocate(&mut self, output: usize, id: RelicId, amount: u128) {
    if amount > 0 {
      *self.allocated[output].entry(id).or_default() += amount;
    }
  }
  fn allocate_transfers(&mut self, transfers: &[Transfer], default: Option<RelicId>, tx: &BTx) -> Result<()> {
    self.safe.clear();
    for Transfer { id, amount, output } in transfers.iter().copied() {
      let output = output as usize;
      let id = if id == RelicId::default() {
        let Some(id) = default else { continue };
        id
      } else {
        id
      };
      let Some(balance) = self.total.get_mut(&id) else { continue };
      let allocated = &mut self.allocated;
      let mut allocate = |balance: &mut u128, amount: u128, output: usize| -> Result<()> {
        if amount > 0 {
          *balance = sub(*balance, amount)?;
          *allocated[output].entry(id).or_default() += amount;
        }
        Ok(())
      };
      if output == tx.outputs.len() {
        let destinations: Vec<usize> = tx.outputs.iter().enumerate().filter_map(|(i, o)| (!is_op_return(&o.script)).then_some(i)).collect();
        if !destinations.is_empty() {
          if amount == 0 {
            let each = *balance / destinations.len() as u128;
            let remainder = (*balance % destinations.len() as u128) as usize;
            for (i, out) in destinations.iter().enumerate() {
              allocate(balance, if i < remainder { each + 1 } else { each }, *out)?;
            }
          } else {
            for out in destinations {
              let a = amount.min(*balance);
              allocate(balance, a, out)?;
            }
          }
        }
      } else {
        let a = if amount == 0 { *balance } else { amount.min(*balance) };
        allocate(balance, a, output)?;
      }
    }
    Ok(())
  }
}

struct RelicPass<'b> {
  b: &'b BBlock,
  burned: HashMap<RelicId, u128>,
  claimable: HashMap<[u8; 20], u128>,
  unsafe_txids: HashSet<&'b str>,
  placed: &'b HashMap<String, Vec<Placed>>,
  /// sealing transaction → the input-0 scriptSigs of its inscription's transactions
  sealings: &'b HashMap<u32, Vec<Vec<u8>>>,
  /// the next Bone number
  relics: u64,
  in_block: HashSet<&'b str>,
  /// transactions that got a record
  records: usize,
}

struct TxOut<'a> {
  rec: TxRecord,
  bones: HashSet<RelicId>,
  addrs: HashSet<String>,
  _p: std::marker::PhantomData<&'a ()>,
}

impl TxOut<'_> {
  fn ev(&mut self, e: Event) {
    match &e {
      Event::Deployed { id } | Event::Minted { id, .. } | Event::Swapped { id, .. } | Event::Burned { id, .. } | Event::PoolOpened { id, .. } => {
        self.bones.insert(*id);
      }
      Event::Transferred { id, address, .. } => {
        self.bones.insert(*id);
        if let Some(a) = address {
          self.addrs.insert(a.clone());
        }
      }
      Event::Spent { id, address, .. } | Event::Received { id, address, .. } => {
        self.bones.insert(*id);
        self.addrs.insert(address.clone());
      }
      Event::StonesBurned { .. } => {
        self.bones.insert(RELIC_ID);
      }
      _ => {}
    }
    self.rec.events.push(e);
  }
  fn err(&mut self, operation: &str, e: RelicError) {
    self.rec.events.push(Event::Error { operation: operation.into(), message: e.to_string() });
  }
}

impl<'b> RelicPass<'b> {
  fn entry(&self, w: &Writes, id: RelicId) -> Result<Option<RelicEntry>> {
    w.get_json(T_REL, &k_entry(id))
  }

  fn put_entry(&self, w: &mut Writes, id: RelicId, e: &RelicEntry) -> Result<()> {
    w.put_json(T_REL, k_entry(id), e)
  }

  /// The script hash of the output an inscription sits on, none when it is lost.
  fn owner_of(&self, w: &Writes, insc: &str) -> Result<Option<[u8; 20]>> {
    let loc: Option<Loc> = w.get_json(T_LOC, &k_loc_i(insc))?;
    Ok(loc.and_then(|l| l.owner).and_then(|o| hex::decode(o).ok()).and_then(|b| b.try_into().ok()))
  }

  fn index_tx(&mut self, w: &mut Writes, hot: &Hot, ti: u32, art: Option<&RelicArtifact>) -> Result<()> {
    let b = self.b;
    let tx = &b.txs[ti as usize];
    let txid = tx.txid.as_str();
    let mut out = TxOut {
      rec: TxRecord { txid: tx.txid.clone(), height: b.height, index: ti, time: b.time, events: Vec::new(), bones: Vec::new(), addresses: Vec::new() },
      bones: HashSet::new(),
      addrs: HashSet::new(),
      _p: std::marker::PhantomData,
    };

    // balances of the inputs
    let mut bal = Balances { total: HashMap::new(), safe: HashMap::new(), burned: HashMap::new(), allocated: vec![HashMap::new(); tx.outputs.len()], incoming: HashMap::new() };
    for vin in &tx.inputs {
      let Some((pt, pv)) = &vin.prev else { continue };
      let op = op_of(pt, *pv)?;
      if !hot.bal.contains_key(&op_hash(&op)) && !self.in_block.contains(pt.as_str()) {
        continue;
      }
      let Some(raw) = w.get(T_BAL, &k_bal(&op))? else { continue };
      let rec: BalRec = serde_json::from_slice(&raw)?;
      w.put(T_BAL, k_bal(&op), None);
      w.put(T_IDX, k_addr_out(&rec.holder, &op), None);
      for (id, amount) in &rec.balances {
        *bal.total.entry(*id).or_default() += amount;
        if !self.unsafe_txids.contains(pt.as_str()) {
          *bal.safe.entry(*id).or_default() += amount;
        }
        *bal.incoming.entry((rec.holder.clone(), *id)).or_default() += amount;
        holder_add(w, *id, &rec.holder, -(*amount as i128))?;
      }
    }

    if let Some(amount) = self.mint_base_token(w, txid, &mut out)? {
      bal.add_safe(RELIC_ID, amount);
    }

    if let Some(RelicArtifact::Keepsake(k)) = art {
      if k.sealing {
        match self.seal(w, ti, txid, bal.get(RELIC_ID), &mut out)? {
          Ok(fee) => {
            bal.remove(RELIC_ID, fee)?;
            bal.burn(RELIC_ID, fee);
          }
          Err(e) => out.err("seal", e),
        }
      }
      let enshrined = if let Some(e) = k.enshrining {
        match self.enshrine(w, ti, txid, e, &mut out)? {
          Ok(id) => Some(id),
          Err(e) => {
            out.err("deploy", e);
            None
          }
        }
      } else {
        None
      };
      if let Some(swap) = &k.swap {
        let input = swap.input.unwrap_or(RELIC_ID);
        let output = swap.output.unwrap_or(RELIC_ID);
        match self.swap(w, swap, input, output, bal.get_safe(input), &mut out)? {
          Ok((input_amount, output_amount, fees)) => {
            bal.remove_safe(input, input_amount)?;
            bal.add(output, output_amount);
            for (owner, fee) in fees {
              match owner {
                Some(owner) => *self.claimable.entry(owner).or_default() += fee,
                None => bal.burn(RELIC_ID, fee),
              }
            }
          }
          Err(e) => out.err("swap", e),
        }
      }
      if let Some(id) = k.mint {
        let id = if id == RelicId::default() { enshrined } else { Some(id) };
        if let Some(id) = id {
          match self.mint(w, id, bal.get(RELIC_ID), &mut out)? {
            Ok((amount, price)) => {
              bal.remove(RELIC_ID, price)?;
              bal.add(id, amount);
            }
            Err(e) => out.err("mint", e),
          }
        }
      }
      // Syndicates (summon, encase, release) are not live on mainnet: never run.
      if let Some(claim) = k.claim {
        let claim = claim as usize;
        let owner = hash160(&tx.outputs[claim].script);
        match self.claim(w, owner, &mut out)? {
          Some(amount) => bal.allocate(claim, RELIC_ID, amount),
          None => out.err("claim", RelicError::NoClaimableBalance),
        }
      }
      bal.allocate_transfers(&k.transfers, enshrined, tx)?;
    }
    if let Some(RelicArtifact::Cenotaph(c)) = art {
      out.ev(Event::Cenotaph { flaw: c.flaw.map(|f| f.to_string()).unwrap_or_default() });
    }

    let first_non_op_return = || tx.outputs.iter().position(|o| !is_op_return(&o.script));
    let default_output = match art {
      None => first_non_op_return(),
      Some(RelicArtifact::Keepsake(k)) => k.pointer.map(|p| p as usize).or_else(first_non_op_return),
      Some(RelicArtifact::Cenotaph(_)) => None,
    };
    match default_output {
      Some(vout) => bal.allocate_all(vout),
      None => bal.burn_all(),
    }

    self.finalize(w, ti, tx, bal, &mut out)?;
    self.unsafe_txids.insert(&tx.txid);

    if !out.rec.events.is_empty() {
      let mut bones: Vec<RelicId> = out.bones.into_iter().collect();
      bones.sort();
      let mut addrs: Vec<String> = out.addrs.into_iter().collect();
      addrs.sort();
      out.rec.bones = bones.clone();
      out.rec.addresses = addrs.clone();
      let h = b.height;
      self.records += 1;
      w.put_json(T_IDX, k_act(h, ti), &out.rec)?;
      w.put(T_IDX, k_act_tx(txid), Some(cat(&[&be8(h), &ti.to_be_bytes()])));
      for id in bones {
        w.put(T_IDX, k_bone_act(id, h, ti), Some(Vec::new()));
      }
      for a in addrs {
        w.put(T_IDX, k_addr_act(&a, h, ti), Some(Vec::new()));
      }
    }
    Ok(())
  }

  fn finalize(&mut self, w: &mut Writes, _ti: u32, tx: &BTx, mut bal: Balances, out: &mut TxOut) -> Result<()> {
    let mut outgoing: HashMap<(String, RelicId), u128> = HashMap::new();
    for (vout, balances) in std::mem::take(&mut bal.allocated).into_iter().enumerate() {
      if balances.is_empty() {
        continue;
      }
      let o = &tx.outputs[vout];
      if is_op_return(&o.script) {
        for (id, amount) in &balances {
          *bal.burned.entry(*id).or_default() += amount;
        }
        continue;
      }
      let mut balances: Vec<(RelicId, u128)> = balances.into_iter().collect();
      balances.sort();
      let op = op_of(&tx.txid, vout as u32)?;
      let holder = holder_label(&o.address, &o.script);
      for (id, amount) in &balances {
        if o.address.is_some() {
          *outgoing.entry((holder.clone(), *id)).or_default() += amount;
        }
        out.ev(Event::Transferred { id: *id, amount: amount.to_string(), output: vout as u32, address: o.address.clone() });
        holder_add(w, *id, &holder, *amount as i128)?;
      }
      w.put(T_IDX, k_addr_out(&holder, &op), Some(Vec::new()));
      w.put(T_BAL, k_bal(&op), Some(serde_json::to_vec(&BalRec { holder, balances })?));
    }
    let mut incoming: Vec<((String, RelicId), u128)> = bal.incoming.into_iter().collect();
    incoming.sort();
    for ((address, id), spent) in incoming {
      if address.starts_with("script:") {
        continue;
      }
      match outgoing.remove(&(address.clone(), id)) {
        Some(received) if received > spent => out.ev(Event::Received { id, amount: (received - spent).to_string(), address }),
        Some(received) if received == spent => {}
        Some(received) => out.ev(Event::Spent { id, amount: (spent - received).to_string(), address }),
        None => out.ev(Event::Spent { id, amount: spent.to_string(), address }),
      }
    }
    let mut outgoing: Vec<((String, RelicId), u128)> = outgoing.into_iter().collect();
    outgoing.sort();
    for ((address, id), received) in outgoing {
      out.ev(Event::Received { id, amount: received.to_string(), address });
    }
    let mut burned: Vec<(RelicId, u128)> = bal.burned.into_iter().collect();
    burned.sort();
    for (id, amount) in burned {
      *self.burned.entry(id).or_default() += amount;
      if amount > 0 {
        out.ev(Event::Burned { id, amount: amount.to_string() });
      }
    }
    Ok(())
  }

  /// BONE for every burned bonestone on this transaction's outputs.
  fn mint_base_token(&mut self, w: &mut Writes, txid: &str, out: &mut TxOut) -> Result<Option<u128>> {
    let n = self.placed.get(txid).map(|v| v.iter().filter(|p| p.kind == KIND_STONE && p.burned).count()).unwrap_or(0) as u128;
    if n == 0 {
      return Ok(None);
    }
    let mut bone = self.entry(w, RELIC_ID)?.ok_or_else(|| anyhow!("BONE entry missing"))?;
    let terms = bone.mint_terms.unwrap();
    if bone.state.mints + n > terms.cap.unwrap() {
      bail!("too many mints of the base token at {txid}: is the cap set correctly?");
    }
    bone.state.mints += n;
    let amount = terms.amount.unwrap() * n;
    self.put_entry(w, RELIC_ID, &bone)?;
    out.ev(Event::StonesBurned { stones: n as u64, amount: amount.to_string() });
    out.ev(Event::Minted { id: RELIC_ID, amount: amount.to_string(), price: "0".into() });
    Ok(Some(amount))
  }

  fn seal(&mut self, w: &mut Writes, ti: u32, txid: &str, base_balance: u128, out: &mut TxOut) -> Result<std::result::Result<u128, RelicError>> {
    let insc = format!("{txid}i0");
    let Some(scripts) = self.sealings.get(&ti) else {
      return Ok(Err(RelicError::InscriptionMissing));
    };
    let refs: Vec<&[u8]> = scripts.iter().map(|s| s.as_slice()).collect();
    let metadata = match parse_envelope(&refs) {
      Envelope::Complete { metadata, .. } => metadata,
      // the main index has an inscription the reference's parser would not see
      _ => {
        warn!("bones: sealing {insc}: the main index has the inscription but the reference parser does not read it");
        return Ok(Err(RelicError::InscriptionMissing));
      }
    };
    let spaced = match ticker_of_metadata(metadata.as_deref()) {
      Ok(s) => s,
      Err(e) => return Ok(Err(e)),
    };
    if spaced == RELIC_NAME.parse::<SpacedRelic>().unwrap() {
      return Ok(Err(RelicError::SealingBaseToken));
    }
    if w.get(T_REL, &k_sealed_name(spaced.relic.0))?.is_some() {
      return Ok(Err(RelicError::SealingAlreadyExists(spaced.to_string())));
    }
    let fee = spaced.relic.sealing_fee();
    if base_balance < fee {
      return Ok(Err(RelicError::SealingInsufficientBalance(fee)));
    }
    w.put(T_REL, k_sealed_name(spaced.relic.0), Some(insc.as_bytes().to_vec()));
    w.put(T_REL, k_sealed_insc(&insc), Some(cat(&[&spaced.relic.0.to_be_bytes(), &spaced.spacers.to_be_bytes()])));
    w.put(T_IDX, k_sealing(spaced.relic.0), Some(serde_json::to_vec(&serde_json::json!({"inscription": insc, "txid": txid, "height": self.b.height, "spacers": spaced.spacers}))?));
    // from now on it is carried for good
    if let Some(mut loc) = w.get_json::<Loc>(T_LOC, &k_loc_i(&insc))? {
      loc.kind = KIND_SEALED;
      if let Ok(op) = op_from_str(&loc.op)
        && op != NULL_OP
      {
        if let Some(mut row) = w.get(T_LOC, &k_loc_o(&op, loc.offset))? {
          row[0] = KIND_SEALED;
          w.put(T_LOC, k_loc_o(&op, loc.offset), Some(row));
        }
      }
      w.put_json(T_LOC, k_loc_i(&insc), &loc)?;
    }
    out.ev(Event::Sealed { ticker: spaced.to_string(), inscription: insc, fee: fee.to_string() });
    Ok(Ok(fee))
  }

  fn enshrine(&mut self, w: &mut Writes, ti: u32, txid: &str, e: Enshrining, out: &mut TxOut) -> Result<std::result::Result<RelicId, RelicError>> {
    let Some(on) = self.placed.get(txid).filter(|v| !v.is_empty()) else {
      return Ok(Err(RelicError::InscriptionMissing));
    };
    let mut found = None;
    for p in on {
      if let Some(raw) = w.get(T_REL, &k_sealed_insc(&p.id))? {
        found = Some((SpacedRelic::new(Relic(u128_of(&raw[..16])), u32::from_be_bytes(raw[16..20].try_into().unwrap())), p.id.clone()));
        break;
      }
    }
    let Some((spaced, owner)) = found else {
      return Ok(Err(RelicError::SealingNotFound));
    };
    if w.get(T_REL, &k_name(spaced.relic.0))?.is_some() {
      return Ok(Err(RelicError::RelicAlreadyEnshrined));
    }
    let id = RelicId { block: self.b.height, tx: ti };
    w.put(T_REL, k_name(spaced.relic.0), Some(id.key().to_vec()));
    w.put(T_REL, k_tx_relic(txid), Some(spaced.relic.0.to_be_bytes().to_vec()));
    let number = self.relics;
    self.relics += 1;
    w.put(T_REL, K_COUNT.to_vec(), Some(self.relics.to_be_bytes().to_vec()));
    let entry = RelicEntry {
      block: id.block,
      enshrining: txid.to_string(),
      number,
      relic: spaced.relic.0,
      spacers: spaced.spacers,
      symbol: e.symbol,
      owner: Some(owner),
      mint_terms: e.mint_terms,
      state: RelicState { subsidy: e.subsidy.unwrap_or_default(), subsidy_remaining: e.subsidy.unwrap_or_default(), ..Default::default() },
      pool: None,
      timestamp: self.b.time,
      turbo: e.turbo,
    };
    self.put_entry(w, id, &entry)?;
    out.ev(Event::Deployed { id });
    Ok(Ok(id))
  }

  #[allow(clippy::type_complexity)]
  fn swap(&mut self, w: &mut Writes, swap: &Swap, input: RelicId, output: RelicId, input_balance: u128, out: &mut TxOut) -> Result<std::result::Result<(u128, u128, Vec<(Option<[u8; 20]>, u128)>), RelicError>> {
    if input == output {
      bail!("the parser produced a swap with input == output");
    }
    let input_entry = self.entry(w, input)?;
    let output_entry = self.entry(w, output)?;
    let h = self.b.height;
    let calc = (|| -> std::result::Result<(Option<BalanceDiff>, Option<BalanceDiff>), RelicError> {
      let simple = |direction: SwapDirection| {
        if swap.is_exact_input {
          PoolSwap::Input { direction, input: swap.input_amount.unwrap_or_default(), min_output: swap.output_amount }
        } else {
          PoolSwap::Output { direction, output: swap.output_amount.unwrap_or_default(), max_input: swap.input_amount }
        }
      };
      let ie = input_entry.as_ref().ok_or(RelicError::RelicNotFound(input))?;
      let oe = output_entry.as_ref().ok_or(RelicError::RelicNotFound(output))?;
      if input == RELIC_ID {
        Ok((None, Some(oe.swap(simple(SwapDirection::BaseToQuote), Some(input_balance), h)?)))
      } else if output == RELIC_ID {
        Ok((Some(ie.swap(simple(SwapDirection::QuoteToBase), Some(input_balance), h)?), None))
      } else if swap.is_exact_input {
        let sell = ie.swap(PoolSwap::Input { direction: SwapDirection::QuoteToBase, input: swap.input_amount.unwrap_or_default(), min_output: None }, Some(input_balance), h)?;
        let buy = oe.swap(PoolSwap::Input { direction: SwapDirection::BaseToQuote, input: sell.output, min_output: swap.output_amount }, None, h)?;
        Ok((Some(sell), Some(buy)))
      } else {
        let buy = oe.swap(PoolSwap::Output { direction: SwapDirection::BaseToQuote, output: swap.output_amount.unwrap_or_default(), max_input: None }, None, h)?;
        let sell = ie.swap(PoolSwap::Output { direction: SwapDirection::QuoteToBase, output: buy.input, max_input: swap.input_amount }, Some(input_balance), h)?;
        Ok((Some(sell), Some(buy)))
      }
    })();
    let (sell, buy) = match calc {
      Ok(v) => v,
      Err(e) => return Ok(Err(e)),
    };
    let mut fees = Vec::new();
    if let Some(diff) = sell {
      fees.push(self.swap_apply(w, swap, input, &mut input_entry.clone().unwrap(), diff, out)?);
    }
    if let Some(diff) = buy {
      fees.push(self.swap_apply(w, swap, output, &mut output_entry.clone().unwrap(), diff, out)?);
    }
    Ok(Ok(match (sell, buy) {
      (Some(s), None) => (s.input, s.output, fees),
      (None, Some(b)) => (b.input, b.output, fees),
      (Some(s), Some(b)) => (s.input, b.output, fees),
      (None, None) => unreachable!(),
    }))
  }

  fn swap_apply(&mut self, w: &mut Writes, swap: &Swap, id: RelicId, entry: &mut RelicEntry, diff: BalanceDiff, out: &mut TxOut) -> Result<(Option<[u8; 20]>, u128)> {
    entry.pool.as_mut().unwrap().apply(diff);
    self.put_entry(w, id, entry)?;
    let owner = if diff.fee > 0 {
      match &entry.owner {
        Some(insc) => self.owner_of(w, insc)?,
        None => None,
      }
    } else {
      None
    };
    let (base, quote, sell) = match diff.direction {
      SwapDirection::BaseToQuote => (diff.input, diff.output, false),
      SwapDirection::QuoteToBase => (diff.output, diff.input, true),
    };
    out.ev(Event::Swapped { id, base_amount: base.to_string(), quote_amount: quote.to_string(), fee: diff.fee.to_string(), sell, exact_input: swap.is_exact_input });
    Ok((owner, diff.fee))
  }

  fn mint(&mut self, w: &mut Writes, id: RelicId, base_balance: u128, out: &mut TxOut) -> Result<std::result::Result<(u128, u128), RelicError>> {
    if id == RELIC_ID {
      bail!("the parser produced a mint of the base token");
    }
    let Some(mut e) = self.entry(w, id)? else {
      return Ok(Err(RelicError::RelicNotFound(id)));
    };
    let (amount, price) = match e.mintable(base_balance) {
      Ok(v) => v,
      Err(cause) => return Ok(Err(cause)),
    };
    e.state.mints += 1;
    if e.state.mints == e.mint_terms.unwrap().cap.unwrap_or_default() {
      if e.pool.is_some() {
        bail!("pool already exists for {id}");
      }
      let base_supply = e.locked_base_supply();
      let quote_supply = e.mint_terms.unwrap().seed.unwrap_or_default();
      if base_supply != 0 && quote_supply != 0 {
        e.pool = Some(Pool { base_supply, quote_supply, fee_percentage: 1 });
        out.ev(Event::PoolOpened { id, base: base_supply.to_string(), quote: quote_supply.to_string() });
      }
    }
    self.put_entry(w, id, &e)?;
    out.ev(Event::Minted { id, amount: amount.to_string(), price: price.to_string() });
    Ok(Ok((amount, price)))
  }

  fn claim(&mut self, w: &mut Writes, owner: [u8; 20], out: &mut TxOut) -> Result<Option<u128>> {
    let old = w.get(T_REL, &k_claim(&owner))?.map(|v| u128_of(&v));
    if old.is_some() {
      w.put(T_REL, k_claim(&owner), None);
    }
    let new = self.claimable.remove(&owner);
    if old.is_none() && new.is_none() {
      return Ok(None);
    }
    let amount = old.unwrap_or_default() + new.unwrap_or_default();
    out.ev(Event::Claimed { amount: amount.to_string() });
    Ok(Some(amount))
  }

  /// End of block: burned counters and fees owners can claim.
  fn update(self, w: &mut Writes) -> Result<()> {
    let mut burned: Vec<(RelicId, u128)> = self.burned.into_iter().collect();
    burned.sort();
    for (id, amount) in burned {
      let Some(mut e): Option<RelicEntry> = w.get_json(T_REL, &k_entry(id))? else {
        bail!("burned Bone {id} has no entry");
      };
      e.state.burned = e.state.burned.checked_add(amount).ok_or_else(|| anyhow!("burned overflow"))?;
      w.put_json(T_REL, k_entry(id), &e)?;
    }
    let mut claim: Vec<([u8; 20], u128)> = self.claimable.into_iter().collect();
    claim.sort();
    for (owner, amount) in claim {
      w.add_u128(T_REL, k_claim(&owner), amount as i128)?;
    }
    Ok(())
  }
}

fn op_from_str(s: &str) -> Result<Op> {
  let (t, v) = s.split_once(':').ok_or_else(|| anyhow!("bad outpoint {s}"))?;
  op_of(t, v.parse()?)
}

fn holder_add(w: &mut Writes, id: RelicId, holder: &str, delta: i128) -> Result<()> {
  let before = w.get(T_IDX, &k_holder(id, holder))?.map(|v| u128_of(&v)).unwrap_or(0);
  let after = w.add_u128(T_IDX, k_holder(id, holder), delta)?;
  w.add_u128(T_IDX, k_holdings(holder, id), delta)?;
  if before == 0 && after > 0 {
    w.add_u128(T_IDX, k_holder_count(id), 1)?;
  } else if before > 0 && after == 0 {
    w.add_u128(T_IDX, k_holder_count(id), -1)?;
  }
  Ok(())
}

// ---------------------------------------------------------------------------
// A block

/// The main index's inscriptions made at height `h`: id → transaction index.
fn seq_rows(t: &Trees, h: u64) -> Result<HashMap<String, u32>> {
  let mut m = HashMap::new();
  t.seq.for_each_prefix(be8(h), |k, v| {
    let pos = u32::from_be_bytes(k[8..12].try_into().unwrap());
    let e: ii::SeqEntry = bincode::deserialize(v)?;
    m.insert(e.id, ii::seq_tx_index(pos));
    Ok(true)
  })?;
  Ok(m)
}

/// The chain of transactions an inscription that starts in `first` and completes in `last` was
/// written over, within the block: each next one spends the previous one in input 0.
fn chain_scripts(b: &BBlock, first: usize, last: usize) -> Option<Vec<Vec<u8>>> {
  let mut out = vec![b.txs[first].inputs.first()?.script_sig.clone()];
  let mut cur = first;
  while cur != last {
    let txid = &b.txs[cur].txid;
    let next = (cur + 1..b.txs.len()).find(|&j| b.txs[j].inputs.first().and_then(|i| i.prev.as_ref()).map(|p| &p.0) == Some(txid))?;
    out.push(b.txs[next].inputs.first()?.script_sig.clone());
    cur = next;
    if cur > last {
      return None;
    }
  }
  Some(out)
}

fn index_block(t: &Trees, hot: &mut Hot, recent: &Recent, b: &BBlock, st: &State, config: &Config) -> Result<usize> {
  let h = b.height;
  let mut w = Writes::new(t);
  let mut values = Values::new(config, b, recent);

  // the carried inscriptions this block makes
  let mut reveals: HashMap<u32, (String, u8)> = HashMap::new();
  if (BONESTONES_START_BLOCK..BONESTONES_END_BLOCK).contains(&h) {
    let mut rows: Vec<(String, u32)> = seq_rows(t, h)?.into_iter().collect();
    rows.sort_by_key(|r| r.1);
    let mut n = 0i128;
    for (id, ti) in rows {
      if is_bonestone(b, &id, ti as usize, config)? {
        w.put(T_STONE, cat(&[&be8(h), &ti.to_be_bytes()]), Some(id.as_bytes().to_vec()));
        reveals.insert(ti, (id, KIND_STONE));
        n += 1;
      }
    }
    if n > 0 {
      w.add_u128(T_STONE, b"#".to_vec(), n)?;
    }
  }
  let relics_on = h >= FIRST_RELIC_HEIGHT;
  let mut artifacts: Vec<Option<RelicArtifact>> = Vec::new();
  let mut sealings: HashMap<u32, Vec<Vec<u8>>> = HashMap::new();
  if relics_on {
    artifacts = b.txs.iter().map(|tx| Keepsake::decipher(&tx.outputs.iter().map(|o| o.script.as_slice()).collect::<Vec<_>>())).collect();
    let mut rows: Option<HashMap<String, u32>> = None;
    for (ti, art) in artifacts.iter().enumerate() {
      let Some(RelicArtifact::Keepsake(k)) = art else { continue };
      if !k.sealing {
        continue;
      }
      if rows.is_none() {
        rows = Some(seq_rows(t, h)?);
      }
      let id = format!("{}i0", b.txs[ti].txid);
      let Some(&last) = rows.as_ref().unwrap().get(&id) else { continue };
      let Some(scripts) = chain_scripts(b, ti, last as usize) else {
        warn!("bones: block {h}: sealing {id} completes in tx {last} but the chain was not found");
        continue;
      };
      sealings.insert(ti as u32, scripts);
      reveals.entry(last).or_insert((id, KIND_PENDING));
    }
  }

  let placed = inscription_pass(&mut w, hot, b, &reveals, &mut values)?;

  let mut n = 0usize;
  if relics_on {
    let relics = w.get(T_REL, K_COUNT)?.map(|v| u64_of(&v)).unwrap_or(1);
    let in_block: HashSet<&str> = b.txs.iter().map(|t| t.txid.as_str()).collect();
    let mut pass = RelicPass { b, burned: HashMap::new(), claimable: HashMap::new(), unsafe_txids: HashSet::new(), placed: &placed, sealings: &sealings, relics, in_block, records: 0 };
    for (ti, art) in artifacts.iter().enumerate() {
      pass.index_tx(&mut w, hot, ti as u32, art.as_ref())?;
    }
    n = pass.records;
    pass.update(&mut w)?;
  }

  // sealing reveals whose sealing failed are not carried
  for (id, kind) in reveals.values() {
    if *kind != KIND_PENDING {
      continue;
    }
    if let Some(loc) = w.get_json::<Loc>(T_LOC, &k_loc_i(id))?
      && loc.kind == KIND_PENDING
    {
      if let Ok(op) = op_from_str(&loc.op)
        && op != NULL_OP
      {
        w.put(T_LOC, k_loc_o(&op, loc.offset), None);
      }
      w.put(T_LOC, k_loc_i(id), None);
    }
  }

  commit_block(t, hot, &w, h, st)?;
  Ok(n)
}

/// The block's writes, its undo record and the next state, in one batch.
fn commit_block(t: &Trees, hot: &mut Hot, w: &Writes, height: u64, st: &State) -> Result<()> {
  let mut batch = Batch::default();
  let mut undo: Vec<(u8, Vec<u8>, Option<Vec<u8>>)> = Vec::new();
  let mut before: HashMap<(u8, Vec<u8>), bool> = HashMap::new();
  for ((tree, key), new) in &w.pending {
    let prev = t.get(*tree, key)?;
    if prev == *new {
      continue;
    }
    let was_hot = match (tree, &prev) {
      (&T_LOC, Some(v)) if key.first() == Some(&b'o') => v.get(1) != Some(&1),
      (&T_BAL, Some(_)) if key.first() == Some(&b'b') => true,
      _ => false,
    };
    before.insert((*tree, key.clone()), was_hot);
    undo.push((*tree, key.clone(), prev));
    match new {
      Some(v) => batch.insert(&t.t[*tree as usize], key.clone(), v.clone()),
      None => batch.remove(&t.t[*tree as usize], key.clone()),
    }
  }
  if !undo.is_empty() {
    batch.insert(&t.undo, be8(height).to_vec(), bincode::serialize(&undo)?);
  }
  if height >= KEEP {
    batch.remove(&t.undo, be8(height - KEEP).to_vec());
  }
  batch.insert(&t.meta, STATE_KEY.to_vec(), serde_json::to_vec(st)?);
  batch.commit(&t.meta)?;
  let changed: BTreeMap<(u8, Vec<u8>), Option<Vec<u8>>> = w.pending.iter().filter(|(k, _)| before.contains_key(*k)).map(|(k, v)| (k.clone(), v.clone())).collect();
  hot.apply(&changed, &before);
  Ok(())
}

/// Puts back everything block `height` changed; `st` is the state before it.
fn undo_block(t: &Trees, height: u64, st: &State) -> Result<()> {
  let mut batch = Batch::default();
  if let Some(raw) = t.undo.get(be8(height))? {
    let undo: Vec<(u8, Vec<u8>, Option<Vec<u8>>)> = bincode::deserialize(raw.as_ref())?;
    for (tree, key, prev) in undo.into_iter().rev() {
      match prev {
        Some(v) => batch.insert(&t.t[tree as usize], key, v),
        None => batch.remove(&t.t[tree as usize], key),
      }
    }
  }
  batch.remove(&t.undo, be8(height).to_vec());
  batch.insert(&t.meta, STATE_KEY.to_vec(), serde_json::to_vec(st)?);
  batch.commit(&t.meta)
}

fn load_state(meta: &Tree) -> Result<State> {
  Ok(match meta.get(STATE_KEY)? {
    Some(raw) => serde_json::from_slice(raw.as_ref()).context("decode bones state")?,
    None => State { next_height: BONESTONES_START_BLOCK, ..Default::default() },
  })
}

/// The bonestone parent's txid as it sits in a script (internal byte order).
fn stone_parent_bytes() -> Vec<u8> {
  let mut b = hex::decode(&BONESTONES_INSCRIPTION_ID[..64]).unwrap();
  b.reverse();
  b
}

/// Whether inscription `id`, completed by transaction `ti` of block `b`, is a bonestone: its
/// envelope's delegate (tag 11) is the bonestone inscription, read as the reference reads it.
fn is_bonestone(b: &BBlock, id: &str, ti: usize, config: &Config) -> Result<bool> {
  static PARENT: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
  let parent = PARENT.get_or_init(stone_parent_bytes);
  let Some(last) = b.txs.get(ti) else { return Ok(false) };
  let Some(script) = last.inputs.first().map(|i| &i.script_sig) else { return Ok(false) };
  // the delegate tag follows the last piece, in the completing transaction
  if !script.windows(32).any(|w| w == parent.as_slice()) {
    return Ok(false);
  }
  let first = id.strip_suffix("i0").unwrap_or(id);
  let scripts: Vec<Vec<u8>> = if first == last.txid {
    vec![script.clone()]
  } else if let Some(j) = b.txs.iter().position(|t| t.txid == first).filter(|j| *j < ti) {
    match chain_scripts(b, j, ti) {
      Some(s) => s,
      None => return Ok(false),
    }
  } else {
    // started in an earlier block: walk back through input 0 to the first transaction
    let config = config.clone();
    let (first, start) = (first.to_string(), last.inputs[0].prev.clone());
    tokio::runtime::Handle::current().block_on(async move {
      let client = indexer_rpc_client()?;
      let mut out = Vec::new();
      let mut prev = start;
      for _ in 0..10_000 {
        let Some((txid, _)) = prev else { bail!("chain of {first} ends at a coinbase") };
        let tx: Json = crate::rpc_call(client, &config, "getrawtransaction", serde_json::json!([txid, true])).await?;
        let vin = &tx["vin"][0];
        out.push(hex::decode(vin["scriptSig"]["hex"].as_str().unwrap_or("")).unwrap_or_default());
        if txid == first {
          out.reverse();
          return Ok(out);
        }
        prev = vin["txid"].as_str().map(|t| (t.to_string(), vin["vout"].as_u64().unwrap_or(0) as u32));
      }
      bail!("chain of {first} is too long")
    })
    .map(|mut earlier: Vec<Vec<u8>>| {
      earlier.push(script.clone());
      earlier
    })?
  };
  let refs: Vec<&[u8]> = scripts.iter().map(|s| s.as_slice()).collect();
  Ok(match parse_envelope(&refs) {
    Envelope::Complete { delegate: Some(d), .. } => inscription_id_field(&d).as_deref() == Some(BONESTONES_INSCRIPTION_ID),
    _ => false,
  })
}

fn reset(t: &Trees) -> Result<()> {
  for tree in t.t.iter().chain([&t.undo]) {
    tree.delete_range(Vec::new(), vec![0xffu8; 128])?;
  }
  t.meta.remove(STATE_KEY)?;
  let mut w = Writes::new(t);
  w.put_json(T_REL, k_entry(RELIC_ID), &RelicEntry::bone())?;
  w.put(T_REL, k_name(RELIC_NAME.parse::<Relic>().unwrap().0), Some(RELIC_ID.key().to_vec()));
  w.put(T_REL, K_COUNT.to_vec(), Some(1u64.to_be_bytes().to_vec()));
  let mut batch = Batch::default();
  for ((tree, key), v) in w.pending {
    batch.insert(&t.t[tree as usize], key, v.unwrap());
  }
  batch.commit(&t.meta)
}

/// Follows the main index, block by block, for good.
pub async fn run_bones_index(config: Config) -> Result<()> {
  let db = ii::db_of(&config)?;
  let t = Trees::open(&db)?;
  run(&t, &config, None, true).await
}

/// Replays Bones into a scratch store at `scratch_db`, reading the main index from a read-only
/// copy of `main_db`, up to `stop` (or the main index's height). Nothing in the main index
/// changes. Returns the height reached.
pub async fn dry_run(config: Config, main_db: &str, scratch_db: &str, stop: Option<u64>) -> Result<u64> {
  let secondary = std::env::temp_dir().join(format!("bones-dry-secondary-{}", std::process::id()));
  let main = store::Db::open_secondary(main_db, &secondary.to_string_lossy())?;
  let own = store::Db::open(scratch_db, 256)?;
  let t = Trees::open_split(&own, &main)?;
  let indexed = ii::meta_u64(&t.main_meta, b"indexed_height")?.unwrap_or(0);
  let stop = stop.unwrap_or(indexed).min(indexed);
  run(&t, &config, Some(stop), false).await?;
  Ok(load_state(&t.meta)?.next_height.saturating_sub(1))
}

async fn run(t: &Trees, config: &Config, stop: Option<u64>, live: bool) -> Result<()> {
  let config = config.clone();
  let client = indexer_rpc_client()?;
  if ii::meta_u64(&t.meta, RULES_KEY)?.unwrap_or(0) < RULES || t.get(T_REL, &k_entry(RELIC_ID))?.is_none() {
    reset(t)?;
    t.meta.insert(RULES_KEY, RULES.to_be_bytes())?;
    info!("bones: rules are now version {RULES}; reading from block {BONESTONES_START_BLOCK}");
  }
  // bonestones are found from the main index's list of inscriptions per block
  while live && !ii::inscription_seq_backfill_done(&config)? {
    sleep(Duration::from_secs(60)).await;
  }
  let mut hot = tokio::task::block_in_place(|| Hot::load(t))?;
  let mut st = load_state(&t.meta)?;
  info!("bones: starting at block {} ({} outputs carry inscriptions, {} hold Bones)", st.next_height, hot.loc.len(), hot.bal.len());
  let (mut last_log, mut caught_up) = (Instant::now(), false);
  let started = Instant::now();
  let mut ahead: BTreeMap<u64, RpcBlock> = BTreeMap::new();
  let mut inflight: tokio::task::JoinSet<(u64, Result<RpcBlock>)> = tokio::task::JoinSet::new();
  let mut requested = st.next_height;
  let mut recent = Recent::default();
  loop {
    let indexed = ii::meta_u64(&t.main_meta, b"indexed_height")?.unwrap_or(0);
    let indexed = stop.map_or(indexed, |s| s.min(indexed));
    if st.next_height > indexed {
      if stop.is_some() {
        info!("bones: dry run reached block {indexed} after {:.0?}", started.elapsed());
        return Ok(());
      }
      if !caught_up {
        caught_up = true;
        info!("bones: caught up at block {indexed} after {:.0?}", started.elapsed());
      }
      sleep(Duration::from_secs(2)).await;
      continue;
    }
    let h = st.next_height;
    // fetch ahead while far behind; one at a time near the tip, where reorgs happen
    if requested < h {
      requested = h;
    }
    let far = indexed.saturating_sub(h) > WINDOW * 2;
    while far && requested <= indexed.saturating_sub(WINDOW) && requested < h + WINDOW {
      let (cfg, r) = (config.clone(), requested);
      inflight.spawn(async move { (r, crate::repair::fetch_block(client, &cfg, r).await) });
      requested += 1;
    }
    let block = if let Some(b) = ahead.remove(&h) {
      b
    } else if far && !inflight.is_empty() {
      match inflight.join_next().await {
        Some(Ok((r, Ok(b)))) => {
          ahead.insert(r, b);
          continue;
        }
        Some(Ok((r, Err(e)))) => {
          warn!("bones: block {r}: {e:#}");
          inflight.abort_all();
          while inflight.join_next().await.is_some() {}
          ahead.clear();
          requested = h;
          sleep(Duration::from_secs(10)).await;
          continue;
        }
        _ => continue,
      }
    } else {
      match crate::repair::fetch_block(client, &config, h).await {
        Ok(b) => b,
        Err(e) => {
          warn!("bones: block {h}: {e:#}");
          sleep(Duration::from_secs(10)).await;
          continue;
        }
      }
    };
    if let Some((ph, phash)) = st.hashes.back()
      && *ph + 1 == h
      && block.previousblockhash.as_deref() != Some(phash.as_str())
    {
      let back = *ph;
      st.hashes.pop_back();
      st.next_height = back;
      undo_block(t, back, &st)?;
      hot = tokio::task::block_in_place(|| Hot::load(t))?;
      recent.clear();
      inflight.abort_all();
      while inflight.join_next().await.is_some() {}
      ahead.clear();
      requested = back;
      warn!("bones: reorg, block {back} taken back");
      continue;
    }
    let mut next = st.clone();
    next.hashes.push_back((h, block.hash.clone()));
    while next.hashes.len() > KEEP as usize {
      next.hashes.pop_front();
    }
    next.next_height = h + 1;
    let bb = match bblock(h, &block) {
      Ok(bb) => bb,
      Err(e) => {
        warn!("bones: block {h} unreadable: {e:#}");
        sleep(Duration::from_secs(10)).await;
        continue;
      }
    };
    let res = tokio::task::block_in_place(|| index_block(t, &mut hot, &recent, &bb, &next, &config));
    match res {
      Ok(n) => {
        st = next;
        recent.push(&bb);
        if h + 1 == BONESTONES_END_BLOCK {
          let n = t.get(T_STONE, b"#")?.map(|v| u128_of(&v)).unwrap_or(0);
          info!("bones: {n} bonestones found in blocks {BONESTONES_START_BLOCK} to {h} (the reference mints at most {BONE_CAP})");
        }
        if n > 0 && h + 10 >= indexed {
          info!("bones: block {h}: {n} transactions");
        }
      }
      Err(e) => {
        warn!("bones: block {h} failed, reading it again: {e:#}");
        if !live {
          return Err(e);
        }
        hot = tokio::task::block_in_place(|| Hot::load(t))?;
        sleep(Duration::from_secs(10)).await;
        continue;
      }
    }
    caught_up = false;
    if last_log.elapsed() > Duration::from_secs(if live { 300 } else { 60 }) {
      last_log = Instant::now();
      info!("bones: at block {h} of {indexed} ({} outputs carry inscriptions, {} hold Bones)", hot.loc.len(), hot.bal.len());
      if !live {
        println!("bones dry run: block {h} of {indexed}, {:.0?}, {} outputs carry inscriptions, {} hold Bones", started.elapsed(), hot.loc.len(), hot.bal.len());
      }
    }
  }
}

// ---------------------------------------------------------------------------
// Reading (the API)

fn read_trees(config: &Config) -> Result<Trees> {
  Trees::open(&ii::db_of(config)?)
}

#[derive(Debug, Clone, Serialize)]
pub struct BonesStatus {
  pub start: u64,
  pub activation: u64,
  pub height: u64,
  pub indexed: u64,
  #[serde(rename = "caughtUp")]
  pub caught_up: bool,
  pub bones: u64,
  pub stones: u64,
  #[serde(rename = "stonesBurned")]
  pub stones_burned: String,
}

pub fn bones_status(config: &Config) -> Result<BonesStatus> {
  let t = read_trees(config)?;
  let height = load_state(&t.meta)?.next_height.saturating_sub(1);
  let indexed = ii::meta_u64(&t.main_meta, b"indexed_height")?.unwrap_or(0);
  let bone: Option<RelicEntry> = t.get(T_REL, &k_entry(RELIC_ID))?.and_then(|r| serde_json::from_slice(&r).ok());
  Ok(BonesStatus {
    start: BONESTONES_START_BLOCK,
    activation: FIRST_RELIC_HEIGHT,
    height,
    indexed,
    caught_up: height >= indexed,
    bones: t.get(T_REL, K_COUNT)?.map(|v| u64_of(&v)).unwrap_or(0),
    stones: t.get(T_STONE, b"#")?.map(|v| u128_of(&v) as u64).unwrap_or(0),
    stones_burned: bone.map(|b| b.state.mints.to_string()).unwrap_or_default(),
  })
}

#[derive(Debug, Clone, Serialize)]
pub struct BoneSummary {
  pub id: RelicId,
  pub number: u64,
  pub name: String,
  pub ticker: String,
  pub symbol: Option<char>,
  pub block: u64,
  pub timestamp: u64,
  pub deploy_txid: String,
  pub owner: Option<String>,
  pub divisibility: u8,
  pub mint_terms: Option<MintTermsJson>,
  pub mints: String,
  pub burned: String,
  pub max_supply: String,
  pub circulating: String,
  pub mintable: bool,
  pub progress: f64,
  pub pool: Option<PoolJson>,
  pub holders: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct MintTermsJson {
  pub amount: Option<String>,
  pub cap: Option<String>,
  pub price: Option<String>,
  pub seed: Option<String>,
  pub swap_height: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PoolJson {
  pub base_supply: String,
  pub quote_supply: String,
  pub fee_percent: u8,
  /// BONE per whole token, decimal
  pub price: String,
}

fn summary(t: &Trees, id: RelicId, e: &RelicEntry) -> Result<BoneSummary> {
  let spaced = e.spaced();
  let cap = e.mint_terms.and_then(|m| m.cap).unwrap_or(0);
  Ok(BoneSummary {
    id,
    number: e.number,
    name: spaced.to_string(),
    ticker: spaced.relic.to_string(),
    symbol: e.symbol,
    block: e.block,
    timestamp: e.timestamp,
    deploy_txid: e.enshrining.clone(),
    owner: e.owner.clone(),
    divisibility: DIVISIBILITY,
    mint_terms: e.mint_terms.map(|m| MintTermsJson {
      amount: m.amount.map(|v| v.to_string()),
      cap: m.cap.map(|v| v.to_string()),
      price: m.price.map(|v| v.to_string()),
      seed: m.seed.map(|v| v.to_string()),
      swap_height: m.swap_height,
    }),
    mints: e.state.mints.to_string(),
    burned: e.state.burned.to_string(),
    max_supply: e.max_supply().to_string(),
    circulating: e.circulating_supply().to_string(),
    mintable: e.mint_terms.is_some() && e.state.mints < cap && id != RELIC_ID,
    progress: if cap > 0 { (e.state.mints as f64 / cap as f64 * 100.0).min(100.0) } else { 0.0 },
    pool: e.pool.map(|p| PoolJson {
      base_supply: p.base_supply.to_string(),
      quote_supply: p.quote_supply.to_string(),
      fee_percent: p.fee_percentage,
      price: amount_str(p.lossy_price()),
    }),
    holders: t.get(T_IDX, &k_holder_count(id))?.map(|v| u128_of(&v) as u64).unwrap_or(0),
  })
}

fn all_entries(t: &Trees) -> Result<Vec<(RelicId, RelicEntry)>> {
  let mut out = Vec::new();
  for (k, v) in t.scan(T_REL, b"e")? {
    let Some(id) = RelicId::from_key(&k[1..]) else { continue };
    out.push((id, serde_json::from_slice(&v)?));
  }
  Ok(out)
}

/// Bones, newest first or by `sort` ("holders", "mints", "progress"), filtered by a name prefix.
pub fn bones_list(config: &Config, q: Option<&str>, sort: Option<&str>, offset: usize, limit: usize) -> Result<(Vec<BoneSummary>, usize)> {
  let t = read_trees(config)?;
  let q: Option<String> = q.map(|s| s.chars().filter(|c| c.is_ascii_alphabetic()).collect::<String>().to_ascii_uppercase()).filter(|s| !s.is_empty());
  let mut all: Vec<BoneSummary> = Vec::new();
  for (id, e) in all_entries(&t)? {
    if let Some(q) = &q
      && !Relic(e.relic).to_string().contains(q.as_str())
    {
      continue;
    }
    all.push(summary(&t, id, &e)?);
  }
  match sort.unwrap_or("newest") {
    "holders" => all.sort_by(|a, b| b.holders.cmp(&a.holders).then(b.number.cmp(&a.number))),
    "mints" => all.sort_by(|a, b| b.mints.parse::<u128>().unwrap_or(0).cmp(&a.mints.parse::<u128>().unwrap_or(0)).then(b.number.cmp(&a.number))),
    "progress" => all.sort_by(|a, b| b.progress.partial_cmp(&a.progress).unwrap_or(std::cmp::Ordering::Equal).then(b.number.cmp(&a.number))),
    "oldest" => all.sort_by_key(|a| a.number),
    _ => all.sort_by(|a, b| b.number.cmp(&a.number)),
  }
  let total = all.len();
  Ok((all.into_iter().skip(offset).take(limit).collect(), total))
}

/// A Bone by id (`block:tx`) or name (spacers optional).
pub fn bone_resolve(config: &Config, s: &str) -> Result<Option<RelicId>> {
  if let Ok(id) = s.parse::<RelicId>() {
    return Ok(Some(id));
  }
  let name: String = s.chars().filter(|c| c.is_ascii_alphabetic()).collect::<String>().to_ascii_uppercase();
  let Ok(relic) = name.parse::<Relic>() else { return Ok(None) };
  let t = read_trees(config)?;
  Ok(t.get(T_REL, &k_name(relic.0))?.and_then(|v| RelicId::from_key(&v)))
}

#[derive(Debug, Clone, Serialize)]
pub struct BoneDetail {
  #[serde(flatten)]
  pub summary: BoneSummary,
  /// where the owning inscription sits
  pub owner_location: Option<Loc>,
  pub sealing: Option<Json>,
}

pub fn bone_detail(config: &Config, id: RelicId) -> Result<Option<BoneDetail>> {
  let t = read_trees(config)?;
  let Some(raw) = t.get(T_REL, &k_entry(id))? else { return Ok(None) };
  let e: RelicEntry = serde_json::from_slice(&raw)?;
  let owner_location = match &e.owner {
    Some(o) => t.get(T_LOC, &k_loc_i(o))?.and_then(|r| serde_json::from_slice(&r).ok()),
    None => None,
  };
  let sealing = t.get(T_IDX, &k_sealing(e.relic))?.and_then(|r| serde_json::from_slice(&r).ok());
  Ok(Some(BoneDetail { summary: summary(&t, id, &e)?, owner_location, sealing }))
}

#[derive(Debug, Clone, Serialize)]
pub struct Holder {
  pub address: String,
  pub amount: String,
}

pub fn bone_holders(config: &Config, id: RelicId, offset: usize, limit: usize) -> Result<(Vec<Holder>, usize)> {
  let t = read_trees(config)?;
  let mut all: Vec<(String, u128)> = t
    .scan(T_IDX, &cat(&[b"H", &id.key()]))?
    .into_iter()
    .map(|(k, v)| (String::from_utf8_lossy(&k[13..]).into_owned(), u128_of(&v)))
    .collect();
  all.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
  let total = all.len();
  Ok((all.into_iter().skip(offset).take(limit).map(|(address, a)| Holder { address, amount: a.to_string() }).collect(), total))
}

fn records_rev(t: &Trees, prefix: &[u8], offset: usize, limit: usize) -> Result<(Vec<TxRecord>, usize)> {
  let keys = t.scan(T_IDX, prefix)?;
  let total = keys.len();
  let mut out = Vec::new();
  for (k, _) in keys.iter().rev().skip(offset).take(limit) {
    let hk = &k[k.len() - 12..];
    if let Some(raw) = t.get(T_IDX, &cat(&[b"x", hk]))? {
      out.push(serde_json::from_slice(&raw)?);
    }
  }
  Ok((out, total))
}

pub fn bones_activity(config: &Config, offset: usize, limit: usize) -> Result<(Vec<TxRecord>, usize)> {
  let t = read_trees(config)?;
  let keys = t.scan(T_IDX, b"x")?;
  let total = keys.len();
  let out = keys.iter().rev().skip(offset).take(limit).map(|(_, v)| serde_json::from_slice(v)).collect::<std::result::Result<_, _>>()?;
  Ok((out, total))
}

pub fn bone_activity(config: &Config, id: RelicId, offset: usize, limit: usize) -> Result<(Vec<TxRecord>, usize)> {
  records_rev(&read_trees(config)?, &cat(&[b"r", &id.key()]), offset, limit)
}

pub fn bones_address_activity(config: &Config, address: &str, offset: usize, limit: usize) -> Result<(Vec<TxRecord>, usize)> {
  records_rev(&read_trees(config)?, &cat(&[b"a", address.as_bytes(), &[0]]), offset, limit)
}

pub fn bones_tx(config: &Config, txid: &str) -> Result<Option<TxRecord>> {
  let t = read_trees(config)?;
  let Some(hk) = t.get(T_IDX, &k_act_tx(txid))? else { return Ok(None) };
  Ok(t.get(T_IDX, &cat(&[b"x", &hk]))?.map(|r| serde_json::from_slice(&r)).transpose()?)
}

#[derive(Debug, Clone, Serialize)]
pub struct OutputBones {
  pub outpoint: String,
  pub holder: String,
  pub balances: Vec<(RelicId, String)>,
}

pub fn bones_output(config: &Config, txid: &str, vout: u32) -> Result<Option<OutputBones>> {
  let t = read_trees(config)?;
  let op = op_of(txid, vout)?;
  let Some(raw) = t.get(T_BAL, &k_bal(&op))? else { return Ok(None) };
  let r: BalRec = serde_json::from_slice(&raw)?;
  Ok(Some(OutputBones { outpoint: op_str(&op), holder: r.holder, balances: r.balances.into_iter().map(|(i, a)| (i, a.to_string())).collect() }))
}

#[derive(Debug, Clone, Serialize)]
pub struct AddressBalance {
  pub id: RelicId,
  pub name: String,
  pub symbol: Option<char>,
  pub amount: String,
}

/// An address's Bones, the outputs holding them, and the BONE fees it can claim.
pub fn bones_address(config: &Config, address: &str) -> Result<(Vec<AddressBalance>, Vec<OutputBones>)> {
  let t = read_trees(config)?;
  let mut balances = Vec::new();
  for (k, v) in t.scan(T_IDX, &cat(&[b"A", address.as_bytes(), &[0]]))? {
    let Some(id) = RelicId::from_key(&k[k.len() - 12..]) else { continue };
    let e: Option<RelicEntry> = t.get(T_REL, &k_entry(id))?.and_then(|r| serde_json::from_slice(&r).ok());
    balances.push(AddressBalance { id, name: e.as_ref().map(|e| e.spaced().to_string()).unwrap_or_default(), symbol: e.and_then(|e| e.symbol), amount: u128_of(&v).to_string() });
  }
  let mut outputs = Vec::new();
  for (k, _) in t.scan(T_IDX, &cat(&[b"O", address.as_bytes(), &[0]]))? {
    let op: Op = k[k.len() - 36..].try_into().unwrap();
    if let Some(raw) = t.get(T_BAL, &k_bal(&op))? {
      let r: BalRec = serde_json::from_slice(&raw)?;
      outputs.push(OutputBones { outpoint: op_str(&op), holder: r.holder, balances: r.balances.into_iter().map(|(i, a)| (i, a.to_string())).collect() });
    }
  }
  Ok((balances, outputs))
}

/// Whether an output holds Bones (spendable-UTXO lists leave such outputs out).
pub fn output_has_bones(config: &Config, txid: &str, vout: u32) -> Result<bool> {
  let t = read_trees(config)?;
  Ok(t.get(T_BAL, &k_bal(&op_of(txid, vout)?))?.is_some())
}

/// Name, symbol and divisibility of every Bone these records touch, keyed by id.
pub fn bones_names(config: &Config, records: &[TxRecord]) -> Result<serde_json::Map<String, Json>> {
  let t = read_trees(config)?;
  let mut out = serde_json::Map::new();
  for id in records.iter().flat_map(|r| r.bones.iter()) {
    let key = id.to_string();
    if out.contains_key(&key) {
      continue;
    }
    if let Some(raw) = t.get(T_REL, &k_entry(*id))? {
      let e: RelicEntry = serde_json::from_slice(&raw)?;
      out.insert(key, serde_json::json!({ "name": e.spaced().to_string(), "symbol": e.symbol, "divisibility": DIVISIBILITY }));
    }
  }
  Ok(out)
}

/// Bones on each of these outputs (`txid:vout`), as (id, amount); empty where none.
pub(crate) fn bones_on(db: &store::Db, outpoints: &[&str]) -> Result<Vec<Vec<(String, String)>>> {
  let tree = db.open_tree("bones_bal")?;
  let keys: Vec<Vec<u8>> = outpoints.iter().map(|o| op_from_str(o).map(|op| k_bal(&op)).unwrap_or_default()).collect();
  tree
    .multi_get(&keys)?
    .into_iter()
    .map(|hit| match hit {
      Some(raw) => Ok(serde_json::from_slice::<BalRec>(raw.as_ref())?.balances.into_iter().map(|(id, a)| (id.to_string(), a.to_string())).collect()),
      None => Ok(Vec::new()),
    })
    .collect()
}

/// Bonestones and sealing inscriptions this index places on each of these outputs (`txid:vout`),
/// as (offset, inscription id); empty where none. The main index disagrees on a few thousand of
/// them (a stone spent as fee goes to the coinbase here but is "lost" there; a few it lost track
/// of on large outputs), so wallet lists add these to keep such outputs from being spent as DOGE.
pub(crate) fn stones_on(db: &store::Db, outpoints: &[&str]) -> Result<Vec<Vec<(u64, String)>>> {
  let tree = db.open_tree("bones_loc")?;
  let mut out = Vec::with_capacity(outpoints.len());
  for o in outpoints {
    let mut here = Vec::new();
    if let Ok(op) = op_from_str(o) {
      let prefix = k_loc_o_prefix(&op);
      tree.for_each_prefix(&prefix, |k, v| {
        if k.len() == prefix.len() + 8 && v.len() > 10 {
          let offset = u64::from_be_bytes(k[prefix.len()..].try_into().unwrap());
          here.push((offset, String::from_utf8_lossy(&v[10..]).to_string()));
        }
        Ok(true)
      })?;
    }
    out.push(here);
  }
  Ok(out)
}

/// BONE fees the owner of `script_hash` (hash160 of an output script) can claim.
pub fn bones_claimable(config: &Config, script_hash: &[u8; 20]) -> Result<String> {
  let t = read_trees(config)?;
  Ok(t.get(T_REL, &k_claim(script_hash))?.map(|v| u128_of(&v)).unwrap_or(0).to_string())
}

/// Where a bonestone or sealed inscription is.
pub fn bones_inscription(config: &Config, id: &str) -> Result<Option<(Loc, Option<String>)>> {
  let t = read_trees(config)?;
  let Some(raw) = t.get(T_LOC, &k_loc_i(id))? else { return Ok(None) };
  let loc: Loc = serde_json::from_slice(&raw)?;
  let ticker = t.get(T_REL, &k_sealed_insc(id))?.map(|r| SpacedRelic::new(Relic(u128_of(&r[..16])), u32::from_be_bytes(r[16..20].try_into().unwrap())).to_string());
  Ok(Some((loc, ticker)))
}

/// Sealed tickers, newest first (deployed or not).
pub fn bones_sealed(config: &Config, offset: usize, limit: usize) -> Result<(Vec<Json>, usize)> {
  let t = read_trees(config)?;
  let mut all: Vec<Json> = Vec::new();
  for (k, v) in t.scan(T_IDX, b"z")? {
    let relic = u128_of(&k[1..17]);
    let mut j: Json = serde_json::from_slice(&v)?;
    let spacers = j["spacers"].as_u64().unwrap_or(0) as u32;
    j["ticker"] = SpacedRelic::new(Relic(relic), spacers).to_string().into();
    j["deployed"] = t.get(T_REL, &k_name(relic))?.and_then(|v| RelicId::from_key(&v)).map(|i| i.to_string()).into();
    all.push(j);
  }
  all.sort_by(|a, b| b["height"].as_u64().cmp(&a["height"].as_u64()));
  let total = all.len();
  Ok((all.into_iter().skip(offset).take(limit).collect(), total))
}

#[cfg(test)]
mod block_tests;
