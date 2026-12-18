//! The live DogePoW index: follows the main index block by block from the launch height, in its own
//! trees, one atomic batch per block with undo kept for the last [`KEEP`] blocks (reorgs).
//!
//! Mainnet launches at block [`MAINNET_LAUNCH`] (SPEC §2, set 2026-12-17); `DOGEPOW_LAUNCH` overrides
//! it (`off` switches the index off).

use std::cell::RefCell;
use std::collections::{HashMap, HashSet, VecDeque};
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use dogeord_core::Config;
use serde::Serialize;
use serde_json::{Value, json};
use tokio::time::sleep;
use tracing::{error, info, warn};

use super::core::*;
use crate::insc_index as ii;
use crate::store::{self, Batch, Tree};
use crate::{RpcBlock, indexer_rpc_client};

/// Blocks of undo kept; a reorg deeper than this cannot be taken back automatically.
pub const KEEP: u64 = 30;
const K_COUNTERS: &[u8] = b"counters";
const K_HASHES: &[u8] = b"hashes";
const K_LAUNCH: &[u8] = b"launch";

/// SPEC §2 LAUNCH_HEIGHT on mainnet: the first block that may be an anchor.
pub const MAINNET_LAUNCH: u64 = 6_504_856;

/// The launch height the explorer runs with: [`MAINNET_LAUNCH`], unless `DOGEPOW_LAUNCH` names
/// another block or says `off`.
pub fn launch_height() -> Option<u64> {
  match std::env::var("DOGEPOW_LAUNCH") {
    Ok(v) if v.trim().eq_ignore_ascii_case("off") => None,
    Ok(v) => v.trim().parse().ok(),
    Err(_) => Some(MAINNET_LAUNCH),
  }
}

pub(crate) struct Trees {
  pub bal: Tree,
  pub addr: Tree,
  pub seen: Tree,
  pub ev: Tree,
  pub tx: Tree,
  pub meta: Tree,
  main_meta: Tree,
}

impl Trees {
  pub fn open(db: &store::Db) -> Result<Self> {
    Ok(Trees {
      bal: db.open_tree("dogepow_bal")?,
      addr: db.open_tree("dogepow_addr")?,
      seen: db.open_tree("dogepow_seen")?,
      ev: db.open_tree("dogepow_ev")?,
      tx: db.open_tree("dogepow_tx")?,
      meta: db.open_tree("dogepow_meta")?,
      main_meta: db.open_tree("meta")?,
    })
  }
  fn all(&self) -> [&Tree; 6] {
    [&self.bal, &self.addr, &self.seen, &self.ev, &self.tx, &self.meta]
  }
}

/// Anchor block `h` (its hash, internal byte order, then its time), kept for ANCHOR_WINDOW blocks.
fn anchor_key(h: u64) -> Vec<u8> {
  [b"anchor:".as_slice(), &h.to_be_bytes()].concat()
}

fn undo_key(h: u64) -> Vec<u8> {
  [b"undo:".as_slice(), &h.to_be_bytes()].concat()
}

fn addr_key(address: &str, op: &str) -> Vec<u8> {
  format!("{address}|{op}").into_bytes()
}

fn ev_key(h: u64, i: u32) -> Vec<u8> {
  [h.to_be_bytes().as_slice(), &i.to_be_bytes()].concat()
}

fn bal_value(amount: u64, address: &str) -> Vec<u8> {
  [amount.to_be_bytes().as_slice(), address.as_bytes()].concat()
}

fn read_bal(v: &[u8]) -> Option<(u64, String)> {
  Some((u64::from_be_bytes(v.get(..8)?.try_into().ok()?), String::from_utf8_lossy(&v[8..]).into_owned()))
}

/// Recent (height, hash, time), oldest first.
type Hashes = VecDeque<(u64, String, u32)>;

fn load_hashes(t: &Trees) -> Result<Hashes> {
  Ok(match t.meta.get(K_HASHES)? {
    Some(v) => serde_json::from_slice(&v)?,
    None => VecDeque::new(),
  })
}

pub(crate) fn load_counters(t: &Trees) -> Result<Option<Counters>> {
  t.meta.get(K_COUNTERS)?.map(|v| -> Result<Counters> {
    let j: Value = serde_json::from_slice(&v)?;
    Counters::from_json(&j).ok_or_else(|| anyhow!("dogepow: unreadable counters"))
  }).transpose()
}

/// A block's balance changes, kept in memory until the block is written in one batch.
struct StoreLedger<'a> {
  t: &'a Trees,
  bal: HashMap<String, Option<(u64, String)>>,
  /// Address each coin read from the store was indexed under, to drop its holder entry.
  stored_addr: HashMap<String, String>,
  seen_new: HashSet<[u8; 32]>,
  /// Set by a failed store read; `seen` takes `&self`, hence the cell.
  failed: RefCell<Option<anyhow::Error>>,
}

impl StoreLedger<'_> {
  fn load(&mut self, op: &str) -> Option<(u64, String)> {
    if let Some(v) = self.bal.get(op) {
      return v.clone();
    }
    match self.t.bal.get(op.as_bytes()) {
      Ok(Some(v)) => {
        let r = read_bal(&v);
        if let Some((_, a)) = &r {
          self.stored_addr.insert(op.to_string(), a.clone());
        }
        r
      }
      Ok(None) => None,
      Err(e) => {
        self.failed.borrow_mut().get_or_insert(e);
        None
      }
    }
  }
}

impl Ledger for StoreLedger<'_> {
  fn take(&mut self, op: &str) -> u64 {
    let had = self.load(op);
    if had.is_some() {
      self.bal.insert(op.to_string(), None);
    }
    had.map_or(0, |(a, _)| a)
  }
  fn add(&mut self, op: &str, amount: u64, address: &str) {
    let cur = self.load(op).map_or(0, |(a, _)| a);
    self.bal.insert(op.to_string(), Some((cur + amount, address.to_string())));
  }
  fn seen(&self, h: &[u8; 32]) -> bool {
    if self.seen_new.contains(h) {
      return true;
    }
    match self.t.seen.get(h) {
      Ok(v) => v.is_some(),
      // A failed read must fail the block (it is retried), never pass as "not claimed yet".
      Err(e) => {
        self.failed.borrow_mut().get_or_insert(e);
        true
      }
    }
  }
  fn mark_seen(&mut self, h: [u8; 32]) {
    self.seen_new.insert(h);
  }
}

/// The block as the rules read it: every transaction but the coinbase.
fn txs_of(block: &RpcBlock) -> Result<Vec<(String, Vec<String>, Vec<Vec<u8>>, Vec<String>)>> {
  let mut out = Vec::new();
  for tx in &block.tx {
    if tx.vin.first().is_some_and(|v| v.coinbase.is_some()) {
      continue;
    }
    let inputs = tx
      .vin
      .iter()
      .map(|v| Ok(format!("{}:{}", v.txid.as_deref().context("input without txid")?, v.vout.context("input without vout")?)))
      .collect::<Result<Vec<_>>>()?;
    let outputs = tx
      .vout
      .iter()
      .map(|o| hex::decode(o.script_pub_key.hex.as_deref().unwrap_or("")).context("output script"))
      .collect::<Result<Vec<_>>>()?;
    let addresses = tx
      .vout
      .iter()
      .map(|o| o.script_pub_key.addresses.as_ref().and_then(|a| a.first().cloned()).unwrap_or_default())
      .collect();
    out.push((tx.txid.clone(), inputs, outputs, addresses));
  }
  Ok(out)
}

/// Apply block `h` and write it, with its undo, in one batch. Returns the number of events.
pub(crate) fn index_block(t: &Trees, p: &Params, c: &mut Counters, hashes: &mut Hashes, h: u64, block: &RpcBlock) -> Result<usize> {
  let rules = Rules { p };
  let mut next = c.clone();
  let mut hs = hashes.clone();
  hs.push_back((h, block.hash.clone(), block.time.unwrap_or(0) as u32));
  // the last KEEP blocks, for the reorg check; anchors live in the store (a week of them)
  while hs.len() as u64 > KEEP + 1 {
    hs.pop_front();
  }
  let mut this_anchor: [u8; 32] = hex::decode(&block.hash).context("block hash")?.try_into().map_err(|_| anyhow!("block hash"))?;
  this_anchor.reverse();
  let lookup = |a: u64| {
    let v = t.meta.get(anchor_key(a)).ok()??;
    Some((v.get(..32)?.try_into().ok()?, u32::from_le_bytes(v.get(32..36)?.try_into().ok()?)))
  };
  let mut ledger = StoreLedger { t, bal: HashMap::new(), stored_addr: HashMap::new(), seen_new: HashSet::new(), failed: RefCell::new(None) };
  let mut events = Vec::new();
  let mut block_claims = 0;
  for (txid, inputs, outputs, addresses) in txs_of(block)? {
    let tx = Tx { txid: &txid, coinbase: false, inputs, outputs, addresses };
    if let Some(ev) = rules.apply_tx(&mut next, &mut ledger, &tx, h, &mut block_claims, &lookup) {
      events.push((Some(txid.clone()), ev));
    }
  }
  if let Some(ev) = rules.end_block(&mut next, h) {
    events.push((None, ev));
  }
  if let Some(e) = ledger.failed.into_inner() {
    return Err(e);
  }

  let mut b = Batch::default();
  for (op, v) in &ledger.bal {
    if let Some(old) = ledger.stored_addr.get(op) {
      b.remove(&t.addr, addr_key(old, op));
    }
    match v {
      Some((amount, address)) => {
        b.insert(&t.bal, op.as_bytes(), bal_value(*amount, address));
        if !address.is_empty() {
          b.insert(&t.addr, addr_key(address, op), amount.to_be_bytes());
        }
      }
      None => b.remove(&t.bal, op.as_bytes()),
    }
  }
  for s in &ledger.seen_new {
    b.insert(&t.seen, s.as_slice(), h.to_be_bytes());
  }
  for (i, (txid, ev)) in events.iter().enumerate() {
    let k = ev_key(h, i as u32);
    b.insert(&t.ev, k.clone(), serde_json::to_vec(ev)?);
    if let Some(txid) = txid {
      b.insert(&t.tx, txid.as_bytes(), k);
    }
  }
  b.insert(&t.meta, K_COUNTERS, serde_json::to_vec(&next.to_json())?);
  b.insert(&t.meta, K_HASHES, serde_json::to_vec(&hs)?);
  b.insert(&t.meta, anchor_key(h), [this_anchor.as_slice(), &(block.time.unwrap_or(0) as u32).to_le_bytes()].concat());
  // the next block can anchor no further back than h + 1 - ANCHOR_WINDOW
  if h >= p.anchor_window {
    b.remove(&t.meta, anchor_key(h - p.anchor_window));
  }
  if h >= KEEP {
    b.remove(&t.meta, undo_key(h - KEEP));
  }
  let prev: Vec<(String, Option<String>, Option<String>)> = b
    .previous(&t.meta)?
    .into_iter()
    .map(|(name, k, v)| (name, Some(hex::encode(k)), v.map(hex::encode)))
    .collect();
  b.insert(&t.meta, undo_key(h), serde_json::to_vec(&prev)?);
  b.commit(&t.meta)?;
  *c = next;
  *hashes = hs;
  Ok(events.len())
}

/// Why block `h` can't be taken back: its undo record is gone (only the last [`KEEP`] are kept),
/// or `None` when the undo is stored. A failed store read is returned as the error.
pub(crate) fn undo_missing(t: &Trees, h: u64) -> Result<Option<String>> {
  Ok(match t.meta.get(undo_key(h))? {
    Some(_) => None,
    None => Some(format!(
      "dogepow: no undo for block {h}: the chain reorganized deeper than the {KEEP} blocks of undo kept. The DogePoW index is left as it is and waits; it needs a manual resync from the launch block"
    )),
  })
}

/// Take block `h` back (it must be the last one applied).
pub(crate) fn undo_block(t: &Trees, h: u64) -> Result<()> {
  let raw = t.meta.get(undo_key(h))?.with_context(|| format!("dogepow: no undo for block {h}"))?;
  let prev: Vec<(String, Option<String>, Option<String>)> = serde_json::from_slice(&raw)?;
  let mut b = Batch::default();
  for (name, k, v) in prev {
    let k = hex::decode(k.unwrap_or_default())?;
    b.put_raw(name, k, v.map(hex::decode).transpose()?);
  }
  b.remove(&t.meta, undo_key(h));
  b.commit(&t.meta)
}

fn reset(t: &Trees) -> Result<()> {
  for tree in t.all() {
    let keys: Vec<Vec<u8>> = {
      let mut ks = Vec::new();
      tree.for_each_from(b"", |k, _| {
        ks.push(k.to_vec());
        Ok(true)
      })?;
      ks
    };
    for k in keys {
      tree.remove(k)?;
    }
  }
  Ok(())
}

/// Whether the node's block at `height` is no longer the block this index applied there.
pub(crate) fn tip_replaced(hashes: &Hashes, height: u64, canonical: &str) -> bool {
  matches!(hashes.back(), Some((h, hash, _)) if *h == height && hash != canonical)
}

/// Take block `h` back after a reorg. Returns false, having logged why and waited, when it can't be
/// taken back: a reorg deeper than [`KEEP`] blocks (nothing is changed or reset; the index waits for a
/// manual resync), or a transient store error (tried again). Never ends the index task.
async fn take_back(t: &Trees, h: u64) -> Result<bool> {
  match tokio::task::block_in_place(|| undo_missing(t, h))? {
    Some(why) => {
      error!("{why}");
      sleep(Duration::from_secs(60)).await;
      Ok(false)
    }
    None => match tokio::task::block_in_place(|| undo_block(t, h)) {
      Ok(()) => Ok(true),
      Err(e) => {
        warn!("dogepow: taking block {h} back failed, trying again: {e:#}");
        sleep(Duration::from_secs(10)).await;
        Ok(false)
      }
    },
  }
}

pub async fn run_dogepow_index(config: Config) -> Result<()> {
  let Some(launch) = launch_height() else {
    info!("dogepow: switched off (DOGEPOW_LAUNCH=off), nothing to index");
    loop {
      sleep(Duration::from_secs(3600)).await;
    }
  };
  let p = Params::mainnet(launch);
  let db = ii::db_of(&config)?;
  let t = Trees::open(&db)?;
  if ii::meta_u64(&t.meta, K_LAUNCH)? != Some(launch) {
    reset(&t)?;
    t.meta.insert(K_LAUNCH, launch.to_be_bytes())?;
    info!("dogepow: indexing from launch block {launch}");
  }
  let client = indexer_rpc_client()?;
  let mut c = load_counters(&t)?.unwrap_or_else(|| Counters::new(&p));
  let mut hashes = load_hashes(&t)?;
  loop {
    let indexed = ii::meta_u64(&t.main_meta, b"indexed_height")?.unwrap_or(0);
    let h = c.height + 1;
    if h > indexed {
      // At the tip: the last block applied may itself have been replaced by another block of the
      // same height (a reorg to a chain of the same length), before any block h arrives.
      if let Some((th, _, _)) = hashes.back().cloned()
        && th == c.height
        && th >= launch
      {
        match crate::repair::fetch_block(client, &config, th).await {
          Ok(tip) if tip_replaced(&hashes, th, &tip.hash) => {
            if take_back(&t, th).await? {
              c = load_counters(&t)?.unwrap_or_else(|| Counters::new(&p));
              hashes = load_hashes(&t)?;
              warn!("dogepow: reorg at the tip, block {th} taken back");
              // the new canonical block at th is applied on the next pass (after the main index has it)
            }
            continue;
          }
          Ok(_) => {}
          Err(e) => warn!("dogepow: checking the tip block {th}: {e:#}"),
        }
      }
      sleep(Duration::from_secs(2)).await;
      continue;
    }
    let block = match crate::repair::fetch_block(client, &config, h).await {
      Ok(b) => b,
      Err(e) => {
        warn!("dogepow: block {h}: {e:#}");
        sleep(Duration::from_secs(10)).await;
        continue;
      }
    };
    if let Some((ph, phash, _)) = hashes.back()
      && *ph + 1 == h
      && block.previousblockhash.as_deref() != Some(phash.as_str())
    {
      let back = *ph;
      if take_back(&t, back).await? {
        c = load_counters(&t)?.unwrap_or_else(|| Counters::new(&p));
        hashes = load_hashes(&t)?;
        warn!("dogepow: reorg, block {back} taken back");
      }
      continue;
    }
    match tokio::task::block_in_place(|| index_block(&t, &p, &mut c, &mut hashes, h, &block)) {
      Ok(n) if n > 0 => info!("dogepow: block {h}: {n} events, {} claims so far", c.claims),
      Ok(_) => {}
      Err(e) => {
        warn!("dogepow: block {h} failed, reading it again: {e:#}");
        sleep(Duration::from_secs(10)).await;
      }
    }
  }
}

// ---------------------------------------------------------------------------
// Reading (the API)

#[derive(Debug, Serialize)]
pub struct Status {
  pub launched: bool,
  pub launch: Option<u64>,
  pub height: Option<u64>,
  pub indexed: u64,
  pub claims: u64,
  pub minted: String,
  pub burned: String,
  pub supply: String,
  pub holders: u64,
  pub coins: u64,
  pub epoch: Option<u64>,
  pub next_bits: Option<String>,
  pub next_difficulty: Option<f64>,
  pub reward: Option<String>,
  pub params: Value,
}

fn difficulty_of(bits: u32) -> f64 {
  diff1().to_f64() / bits_to_target(bits).to_f64().max(1.0)
}

fn read_trees(config: &Config) -> Result<Trees> {
  Trees::open(&ii::db_of(config)?)
}

pub fn status(config: &Config) -> Result<Status> {
  let launch = launch_height();
  let t = read_trees(config)?;
  let indexed = ii::meta_u64(&t.main_meta, b"indexed_height")?.unwrap_or(0);
  let params = launch.map(Params::mainnet);
  let c = if launch.is_some() && ii::meta_u64(&t.meta, K_LAUNCH)? == launch { load_counters(&t)? } else { None };
  let (mut coins, mut supply, mut holders, mut last) = (0u64, 0u128, 0u64, String::new());
  t.addr.for_each_from(b"", |k, v| {
    let a = String::from_utf8_lossy(k.split(|b| *b == b'|').next().unwrap_or_default()).into_owned();
    if a != last {
      holders += 1;
      last = a;
    }
    let _ = v;
    Ok(true)
  })?;
  t.bal.for_each_from(b"", |_, v| {
    coins += 1;
    supply += read_bal(v).map_or(0, |(a, _)| a as u128);
    Ok(true)
  })?;
  let bits = c.as_ref().and_then(|c| c.target_bits.last().copied()).or(params.as_ref().map(|p| target_to_bits(&p.start_target)));
  Ok(Status {
    launched: launch.is_some(),
    launch,
    height: c.as_ref().map(|c| c.height).filter(|h| launch.is_some_and(|l| *h >= l)),
    indexed,
    claims: c.as_ref().map_or(0, |c| c.claims),
    minted: c.as_ref().map_or(0, |c| c.minted).to_string(),
    burned: c.as_ref().map_or(0, |c| c.burned).to_string(),
    supply: supply.to_string(),
    holders,
    coins,
    epoch: c.as_ref().zip(params.as_ref()).map(|(c, p)| (c.height + 1).saturating_sub(p.launch) / p.epoch),
    next_bits: bits.map(|b| format!("{b:08x}")),
    next_difficulty: bits.map(difficulty_of),
    reward: c.as_ref().zip(params.as_ref()).map(|(c, p)| Rules { p }.reward(c.claims).to_string()),
    params: json!({
      "epoch": params.as_ref().map_or(0, |p| p.epoch), "blocks_per_claim": params.as_ref().map_or(0, |p| p.blocks_per_claim),
      "max_per_block": params.as_ref().map_or(0, |p| p.max_per_block), "start_difficulty": params.as_ref().map_or(0.0, |p| difficulty_of(target_to_bits(&p.start_target))), "decimals": 8,
      "reward": params.as_ref().map_or(0, |p| p.reward).to_string(), "halving": params.as_ref().map_or(0, |p| p.halving),
      "anchor_window": params.as_ref().map_or(0, |p| p.anchor_window), "time_window": TIME_WINDOW,
    }),
  })
}

/// Target bits a miner must use for an anchor at `height` (None: before launch or not yet known).
pub fn target_for(config: &Config, height: u64) -> Result<Option<String>> {
  let Some(launch) = launch_height() else { return Ok(None) };
  let t = read_trees(config)?;
  let p = Params::mainnet(launch);
  let c = load_counters(&t)?.unwrap_or_else(|| Counters::new(&p));
  Ok(Rules { p: &p }.target_for_anchor(&c, height).map(|t| format!("{:08x}", target_to_bits(&t))))
}

#[derive(Debug, Serialize)]
pub struct Coin {
  pub outpoint: String,
  pub amount: String,
}

pub fn address(config: &Config, address: &str) -> Result<(String, Vec<Coin>)> {
  let t = read_trees(config)?;
  let mut coins = Vec::new();
  let mut total = 0u128;
  t.addr.for_each_prefix(format!("{address}|"), |k, v| {
    let op = String::from_utf8_lossy(&k[address.len() + 1..]).into_owned();
    let a = u64::from_be_bytes(v.try_into().unwrap_or([0; 8]));
    total += a as u128;
    coins.push(Coin { outpoint: op, amount: a.to_string() });
    Ok(true)
  })?;
  Ok((total.to_string(), coins))
}

pub fn output(config: &Config, txid: &str, vout: u32) -> Result<Option<(String, String)>> {
  let t = read_trees(config)?;
  Ok(t.bal.get(format!("{txid}:{vout}"))?.and_then(|v| read_bal(&v)).map(|(a, addr)| (a.to_string(), addr)))
}

/// Events newest first.
pub fn activity(config: &Config, offset: usize, limit: usize, claims_only: bool) -> Result<(Vec<Value>, usize)> {
  let t = read_trees(config)?;
  let (mut out, mut n) = (Vec::new(), 0usize);
  t.ev.for_each_rev_from(b"", |_, v| {
    let ev: Value = serde_json::from_slice(v).unwrap_or(Value::Null);
    if claims_only && ev.get("claim").is_none() {
      return Ok(true);
    }
    if n >= offset && out.len() < limit {
      out.push(ev);
    }
    n += 1;
    Ok(true)
  })?;
  Ok((out, n))
}

/// For each work hash (display hex, as a solution or claim event shows it): the block that claimed it,
/// or None while it is unclaimed (an invalid or voided claim does not use a solution up).
pub fn claimed(config: &Config, hashes: &[String]) -> Result<Vec<Option<u64>>> {
  let t = read_trees(config)?;
  hashes
    .iter()
    .map(|h| {
      let mut k: [u8; 32] = hex::decode(h)?.try_into().map_err(|_| anyhow!("not a work hash"))?;
      k.reverse();
      Ok(t.seen.get(k)?.and_then(|v| v.get(..8).map(|b| u64::from_be_bytes(b.try_into().unwrap()))))
    })
    .collect()
}

pub fn tx(config: &Config, txid: &str) -> Result<Option<Value>> {
  let t = read_trees(config)?;
  let Some(k) = t.tx.get(txid.as_bytes())? else { return Ok(None) };
  Ok(t.ev.get(k)?.and_then(|v| serde_json::from_slice(&v).ok()))
}

/// Holders by balance, largest first.
pub fn holders(config: &Config, limit: usize) -> Result<Vec<(String, String)>> {
  let t = read_trees(config)?;
  let mut by: HashMap<String, u128> = HashMap::new();
  t.addr.for_each_from(b"", |k, v| {
    let a = String::from_utf8_lossy(k.split(|b| *b == b'|').next().unwrap_or_default()).into_owned();
    *by.entry(a).or_default() += u64::from_be_bytes(v.try_into().unwrap_or([0; 8])) as u128;
    Ok(true)
  })?;
  let mut v: Vec<_> = by.into_iter().collect();
  v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
  v.truncate(limit);
  Ok(v.into_iter().map(|(a, n)| (a, n.to_string())).collect())
}

/// WORK on each outpoint (0 for none): the wallet guard keeps these coins out of plain spends.
pub(crate) fn work_on(db: &store::Db, outpoints: &[&str]) -> Result<Vec<u64>> {
  let tree = db.open_tree("dogepow_bal")?;
  Ok(tree.multi_get(outpoints)?.into_iter().map(|v| v.and_then(|v| read_bal(&v)).map_or(0, |(a, _)| a)).collect())
}
