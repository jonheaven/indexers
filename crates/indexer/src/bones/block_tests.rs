//! Whole blocks through the Bones index on a scratch store: bonestones burned for BONE, a ticker
//! sealed, deployed, minted out (the pool opens), swapped (the owner earns the fee) and the fee
//! claimed; an inscription spent as a fee landing on the coinbase; and a block taken back.

use super::*;

struct Chain {
  db: store::Db,
  st: State,
  hot: Hot,
  recent: Recent,
  n: u64,
  cfg: Config,
}

const A: &str = "DAaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const B: &str = "DBbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn p2pkh(tag: u8) -> Vec<u8> {
  cat(&[&[0x76, 0xa9, 0x14], &[tag; 20], &[0x88, 0xac]])
}

fn out(value: u64, who: Option<&str>) -> BOut {
  let tag = match who {
    Some(A) => 0xaa,
    Some(B) => 0xbb,
    _ => 0xcc,
  };
  BOut { value, script: p2pkh(tag), address: who.map(String::from) }
}

fn op_return(value: u64, payload: Option<&Keepsake>) -> BOut {
  let script = match payload {
    Some(k) => k.encipher(),
    None => vec![0x6a],
  };
  BOut { value, script, address: None }
}

impl Chain {
  fn new() -> Chain {
    let db = store::Db::temporary().unwrap();
    let t = Trees::open(&db).unwrap();
    reset(&t).unwrap();
    Chain { db, st: State { next_height: BONESTONES_START_BLOCK, ..Default::default() }, hot: Hot::default(), recent: Recent::default(), n: 0, cfg: Config::from_env() }
  }

  fn t(&self) -> Trees {
    Trees::open(&self.db).unwrap()
  }

  fn txid(&mut self) -> String {
    self.n += 1;
    format!("{:064x}", self.n)
  }

  fn tx(&mut self, inputs: Vec<(String, u32)>, outputs: Vec<BOut>) -> BTx {
    BTx { txid: self.txid(), inputs: inputs.into_iter().map(|p| BIn { prev: Some(p), script_sig: Vec::new() }).collect(), outputs }
  }

  /// A block at `height` with a coinbase paying `cb_value` and these transactions.
  fn block(&mut self, height: u64, cb_value: u64, txs: Vec<BTx>) -> BBlock {
    let cb = BTx { txid: self.txid(), inputs: vec![BIn { prev: None, script_sig: vec![1, 2] }], outputs: vec![out(cb_value, None)] };
    let mut all = vec![cb];
    all.extend(txs);
    BBlock { height, hash: format!("{height:064x}"), time: 1_700_000_000 + height, txs: all }
  }

  fn index(&mut self, b: &BBlock) -> usize {
    let t = self.t();
    let mut next = self.st.clone();
    next.next_height = b.height + 1;
    next.hashes.push_back((b.height, b.hash.clone()));
    let n = index_block(&t, &mut self.hot, &self.recent, b, &next, &self.cfg).unwrap();
    self.recent.push(b);
    self.st = next;
    n
  }

  fn entry(&self, id: RelicId) -> RelicEntry {
    serde_json::from_slice(&self.t().get(T_REL, &k_entry(id)).unwrap().unwrap()).unwrap()
  }

  fn holding(&self, who: &str, id: RelicId) -> u128 {
    self.t().get(T_IDX, &k_holdings(who, id)).unwrap().map(|v| u128_of(&v)).unwrap_or(0)
  }

  fn loc(&self, id: &str) -> Loc {
    serde_json::from_slice(&self.t().get(T_LOC, &k_loc_i(id)).unwrap().unwrap()).unwrap()
  }

  fn record(&self, txid: &str) -> TxRecord {
    let t = self.t();
    let hk = t.get(T_IDX, &k_act_tx(txid)).unwrap().unwrap();
    serde_json::from_slice(&t.get(T_IDX, &cat(&[b"x", &hk])).unwrap().unwrap()).unwrap()
  }

  /// Lists inscription `id` as made by transaction `ti` of block `h` (the main index's row).
  fn seq(&self, h: u64, ti: u32, id: &str) {
    let t = self.t();
    t.seq.insert(ii::seq_key(h, ti), bincode::serialize(&ii::SeqEntry { id: id.into(), kinds: 0, time: 0 }).unwrap()).unwrap();
  }

  /// Makes `tx`, the `ti`th of the block at `h`, reveal a bonestone; returns its id.
  fn stone(&self, h: u64, ti: u32, tx: &mut BTx) -> String {
    tx.inputs[0].script_sig = stone_script();
    let id = format!("{}i0", tx.txid);
    self.seq(h, ti, &id);
    id
  }
}

/// A bonestone's envelope: no type, no body, tag 11 = the bonestone inscription, then a signature
/// and the redeem script, as on chain.
fn stone_script() -> Vec<u8> {
  let mut s = Vec::new();
  push_slice(&mut s, b"ord");
  s.push(0x51);
  s.push(0x00);
  s.push(0x00);
  s.push(0x00);
  push_slice(&mut s, &[11]);
  push_slice(&mut s, &stone_parent_bytes());
  push_slice(&mut s, &[0x30; 71]);
  push_slice(&mut s, &[0x21; 40]);
  s
}

/// An ord-dogecoin envelope: one piece of `text/plain` with CBOR metadata `{"BONE": ticker}`.
fn sealing_script(ticker: &str) -> Vec<u8> {
  let mut cbor = Vec::new();
  ciborium::into_writer(&ciborium::Value::Map(vec![(ciborium::Value::Text("BONE".into()), ciborium::Value::Text(ticker.into()))]), &mut cbor).unwrap();
  let mut s = Vec::new();
  push_slice(&mut s, b"ord");
  s.push(0x51); // one piece
  push_slice(&mut s, b"text/plain");
  s.push(0x00); // piece 0
  push_slice(&mut s, b"seal");
  push_slice(&mut s, &[5]);
  push_slice(&mut s, &cbor);
  s
}

#[test]
fn bonestones_seal_deploy_mint_swap_claim() {
  let mut c = Chain::new();
  let s0 = BONESTONES_START_BLOCK;

  // a funding output, then a bonestone revealed to A
  let fund = c.tx(vec![("ff".repeat(32), 0)], vec![out(10_000_000, Some(A)), out(10_000_000, Some(A)), out(10_000_000, Some(B))]);
  let b = c.block(s0 - 1, 1_000_000, vec![fund.clone()]);
  c.recent.push(&b);
  let mut reveal = c.tx(vec![(fund.txid.clone(), 0)], vec![out(100_000, Some(A)), out(9_000_000, Some(A))]);
  let stone = c.stone(s0, 1, &mut reveal);
  let b = c.block(s0, 1_000_000, vec![reveal.clone()]);
  c.index(&b);
  let l = c.loc(&stone);
  assert_eq!((l.op.clone(), l.offset, l.kind, l.burned), (format!("{}:0", reveal.txid), 0, KIND_STONE, false));
  // wallet lists see the stone on its output, and nothing on the change
  let change = format!("{}:1", reveal.txid);
  assert_eq!(stones_on(&c.db, &[l.op.as_str(), change.as_str(), "not-an-outpoint"]).unwrap(), vec![vec![(0, stone.clone())], vec![], vec![]]);

  // burned before the Bones rules run: nothing is minted
  // (it would be, from 5,543,210 on)
  let r = FIRST_RELIC_HEIGHT;
  let burn = c.tx(vec![(reveal.txid.clone(), 0), (reveal.txid.clone(), 1)], vec![op_return(100_000, None), out(8_000_000, Some(A))]);
  let b = c.block(r, 1_000_000, vec![burn.clone()]);
  assert_eq!(c.index(&b), 1);
  let l = c.loc(&stone);
  assert!(l.burned);
  assert_eq!(l.op, format!("{}:0", burn.txid));
  assert_eq!(c.entry(RELIC_ID).state.mints, 1);
  assert_eq!(c.holding(A, RELIC_ID), BONE_PER_STONE);
  let rec = c.record(&burn.txid);
  assert!(rec.events.contains(&Event::StonesBurned { stones: 1, amount: BONE_PER_STONE.to_string() }));
  assert!(rec.events.contains(&Event::Transferred { id: RELIC_ID, amount: BONE_PER_STONE.to_string(), output: 1, address: Some(A.into()) }));

  // seal a 14-letter ticker (fee 1 BONE): the inscription goes to B, the rest of A's BONE back to A
  let ticker = "ABCDEFGHIJKLMN";
  let mut seal = c.tx(vec![(fund.txid.clone(), 2), (burn.txid.clone(), 1)], vec![out(100_000, Some(B)), out(7_000_000, Some(A))]);
  seal.inputs[0].script_sig = sealing_script(ticker);
  seal.outputs.push(op_return(0, Some(&Keepsake { sealing: true, pointer: Some(1), ..Default::default() })));
  let insc = format!("{}i0", seal.txid);
  c.seq(r + 1, 1, &insc);
  let b = c.block(r + 1, 1_000_000, vec![seal.clone()]);
  c.index(&b);
  let rec = c.record(&seal.txid);
  assert!(rec.events.contains(&Event::Sealed { ticker: ticker.into(), inscription: insc.clone(), fee: "100000000".into() }), "{rec:?}");
  assert_eq!(c.holding(A, RELIC_ID), BONE_PER_STONE - 100_000_000);
  assert_eq!(c.entry(RELIC_ID).state.burned, 100_000_000);
  assert_eq!(c.loc(&insc).kind, KIND_SEALED);

  // sealing the same ticker again fails
  let mut again = c.tx(vec![(seal.txid.clone(), 1)], vec![out(100_000, Some(A)), out(6_000_000, Some(A))]);
  again.inputs[0].script_sig = sealing_script(ticker);
  again.outputs.push(op_return(0, Some(&Keepsake { sealing: true, pointer: Some(1), ..Default::default() })));
  c.seq(r + 2, 1, &format!("{}i0", again.txid));
  let b = c.block(r + 2, 1_000_000, vec![again.clone()]);
  c.index(&b);
  let rec = c.record(&again.txid);
  assert!(rec.events.iter().any(|e| matches!(e, Event::Error { operation, .. } if operation == "seal")), "{rec:?}");
  // the failed sealing's inscription is not carried
  assert!(c.t().get(T_LOC, &k_loc_i(&format!("{}i0", again.txid))).unwrap().is_none());

  // deploy it from B's sealed inscription: 2 mints of 1,000 at 1 BONE, seed 500
  let terms = MintTerms { amount: Some(1_000), cap: Some(2), price: Some(100_000_000), seed: Some(500), swap_height: None };
  let mut deploy = c.tx(vec![(seal.txid.clone(), 0)], vec![out(100_000, Some(B))]);
  deploy.outputs.push(op_return(0, Some(&Keepsake { enshrining: Some(Enshrining { symbol: Some('x'), mint_terms: Some(terms), ..Default::default() }), ..Default::default() })));
  let b = c.block(r + 3, 1_000_000, vec![deploy.clone()]);
  c.index(&b);
  let id = RelicId { block: r + 3, tx: 1 };
  let e = c.entry(id);
  assert_eq!((e.spaced().to_string(), e.owner.clone(), e.number), (ticker.to_string(), Some(insc.clone()), 1));

  // A mints twice in one block (the second spends the first's output); the pool opens
  let m1 = c.tx(vec![(again.txid.clone(), 1)], vec![out(5_000_000, Some(A)), op_return(0, Some(&Keepsake { mint: Some(id), ..Default::default() }))]);
  let m2 = c.tx(vec![(m1.txid.clone(), 0)], vec![out(4_000_000, Some(A)), op_return(0, Some(&Keepsake { mint: Some(id), ..Default::default() }))]);
  let m3 = c.tx(vec![(m2.txid.clone(), 0)], vec![out(3_000_000, Some(A)), op_return(0, Some(&Keepsake { mint: Some(id), ..Default::default() }))]);
  let b = c.block(r + 4, 1_000_000, vec![m1, m2, m3.clone()]);
  c.index(&b);
  let e = c.entry(id);
  assert_eq!(e.state.mints, 2);
  assert_eq!(e.pool, Some(Pool { base_supply: 200_000_000, quote_supply: 500, fee_percentage: 1 }));
  assert_eq!(c.holding(A, id), 2_000);
  assert_eq!(c.holding(A, RELIC_ID), BONE_PER_STONE - 300_000_000);
  assert!(c.record(&m3.txid).events.iter().any(|e| matches!(e, Event::Error { message, .. } if message == "limited to 2 mints")));

  // A buys with 0.1 BONE (exact input): 1% fee goes to the owner's claimable balance
  let swap = c.tx(vec![(m3.txid.clone(), 0)], vec![out(2_000_000, Some(A)), op_return(0, Some(&Keepsake { swap: Some(Swap { output: Some(id), input_amount: Some(10_000_000), is_exact_input: true, ..Default::default() }), ..Default::default() }))]);
  let b = c.block(r + 5, 1_000_000, vec![swap.clone()]);
  c.index(&b);
  let pool = Pool { base_supply: 200_000_000, quote_supply: 500, fee_percentage: 1 };
  let diff = pool.calculate(PoolSwap::Input { direction: SwapDirection::BaseToQuote, input: 10_000_000, min_output: None }).unwrap();
  assert_eq!(diff.fee, 100_000);
  assert_eq!(c.holding(A, id), 2_000 + diff.output);
  let owner = hash160(&p2pkh(0xbb));
  assert_eq!(c.t().get(T_REL, &k_claim(&owner)).unwrap().map(|v| u128_of(&v)), Some(100_000));

  // B claims it to output 0
  let claim = c.tx(vec![(fund.txid.clone(), 1)], vec![out(100_000, Some(B)), op_return(0, Some(&Keepsake { claim: Some(0), ..Default::default() }))]);
  let b = c.block(r + 6, 1_000_000, vec![claim.clone()]);
  c.index(&b);
  assert_eq!(c.holding(B, RELIC_ID), 100_000);
  assert!(c.t().get(T_REL, &k_claim(&owner)).unwrap().is_none());

  // the books balance: BONE held + burned = minted
  let bone = c.entry(RELIC_ID);
  let held: u128 = c.t().scan(T_IDX, &cat(&[b"H", &RELIC_ID.key()])).unwrap().iter().map(|(_, v)| u128_of(v)).sum();
  let in_pool = c.entry(id).pool.unwrap().base_supply;
  assert_eq!(held + bone.state.burned + in_pool + 0, bone.state.mints * BONE_PER_STONE - 0, "held {held} burned {} pool {in_pool}", bone.state.burned);
}

#[test]
fn an_inscription_spent_as_fee_lands_on_the_coinbase() {
  let mut c = Chain::new();
  let s0 = BONESTONES_START_BLOCK;
  let fund = c.tx(vec![("ee".repeat(32), 0)], vec![out(1_000_000, Some(A)), out(50_000, Some(A))]);
  let b = c.block(s0 - 1, 1_000_000, vec![fund.clone()]);
  c.recent.push(&b);
  let mut reveal = c.tx(vec![(fund.txid.clone(), 1)], vec![out(50_000, Some(A))]);
  let stone = c.stone(s0, 1, &mut reveal);
  let b = c.block(s0, 1_000_000, vec![reveal.clone()]);
  c.index(&b);

  // a transaction paying 1,000 in fees comes first; then one with the stone second in its
  // inputs (offset 1,000,000) and only 400,000 out: the stone is in the fees, 600,000 past
  let first = c.tx(vec![(fund.txid.clone(), 0)], vec![out(999_000, Some(B))]);
  let spend = c.tx(vec![(first.txid.clone(), 0), (reveal.txid.clone(), 0)], vec![out(400_000, Some(B))]);
  let h = s0 + 1;
  let fee_offset = ord_subsidy(h) + 1_000 + (999_000 - 400_000);
  let b = c.block(h, fee_offset + 10, vec![first, spend]);
  c.index(&b);
  let l = c.loc(&stone);
  assert_eq!((l.op.clone(), l.offset), (format!("{}:0", b.txs[0].txid), fee_offset));
  // the miner's coinbase output now carries it, and wallet lists keep it from being spent as DOGE
  // (the main index calls such a stone lost and flags nothing)
  assert_eq!(stones_on(&c.db, &[l.op.as_str()]).unwrap(), vec![vec![(fee_offset, stone.clone())]]);
  let reveal_out = format!("{}:0", reveal.txid);
  assert_eq!(stones_on(&c.db, &[reveal_out.as_str()]).unwrap(), vec![Vec::<(u64, String)>::new()]);

  // a coinbase too small for it: lost
  let mut c2 = Chain::new();
  let fund = c2.tx(vec![("dd".repeat(32), 0)], vec![out(1_000_000, Some(A)), out(50_000, Some(A))]);
  let b = c2.block(s0 - 1, 1_000_000, vec![fund.clone()]);
  c2.recent.push(&b);
  let mut reveal = c2.tx(vec![(fund.txid.clone(), 1)], vec![out(50_000, Some(A))]);
  let stone = c2.stone(s0, 1, &mut reveal);
  let b = c2.block(s0, 1_000_000, vec![reveal.clone()]);
  c2.index(&b);
  let spend = c2.tx(vec![(reveal.txid.clone(), 0)], vec![]);
  let b = c2.block(s0 + 1, 10, vec![spend]);
  c2.index(&b);
  assert_eq!(c2.loc(&stone).op, op_str(&NULL_OP));
}

#[test]
fn a_block_taken_back_restores_everything() {
  let mut c = Chain::new();
  let s0 = BONESTONES_START_BLOCK;
  let fund = c.tx(vec![("cc".repeat(32), 0)], vec![out(1_000_000, Some(A))]);
  let b = c.block(s0 - 1, 1_000_000, vec![fund.clone()]);
  c.recent.push(&b);
  let mut reveal = c.tx(vec![(fund.txid.clone(), 0)], vec![out(100_000, Some(A)), out(800_000, Some(A))]);
  let _stone = c.stone(s0, 1, &mut reveal);
  let b = c.block(s0, 1_000_000, vec![reveal.clone()]);
  c.index(&b);
  let snapshot = |c: &Chain| -> Vec<(u8, Vec<u8>, Vec<u8>)> {
    let t = c.t();
    let mut v = Vec::new();
    for tr in 0..4u8 {
      for (k, val) in t.scan(tr, b"").unwrap() {
        v.push((tr, k, val));
      }
    }
    v
  };
  let before = snapshot(&c);
  let st_before = c.st.clone();
  let burn = c.tx(vec![(reveal.txid.clone(), 0), (reveal.txid.clone(), 1)], vec![op_return(100_000, None), out(700_000, Some(A))]);
  let b = c.block(FIRST_RELIC_HEIGHT, 1_000_000, vec![burn]);
  c.index(&b);
  assert_ne!(snapshot(&c), before);
  undo_block(&c.t(), FIRST_RELIC_HEIGHT, &st_before).unwrap();
  assert_eq!(snapshot(&c), before);
}

#[test]
fn sealing_envelopes_parse_like_the_reference() {
  let s = sealing_script("BONE•ZONE");
  assert!(matches!(parse_envelope(&[&s]), Envelope::Complete { metadata: Some(_), .. }));
  let Envelope::Complete { metadata, .. } = parse_envelope(&[&s]) else { panic!() };
  assert_eq!(ticker_of_metadata(metadata.as_deref()).unwrap().to_string(), "BONE•ZONE");
  // two pieces over two transactions
  let mut first = Vec::new();
  push_slice(&mut first, b"ord");
  first.push(0x52);
  push_slice(&mut first, b"text/plain");
  first.push(0x51);
  push_slice(&mut first, b"a");
  let mut second = Vec::new();
  second.push(0x00);
  push_slice(&mut second, b"b");
  assert_eq!(parse_envelope(&[&first]), Envelope::Partial);
  assert_eq!(parse_envelope(&[&first, &second]), Envelope::Complete { metadata: None, delegate: None });
  assert_eq!(ticker_of_metadata(None), Err(RelicError::InscriptionMetadataMissing));
}

/// Replays Bones from the live index into a scratch store (resumable), then checks every carried
/// bonestone and sealed inscription against where the main index has it:
/// `DOGEORD_DB=<rocksdb dir> BONES_SCRATCH=<dir> [BONES_STOP=<height>] cargo test -p dogeord-indexer
/// --release --lib live_dry_run -- --ignored --nocapture`
#[test]
#[ignore]
fn live_dry_run() {
  let db_path = std::env::var("DOGEORD_DB").expect("DOGEORD_DB");
  let scratch_db = std::env::var("BONES_SCRATCH").expect("BONES_SCRATCH");
  let stop = std::env::var("BONES_STOP").ok().and_then(|s| s.parse().ok());
  let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
  let reached = rt.block_on(dry_run(Config::from_env(), &db_path, &scratch_db, stop)).unwrap();
  println!("dry run at block {reached}");

  let secondary = std::env::temp_dir().join(format!("bones-check-{}", std::process::id()));
  let main = store::Db::open_secondary(&db_path, &secondary.to_string_lossy()).unwrap();
  let own = store::Db::open(&scratch_db, 64).unwrap();
  let t = Trees::open_split(&own, &main).unwrap();
  let indexed = ii::meta_u64(&t.main_meta, b"indexed_height").unwrap().unwrap_or(0);

  check(&t, reached == indexed);
}

/// After the live index has caught up: checks every carried bonestone and sealed inscription
/// in the live Bones trees against where the main index has it, and the books of every Bone.
/// Read-only: `DOGEORD_DB=<rocksdb dir> cargo test -p dogeord-indexer --release --lib live_check -- --ignored --nocapture`
#[test]
#[ignore]
fn live_check() {
  let db_path = std::env::var("DOGEORD_DB").expect("DOGEORD_DB");
  let secondary = std::env::temp_dir().join(format!("bones-live-check-{}", std::process::id()));
  let main = store::Db::open_secondary(&db_path, &secondary.to_string_lossy()).unwrap();
  let t = Trees::open(&main).unwrap();
  let reached = load_state(&t.meta).unwrap().next_height - 1;
  let indexed = ii::meta_u64(&t.main_meta, b"indexed_height").unwrap().unwrap_or(0);
  println!("bones at {reached}, main index at {indexed}");
  check(&t, reached == indexed);
}

fn check(t: &Trees, locations: bool) {
  let stones = t.get(T_STONE, b"#").unwrap().map(|v| u128_of(&v)).unwrap_or(0);
  println!("bonestones found: {stones} (the reference's cap is {BONE_CAP})");
  let bone: RelicEntry = serde_json::from_slice(&t.get(T_REL, &k_entry(RELIC_ID)).unwrap().unwrap()).unwrap();
  let entries = all_entries(t).unwrap();
  println!("BONE: {} stones burned, {} BONE burned, {} Bones deployed", bone.state.mints, amount_str(bone.state.burned), entries.len() - 1);
  for (id, e) in entries.iter().take(30) {
    println!("  {id} {} mints {} burned {} pool {:?}", e.spaced(), e.state.mints, e.state.burned, e.pool.map(|p| (p.base_supply, p.quote_supply)));
  }
  let mut bad = 0;
  let claim: u128 = t.scan(T_REL, b"c").unwrap().iter().map(|(_, v)| u128_of(v)).sum();
  for (id, e) in &entries {
    let held: u128 = t.scan(T_IDX, &cat(&[b"H", &id.key()])).unwrap().iter().map(|(_, v)| u128_of(v)).sum();
    let (in_pools, minted, claimable) = if *id == RELIC_ID {
      (entries.iter().filter_map(|(_, e)| e.pool.map(|p| p.base_supply)).sum::<u128>(), e.state.mints * BONE_PER_STONE, claim)
    } else {
      let terms = e.mint_terms.unwrap_or_default();
      (e.pool.map_or(0, |p| p.quote_supply), e.state.mints * terms.amount.unwrap_or(0) + if e.pool.is_some() { terms.seed.unwrap_or(0) } else { 0 }, 0)
    };
    // BONE paid for mints sits in the pool once it opens; before that it is locked in the Bone
    let locked: u128 = if *id == RELIC_ID { entries.iter().filter(|(_, e)| e.pool.is_none()).map(|(_, e)| e.locked_base_supply()).sum() } else { 0 };
    if held + e.state.burned + in_pools + claimable + locked != minted {
      bad += 1;
      println!("  books off for {id} {}: held {held} burned {} pools {in_pools} claimable {claimable} locked {locked} minted {minted}", e.spaced(), e.state.burned);
    }
  }
  println!("books: {} Bones, {bad} off", entries.len());
  let (mut same, mut differ, mut missing, mut kinds) = (0u64, 0u64, 0u64, [0u64; 4]);
  // BONES_DIFF=<file>: every disagreement as id, ours (op, offset, height), the main index's raw record (txid, vout, offset)
  let mut dump = std::env::var("BONES_DIFF").ok().map(|p| std::fs::File::create(p).unwrap());
  let (mut main_lost, mut same_output) = (0u64, 0u64);
  if locations {
    t.t[T_LOC as usize]
      .for_each_prefix(b"i", |k, v| {
        let id = std::str::from_utf8(&k[1..]).unwrap();
        let loc: Loc = serde_json::from_slice(v)?;
        kinds[loc.kind as usize % 4] += 1;
        let Some(raw) = t.by_id.get(id.as_bytes())? else {
          missing += 1;
          return Ok(true);
        };
        let r = crate::decode_inscription_record(&raw)?;
        let theirs = if r.vout == u32::MAX { op_str(&NULL_OP) } else { format!("{}:{}", r.txid, r.vout) };
        let their_offset = if r.vout == u32::MAX { 0 } else { r.offset };
        if theirs == loc.op && their_offset == loc.offset {
          same += 1;
        } else {
          differ += 1;
          if r.vout == u32::MAX {
            main_lost += 1;
          } else if theirs == loc.op {
            same_output += 1;
          }
          if let Some(f) = dump.as_mut() {
            use std::io::Write;
            writeln!(f, "{id}\t{}\t{}\t{}\t{}\t{}\t{}\t{}", loc.op, loc.offset, loc.height, loc.burned, r.txid, r.vout, r.offset).unwrap();
          }
          if differ <= 20 {
            println!("  {id}: ours {}:{} (kind {}), main index {theirs}:{their_offset}", loc.op, loc.offset, loc.kind);
          }
        }
        Ok(true)
      })
      .unwrap();
    println!("carried: {kinds:?} by kind; {same} where the main index has them, {differ} elsewhere, {missing} unknown to it");
    println!("of those elsewhere, the main index calls {main_lost} lost, {same_output} sit on the same output at another offset");
  }
  // The main index disagrees where its rules differ (a stone spent as fee is lost there; Bones moves
  // it to the coinbase) and where it lost track of a few stones on very large outputs. Wallet lists
  // protect every output this index places a stone on (`stones_on`), so those are expected; books
  // that don't balance or stones the main index never saw are not.
  assert_eq!((bad, missing), (0, 0));
}

#[test]
fn only_delegates_of_the_bonestone_inscription_are_bonestones() {
  let mut c = Chain::new();
  let s0 = BONESTONES_START_BLOCK;
  let fund = c.tx(vec![("bb".repeat(32), 0)], vec![out(1_000_000, Some(A)), out(1_000_000, Some(A)), out(1_000_000, Some(A))]);
  let b = c.block(s0 - 1, 1_000_000, vec![fund.clone()]);
  c.recent.push(&b);
  // a stone, a delegate of another inscription, and a plain text inscription
  let mut stone_tx = c.tx(vec![(fund.txid.clone(), 0)], vec![out(100_000, Some(A))]);
  let stone = c.stone(s0, 1, &mut stone_tx);
  let mut other = c.tx(vec![(fund.txid.clone(), 1)], vec![out(100_000, Some(A))]);
  let mut script = stone_script();
  let at = script.windows(32).position(|w| w == stone_parent_bytes().as_slice()).unwrap();
  script[at] ^= 1;
  other.inputs[0].script_sig = script;
  c.seq(s0, 2, &format!("{}i0", other.txid));
  let mut text = c.tx(vec![(fund.txid.clone(), 2)], vec![out(100_000, Some(A))]);
  text.inputs[0].script_sig = sealing_script("NOTASTONE");
  c.seq(s0, 3, &format!("{}i0", text.txid));
  let b = c.block(s0, 1_000_000, vec![stone_tx, other.clone(), text.clone()]);
  c.index(&b);
  assert_eq!(c.loc(&stone).kind, KIND_STONE);
  assert!(c.t().get(T_LOC, &k_loc_i(&format!("{}i0", other.txid))).unwrap().is_none());
  assert!(c.t().get(T_LOC, &k_loc_i(&format!("{}i0", text.txid))).unwrap().is_none());
  assert_eq!(c.t().get(T_STONE, b"#").unwrap().map(|v| u128_of(&v)), Some(1));
  // after the window, the same envelope makes no bonestone
  let mut late = c.tx(vec![(stone_tx_out(&b), 0)], vec![out(50_000, Some(A))]);
  let h = BONESTONES_END_BLOCK;
  let late_id = c.stone(h, 1, &mut late);
  let b = c.block(h, 1_000_000, vec![late]);
  c.index(&b);
  assert!(c.t().get(T_LOC, &k_loc_i(&late_id)).unwrap().is_none());
}

fn stone_tx_out(b: &BBlock) -> String {
  b.txs[1].txid.clone()
}

/// BONES_E2E=<file>: transfer messages the market built (and random corruptions of them) with the
/// market's verdict. Whatever the market accepts must read here as exactly that one transfer, with
/// that pointer and nothing else; a message it accepts must never be a cenotaph (which burns Bones).
#[test]
#[ignore]
fn market_transfer_messages() {
  use proto::{Keepsake, RelicArtifact, Transfer};
  let path = std::env::var("BONES_E2E").expect("BONES_E2E");
  let cases: Vec<Json> = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
  let p2pkh = hex::decode(format!("76a914{}88ac", "11".repeat(20))).unwrap();
  let (mut accepted, mut refused_ok, mut refused_but_valid) = (0, 0, 0);
  for c in &cases {
    let script = hex::decode(c["script"].as_str().unwrap()).unwrap();
    let outputs = [script.clone(), p2pkh.clone(), p2pkh.clone(), p2pkh.clone()];
    let got = Keepsake::decipher(&outputs);
    match c.get("accept").filter(|a| !a.is_null()) {
      Some(a) => {
        let want = RelicArtifact::Keepsake(Keepsake {
          transfers: vec![Transfer {
            id: a["id"].as_str().unwrap().parse().unwrap(),
            amount: a["amount"].as_str().unwrap().parse().unwrap(),
            output: a["output"].as_u64().unwrap() as u32,
          }],
          pointer: Some(a["pointer"].as_u64().unwrap() as u32),
          ..Default::default()
        });
        assert_eq!(got.as_ref(), Some(&want), "market accepted {} as {a}", c["script"]);
        accepted += 1;
      }
      // the market refusing a message the protocol would take is safe (nothing is signed)
      None => match got {
        Some(RelicArtifact::Keepsake(_)) => refused_but_valid += 1,
        _ => refused_ok += 1,
      },
    }
  }
  println!("{} cases: {accepted} accepted and read the same here, {refused_ok} refused (invalid here too), {refused_but_valid} refused though valid here", cases.len());
  assert!(accepted > 100);
}
