//! One-off, resumable: the ord fields (tags after the body: parents, metadata,
//! metaprotocol, content encoding, properties) of inscriptions revealed before
//! the indexer read them, and the parent -> child links among them.
//!
//! Live indexing records these from the first block it indexes with this code
//! (meta `ord_fields_since`). This task walks the blocks before that, only
//! those `inscription_seq` has rows for. For each row it reads the transaction
//! that completed the inscription (the row's position, see
//! `insc_index::seq_tx_index`) from the node's block and takes the tags from
//! its scriptSig: they follow the last piece, so that one script is enough,
//! even for an inscription in many pieces.
//!
//! A named parent counts only if the reveal spent it, as live: who held what
//! back then is not stored, so the parent is followed back through the node
//! (`dns::Tracer::moved_by`) to see whether the reveal moved it. Nothing here
//! changes a number, a type, a body or a location. It runs alongside indexing
//! and the explorer, and resumes where it stopped.

use super::*;
use crate::insc_index::{self as ii, SeqEntry};
use crate::store::{Batch, Tree};

const SINCE_KEY: &[u8] = b"ord_fields_since";
const NEXT_KEY: &[u8] = b"ord_fields_backfill_next";
const DONE_KEY: &[u8] = b"ord_fields_backfill_v1";
const STATS_KEY: &[u8] = b"ord_fields_backfill_stats";

/// Blocks read per stretch; each stretch commits with its resume point.
const STRETCH: usize = 64;

/// Called once at indexer start: blocks from here on are read live.
pub(crate) fn mark_since(meta: &Tree, next_height: u64) -> Result<()> {
  if meta.get(SINCE_KEY)?.is_none() {
    meta.insert(SINCE_KEY, encode_u64(next_height).to_vec())?;
  }
  Ok(())
}

/// Where the backfill is: done, or the next block it reads and its last block.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct OrdFieldsBackfill {
  pub done: bool,
  pub next: Option<u64>,
  pub until: Option<u64>,
  /// Inscriptions found with ord fields, and child links made, so far.
  pub with_fields: u64,
  pub children: u64,
}

pub fn ord_fields_backfill_status(config: &Config) -> Result<OrdFieldsBackfill> {
  let meta = ii::db_of(config)?.open_tree("meta")?;
  let (with_fields, children) = stats(&meta)?;
  Ok(OrdFieldsBackfill {
    done: meta.get(DONE_KEY)?.is_some(),
    next: ii::meta_u64(&meta, NEXT_KEY)?,
    until: ii::meta_u64(&meta, SINCE_KEY)?.map(|s| s.saturating_sub(1)),
    with_fields,
    children,
  })
}

fn stats(meta: &Tree) -> Result<(u64, u64)> {
  Ok(match meta.get(STATS_KEY)? {
    Some(v) => bincode::deserialize(v.as_ref()).context("decode ord fields stats")?,
    None => (0, 0),
  })
}

/// The tags of the script that completes an inscription: the reveal's own
/// script for one in one piece, or the last piece's. None if it does not read
/// as the end of an envelope.
pub(crate) fn completing_script_tags(script: &[u8]) -> Option<EnvelopeTags> {
  let pushes = decode_push_datas(script).or_else(|| decode_push_datas_lenient(script))?;
  if pushes.first().map(Vec::as_slice) == Some(b"ord".as_slice()) {
    return match parse_inscription_outcome(&[script.to_vec()]) {
      InscriptionParseOutcome::Complete(_, _, _, tags) => Some(tags),
      _ => None,
    };
  }
  // A later piece: (number, chunk) pairs counting down, the tags after chunk 0.
  let mut idx = 0;
  while idx + 1 < pushes.len() {
    if push_data_to_number(&pushes[idx])? == 0 {
      return Some(parse_trailing_fields(&pushes, idx + 2).1);
    }
    idx += 2;
  }
  None
}

/// One inscription with tags, found in a block.
struct Found {
  id: String,
  height: u64,
  position: u32,
  reveal_txid: String,
  tags: EnvelopeTags,
}

/// The rows of `inscription_seq` for up to `STRETCH` blocks from `from`,
/// before `until`: (height, [(position, id)]).
fn next_blocks(seq: &Tree, from: u64, until: u64) -> Result<Vec<(u64, Vec<(u32, String)>)>> {
  let mut out: Vec<(u64, Vec<(u32, String)>)> = Vec::new();
  seq.for_each_from(&ii::seq_key(from, 0), |k, v| {
    let h = ii::seq_height(k);
    if h >= until {
      return Ok(false);
    }
    if out.last().map(|(lh, _)| *lh) != Some(h) {
      if out.len() == STRETCH {
        return Ok(false);
      }
      out.push((h, Vec::new()));
    }
    let e: SeqEntry = bincode::deserialize(v).context("decode seq entry")?;
    let pos = u32::from_be_bytes(k[8..12].try_into().unwrap());
    out.last_mut().unwrap().1.push((pos, e.id));
    Ok(true)
  })?;
  Ok(out)
}

fn read_block(height: u64, rows: &[(u32, String)], block: &RpcBlock) -> Vec<Found> {
  let mut found = Vec::new();
  for (pos, id) in rows {
    let Some(tx) = block.tx.get(ii::seq_tx_index(*pos) as usize) else {
      warn!("ord fields backfill: block {height} has no transaction {} for {id}", ii::seq_tx_index(*pos));
      continue;
    };
    let script = if ii::seq_tx_index(*pos) == 0 { decode_coinbase_script(tx) } else { decode_script_sig_bytes(tx) };
    let Some(tags) = script.as_deref().and_then(completing_script_tags) else { continue };
    if tags == EnvelopeTags::default() {
      continue;
    }
    found.push(Found { id: id.clone(), height, position: *pos, reveal_txid: tx.txid.clone(), tags });
  }
  found
}

/// Sorts each named parent into proven (the reveal spent it) or not, as
/// `inscription_fields_of` does live with what the reveal carried.
async fn provenance(tracer: &mut crate::dns::Tracer<'_>, by_id: &Tree, f: &Found) -> Result<InscriptionFields> {
  let mut spent: Vec<CarriedInscription> = Vec::new();
  let reveal_at = (f.height, ii::seq_tx_index(f.position));
  for parent in &f.tags.parents {
    if *parent == f.id || spent.iter().any(|c| &c.id == parent) {
      continue;
    }
    let Some(raw) = by_id.get(parent.as_bytes())? else { continue };
    let rec = decode_inscription_record(raw.as_ref())?;
    if tracer.moved_by(&rec, &f.reveal_txid, reveal_at).await? {
      spent.push(CarriedInscription { id: parent.clone(), absolute_offset: 1, content_type: String::new(), delegate: None });
    }
  }
  Ok(inscription_fields_of(&f.tags, &f.id, &spent))
}

pub fn ord_fields_backfill_done(config: &Config) -> Result<bool> {
  Ok(ii::db_of(config)?.open_tree("meta")?.get(DONE_KEY)?.is_some())
}

pub async fn run_ord_fields_backfill(config: Config) -> Result<()> {
  if ord_fields_backfill_done(&config)? {
    return Ok(());
  }
  let db = ii::db_of(&config)?;
  let meta = db.open_tree("meta")?;
  let seq = db.open_tree("inscription_seq")?;
  let by_id = db.open_tree("inscriptions_by_id")?;
  let fields_tree = db.open_tree("inscription_fields")?;
  let children_tree = db.open_tree("inscription_children")?;
  // Set by the indexer when it starts, a moment after this task.
  let since = loop {
    if let Some(v) = ii::meta_u64(&meta, SINCE_KEY)? {
      break v;
    }
    sleep(Duration::from_secs(1)).await;
  };
  let first = config.first_inscription_height;
  let mut height = ii::meta_u64(&meta, NEXT_KEY)?.unwrap_or(first).max(first);
  let (mut with_fields, mut children) = stats(&meta)?;
  info!("ord fields backfill: blocks {first} to {}, starting at {height}", since.saturating_sub(1));
  let client = indexer_rpc_client()?;
  let lookahead = config.rpc_concurrency.clamp(2, 6);
  let started = Instant::now();
  let mut last_log = Instant::now();
  let mut tracer = crate::dns::Tracer::new(&config);

  while height < since {
    // A short read of the store: up to STRETCH blocks' rows.
    let blocks = next_blocks(&seq, height, since)?;
    let Some(last) = blocks.last().map(|(h, _)| *h) else { break };

    // Fetch the stretch's blocks a few at a time, in order.
    let mut found: Vec<Found> = Vec::new();
    let mut pending: VecDeque<(u64, Vec<(u32, String)>, tokio::task::JoinHandle<Result<RpcBlock>>)> = VecDeque::new();
    let mut queue = blocks.into_iter();
    loop {
      while pending.len() < lookahead {
        let Some((h, rows)) = queue.next() else { break };
        let cfg = config.clone();
        pending.push_back((h, rows, tokio::spawn(async move { crate::repair::fetch_block(client, &cfg, h).await })));
      }
      let Some((h, rows, handle)) = pending.pop_front() else { break };
      let block = handle.await.context("join block fetch")??;
      found.extend(read_block(h, &rows, &block));
    }

    let mut batch = Batch::default();
    for f in &found {
      let fields = provenance(&mut tracer, &by_id, f).await?;
      if fields.is_empty() {
        continue;
      }
      for parent in &fields.parents {
        batch.insert(&children_tree, child_key(parent, f.height, f.position).into_bytes(), f.id.as_bytes().to_vec());
        children += 1;
      }
      batch.insert(&fields_tree, f.id.as_bytes().to_vec(), bincode::serialize(&fields)?);
      with_fields += 1;
    }
    height = last + 1;
    batch.insert(&meta, NEXT_KEY.to_vec(), encode_u64(height).to_vec());
    batch.insert(&meta, STATS_KEY.to_vec(), bincode::serialize(&(with_fields, children))?);
    batch.commit(&meta)?;

    if last_log.elapsed() > Duration::from_secs(60) {
      last_log = Instant::now();
      info!(
        "ord fields backfill: at block {height} of {since}, {with_fields} inscriptions with ord fields, {children} child links, {:.0?} elapsed",
        started.elapsed()
      );
    }
  }
  meta.insert(DONE_KEY, encode_u64(since).to_vec())?;
  info!("ord fields backfill: done, {with_fields} inscriptions with ord fields, {children} child links, {:.0?}", started.elapsed());
  Ok(())
}

#[cfg(test)]
mod tests {
  use super::*;

  /// Reads blocks FROM..TO as the backfill would, from the live index (opened
  /// read-only) and the node, and prints what it would write. Writes nothing.
  /// `DOGEORD_DB=<rocksdb dir> SPOOKY_DOGECOIN_CONF=<conf> FROM=<h> TO=<h>
  /// cargo test -p dogeord-indexer --lib ord_fields_dry_run -- --ignored --nocapture`
  #[tokio::test]
  #[ignore]
  async fn ord_fields_dry_run() {
    let db_path = std::env::var("DOGEORD_DB").expect("DOGEORD_DB");
    let from: u64 = std::env::var("FROM").expect("FROM").parse().unwrap();
    let to: u64 = std::env::var("TO").expect("TO").parse().unwrap();
    let scratch = std::env::temp_dir().join(format!("dogeord-secondary-ordf-{}", std::process::id()));
    let db = crate::store::Db::open_secondary(&db_path, &scratch.to_string_lossy()).unwrap();
    let seq = db.open_tree("inscription_seq").unwrap();
    let by_id = db.open_tree("inscriptions_by_id").unwrap();
    let config = Config::from_env();
    let client = indexer_rpc_client().unwrap();
    let mut tracer = crate::dns::Tracer::new(&config);
    let (mut height, mut blocks_read, mut rows_read, mut with_tags) = (from, 0u64, 0u64, 0u64);
    let started = Instant::now();
    while height < to {
      let blocks = next_blocks(&seq, height, to).unwrap();
      let Some(last) = blocks.last().map(|(h, _)| *h) else { break };
      for (h, rows) in &blocks {
        let block = crate::repair::fetch_block(client, &config, *h).await.unwrap();
        blocks_read += 1;
        rows_read += rows.len() as u64;
        for f in read_block(*h, rows, &block) {
          with_tags += 1;
          let fields = provenance(&mut tracer, &by_id, &f).await.unwrap();
          println!(
            "{}\t{}\t{}\tparents {:?}\tunproven {:?}\tmetaprotocol {:?}\tencoding {:?}\tmetadata {}B\tproperties {}B",
            f.id, f.height, ii::seq_tx_index(f.position), fields.parents, fields.unproven_parents, fields.metaprotocol, fields.content_encoding,
            fields.metadata.as_ref().map_or(0, Vec::len), fields.properties.as_ref().map_or(0, Vec::len)
          );
        }
      }
      height = last + 1;
    }
    println!("blocks {from}..{to}: {blocks_read} blocks with inscriptions, {rows_read} inscriptions, {with_tags} with ord fields, {:.0?}", started.elapsed());
    let _ = std::fs::remove_dir_all(&scratch);
  }

  fn push(out: &mut Vec<u8>, data: &[u8]) {
    match data.len() {
      0 => out.push(0),
      n if n <= 75 => {
        out.push(n as u8);
        out.extend_from_slice(data);
      }
      n => {
        out.push(0x4c);
        out.push(n as u8);
        out.extend_from_slice(data);
      }
    }
  }

  fn script(pushes: &[&[u8]]) -> Vec<u8> {
    let mut s = Vec::new();
    for p in pushes {
      push(&mut s, p);
    }
    s
  }

  /// An inscription id as ord encodes it: the txid's 32 bytes, index 0 left out.
  fn parent_field() -> Vec<u8> {
    vec![0xab; 32]
  }

  #[test]
  fn tags_come_from_the_completing_script_alone() {
    let parent = parent_field();
    let sig = [0x30u8; 71];
    // One piece: the whole envelope in one script, then a signature.
    let one = script(&[b"ord", &[1], b"text/plain", &[], b"hi", &[3], &parent, &[7], b"brc", &sig]);
    let t = completing_script_tags(&one).unwrap();
    assert_eq!(t.parents.len(), 1);
    assert_eq!(t.metaprotocol.as_deref(), Some(&b"brc"[..]));
    // The same envelope in three pieces: only the last script has the tags.
    let first = script(&[b"ord", &[3], b"text/plain", &[2], b"a", &sig]);
    let middle = script(&[&[1], b"b", &sig]);
    let last = script(&[&[], b"c", &[3], &parent, &[9], b"br", &sig]);
    assert_eq!(completing_script_tags(&first), None, "not the end of an envelope");
    assert_eq!(completing_script_tags(&middle), None);
    let t = completing_script_tags(&last).unwrap();
    assert_eq!(t.parents.len(), 1);
    assert_eq!(t.content_encoding.as_deref(), Some(&b"br"[..]));
    // And it agrees with reading the whole chain.
    let whole = parse_reveal_tags(&[first, middle, last]).unwrap();
    assert_eq!(whole, t);
    // No tags: an empty set, not None.
    let plain = script(&[b"ord", &[1], b"text/plain", &[], b"hi", &sig]);
    assert_eq!(completing_script_tags(&plain), Some(EnvelopeTags::default()));
  }
}
