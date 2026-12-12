//! Dalkanes contract runtime (github.com/jonheaven/dalkanes, spec 0.5.1): WebAssembly contracts run in
//! the pinned interpreter `wasmi` 1.1.0 (eager compilation, §6.2) with fuel metering, a code fee and an
//! initial-memory fee per frame, store limits, the `env` host ABI (§7) in its 0.5.1 order of checks,
//! nested calls with exact rollback, the host ledger (§8) and output parcels (§16).
//!
//! This file is pure: it reads committed state through [`StateView`] and returns staged writes. The
//! indexer applies them to its database in block order.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use sha2::{Digest, Sha256};
use wasmi::{Caller, CompilationMode, Config, Engine, Linker, Module, Store};
use wasmi_core::{LimiterError, ResourceLimiter};

/// A contract id: (block, tx).
pub type Id = (u64, u32);

pub const MAX_FUEL: u64 = 5_000_000;
pub const BLOCK_FUEL_BUDGET: u64 = 100_000_000;
pub const CALLDATA_PTR: u32 = 0x1000;
pub const MAX_DEPTH: u32 = 8;
pub const MAX_FRAME_KEYS: usize = 512;
pub const MAX_RETURN: usize = 16_384;
pub const MAX_LOG: usize = 256;
pub const MAX_CODE: usize = 524_288;
pub const MAX_LOGS: usize = 64;
/// §6.2 (0.5.1): fuel per code byte, charged by every frame before its module is decoded.
pub const CODE_FUEL_PER_BYTE: u64 = 8;
/// §6.2: initial memory above this many pages pays MEMORY_FUEL_PER_PAGE per page.
pub const FREE_MEMORY_PAGES: u64 = 16;
pub const MEMORY_FUEL_PER_PAGE: u64 = 1_024;
pub const MAX_MEMORY_PAGES: u64 = 512;
pub const MAX_MEMORY_BYTES: usize = 33_554_432;
pub const MAX_TABLE_ELEMENTS: usize = 65_536;
pub const MAX_FUNCTION_LOCALS: u64 = 1_024;
/// §6.2: the per-message floor and the per-block pool it draws on.
pub const MIN_MESSAGE_FUEL: u64 = 100_000;
pub const FLOOR_POOL: u64 = 10_000_000;
/// §7.1: storage bytes written per call tree (fatal past it) and per block (`block storage cap`).
pub const MAX_CALL_WRITE_BYTES: u64 = 65_536;
pub const MAX_BLOCK_WRITE_BYTES: u64 = 4_194_304;
pub const SHA256_FUEL_PER_BYTE: u64 = 3;

/// 12-byte key form of an id (§3).
pub fn id_key(id: Id) -> [u8; 12] {
  let mut k = [0u8; 12];
  k[..8].copy_from_slice(&id.0.to_be_bytes());
  k[8..].copy_from_slice(&id.1.to_be_bytes());
  k
}

pub fn id_from_key(k: &[u8]) -> Option<Id> {
  if k.len() < 12 {
    return None;
  }
  Some((u64::from_be_bytes(k[..8].try_into().ok()?), u32::from_be_bytes(k[8..12].try_into().ok()?)))
}

/// Ledger key: token id (12) ‖ account (1–32).
pub fn ledger_key(token: Id, acct: &[u8]) -> Vec<u8> {
  let mut k = id_key(token).to_vec();
  k.extend_from_slice(acct);
  k
}

/// Committed state, as of the start of the current call (the block overlay included).
pub trait StateView {
  /// Code of a contract visible to a call in transaction `tx` of block `height` (§5.4).
  fn code(&self, id: Id, height: u64, tx: u32) -> Option<Rc<Vec<u8>>>;
  fn storage(&self, id: Id, key: &[u8]) -> Option<Vec<u8>>;
  fn ledger(&self, key: &[u8]) -> u128;
}

/// One call's inputs.
#[derive(Clone, Debug, Default)]
pub struct CallEnv {
  pub height: u64,
  pub tx: u32,
  pub time: u64,
  pub target: Id,
  pub fuel: u64,
  pub calldata: Vec<u8>,
  pub value: u64,
  pub sender: Option<[u8; 20]>,
  pub incoming: Vec<(Id, u128)>,
  /// `alkane_caller_*` of the top-level frame: `0:0`, except a print's birth (§20), where it is the
  /// program the print is born from.
  pub caller: Id,
  /// The top-level frame's code when its id has no visible code yet: a print being born runs the
  /// program's code as its own id, which other frames cannot see until the birth commits (§20.1).
  pub code: Option<Rc<Vec<u8>>>,
}

/// What a call did.
#[derive(Clone, Debug, Default)]
pub struct CallResult {
  pub ok: bool,
  pub fuel_used: u64,
  pub ret: Vec<u8>,
  pub error: Option<String>,
  pub logs: Vec<String>,
  /// Staged storage writes, per contract (only on success).
  pub storage: HashMap<(Id, Vec<u8>), Vec<u8>>,
  /// Staged ledger balances (only on success). Zero means delete.
  pub ledger: HashMap<Vec<u8>, u128>,
  /// Parcels this call places on outputs: (token, vout, amount).
  pub outgoing: Vec<(Id, u32, u128)>,
  /// Storage bytes the whole call tree wrote (§7.1), for the block's storage cap.
  pub write_bytes: u64,
}

enum Undo {
  Storage((Id, Vec<u8>), Option<Vec<u8>>),
  Ledger(Vec<u8>, Option<u128>),
  Outgoing(usize),
}

/// A decoded module and the shape the load-time checks need.
#[derive(Clone)]
struct Loaded {
  module: Module,
  init_pages: u64,
}

/// State shared by every frame of one top-level call.
struct Shared {
  view: Rc<dyn StateView>,
  engine: Engine,
  height: u64,
  top_tx: u32,
  time: u64,
  storage: HashMap<(Id, Vec<u8>), Vec<u8>>,
  ledger: HashMap<Vec<u8>, u128>,
  journal: Vec<Undo>,
  logs: Vec<String>,
  outgoing: Vec<(Id, u32, u128)>,
  /// Storage bytes written in this call tree (§7.1); never given back.
  write_bytes: u64,
  /// Modules decoded in this call tree. Eager compilation charges no fuel for decoding (§6.2), so
  /// reusing one does not change any figure; every frame still pays its code fee.
  modules: HashMap<Vec<u8>, Result<Loaded, String>>,
}

impl Shared {
  fn storage_get(&self, id: Id, key: &[u8]) -> Option<Vec<u8>> {
    match self.storage.get(&(id, key.to_vec())) {
      Some(v) => Some(v.clone()),
      None => self.view.storage(id, key),
    }
  }
  fn storage_set(&mut self, id: Id, key: Vec<u8>, val: Vec<u8>) {
    let k = (id, key);
    let prev = self.storage.insert(k.clone(), val);
    self.journal.push(Undo::Storage(k, prev));
  }
  fn ledger_get(&self, key: &[u8]) -> u128 {
    match self.ledger.get(key) {
      Some(v) => *v,
      None => self.view.ledger(key),
    }
  }
  fn ledger_set(&mut self, key: Vec<u8>, val: u128) {
    let prev = self.ledger.insert(key.clone(), val);
    self.journal.push(Undo::Ledger(key, prev));
  }
  fn push_outgoing(&mut self, token: Id, vout: u32, amount: u128) {
    self.outgoing.push((token, vout, amount));
    self.journal.push(Undo::Outgoing(self.outgoing.len() - 1));
  }
  fn rollback(&mut self, mark: usize) {
    while self.journal.len() > mark {
      match self.journal.pop().unwrap() {
        Undo::Storage(k, Some(v)) => {
          self.storage.insert(k, v);
        }
        Undo::Storage(k, None) => {
          self.storage.remove(&k);
        }
        Undo::Ledger(k, Some(v)) => {
          self.ledger.insert(k, v);
        }
        Undo::Ledger(k, None) => {
          self.ledger.remove(&k);
        }
        Undo::Outgoing(i) => {
          self.outgoing.truncate(i);
        }
      }
    }
  }
  /// Decodes \`code\` (§6.2: decode, then the locals cap), once per call tree.
  fn load(&mut self, code: &[u8]) -> Result<Loaded, String> {
    if let Some(m) = self.modules.get(code) {
      return m.clone();
    }
    let r = match Module::new(&self.engine, code) {
      Err(e) => Err(format!("module does not decode: {e}")),
      Ok(module) => match module_shape(code) {
        None => Err("module does not decode".into()),
        Some((_, locals)) if locals > MAX_FUNCTION_LOCALS => Err(format!("module does not decode: a function has {locals} parameters and locals, over {MAX_FUNCTION_LOCALS}")),
        Some((init_pages, _)) => Ok(Loaded { module, init_pages }),
      },
    };
    self.modules.insert(code.to_vec(), r.clone());
    r
  }
}

/// Per-frame store limits (§6.2): 32 MiB of memory, 65,536 table elements, one memory, table and
/// instance. If the host itself cannot allocate what a frame is entitled to, the indexer stops (§6.3).
struct FrameLimits;

impl ResourceLimiter for FrameLimits {
  fn memory_growing(&mut self, _current: usize, desired: usize, maximum: Option<usize>) -> Result<bool, LimiterError> {
    Ok(desired <= MAX_MEMORY_BYTES && maximum.is_none_or(|m| desired <= m))
  }
  fn table_growing(&mut self, _current: usize, desired: usize, maximum: Option<usize>) -> Result<bool, LimiterError> {
    Ok(desired <= MAX_TABLE_ELEMENTS && maximum.is_none_or(|m| desired <= m))
  }
  fn memory_grow_failed(&mut self, error: &LimiterError) {
    if matches!(error, LimiterError::OutOfSystemMemory) {
      panic!("dalkanes: the host cannot allocate memory a frame is entitled to (§6.3); stopping");
    }
  }
  fn table_grow_failed(&mut self, error: &LimiterError) {
    if matches!(error, LimiterError::OutOfSystemMemory) {
      panic!("dalkanes: the host cannot allocate a table a frame is entitled to (§6.3); stopping");
    }
  }
  fn instances(&self) -> usize {
    1
  }
  fn tables(&self) -> usize {
    1
  }
  fn memories(&self) -> usize {
    1
  }
}

/// Per-frame data held by the wasmi store.
struct Frame {
  shared: Rc<RefCell<Shared>>,
  limits: FrameLimits,
  myself: Id,
  caller: Id,
  depth: u32,
  tx: u32,
  value: u64,
  sender: Option<[u8; 20]>,
  incoming: Vec<(Id, u128)>,
  ret: Vec<u8>,
  keys: HashSet<Vec<u8>>,
  /// Log entries this frame holds, its own and those adopted from successful calls (§7.2).
  n_logs: usize,
  fatal: Option<String>,
}

/// The pinned interpreter configuration (§6.2): every option set explicitly, eager compilation.
pub fn config() -> Config {
  let mut c = Config::default();
  c.consume_fuel(true)
    .compilation_mode(CompilationMode::Eager)
    .wasm_mutable_global(true)
    .wasm_saturating_float_to_int(true)
    .wasm_sign_extension(true)
    .wasm_multi_value(true)
    .wasm_bulk_memory(true)
    .wasm_reference_types(true)
    .wasm_tail_call(true)
    .wasm_extended_const(true)
    .floats(false)
    .wasm_memory64(false)
    .wasm_multi_memory(false)
    .wasm_custom_page_sizes(false)
    .wasm_wide_arithmetic(false)
    .set_max_recursion_depth(1_000)
    .set_min_stack_height(1_000)
    .set_max_stack_height(1_000_000)
    .set_max_cached_stacks(2);
  c
}

/// A fresh engine. wasmi's code map only grows, so each top-level call gets its own.
pub fn engine() -> Engine {
  Engine::new(&config())
}

// ---- module shape (§6.2): initial memory pages and the largest parameters + locals of a function

fn leb(b: &[u8], i: &mut usize) -> Option<u64> {
  let mut v: u64 = 0;
  for n in 0..10 {
    let byte = *b.get(*i)?;
    *i += 1;
    v |= ((byte & 0x7f) as u64) << (7 * n);
    if byte & 0x80 == 0 {
      return Some(v);
    }
  }
  None
}

fn skip_limits(b: &[u8], i: &mut usize) -> Option<u64> {
  let flags = *b.get(*i)?;
  *i += 1;
  let min = leb(b, i)?;
  if flags & 0x01 != 0 {
    leb(b, i)?;
  }
  if flags & 0x08 != 0 {
    leb(b, i)?;
  }
  Some(min)
}

/// Reads a module wasmi has already accepted: (initial pages of its memory, largest params + locals).
pub fn module_shape(code: &[u8]) -> Option<(u64, u64)> {
  let mut i = 8;
  let mut types: Vec<u64> = Vec::new();
  let mut func_types: Vec<u64> = Vec::new();
  let mut pages = 0u64;
  let mut max_locals = 0u64;
  while i < code.len() {
    let id = code[i];
    i += 1;
    let size = leb(code, &mut i)? as usize;
    let end = i.checked_add(size)?;
    let s = code.get(i..end)?;
    let mut j = 0usize;
    match id {
      1 => {
        for _ in 0..leb(s, &mut j)? {
          if *s.get(j)? != 0x60 {
            return None;
          }
          j += 1;
          let np = leb(s, &mut j)?;
          j += np as usize;
          let nr = leb(s, &mut j)?;
          j += nr as usize;
          types.push(np);
        }
      }
      2 => {
        for _ in 0..leb(s, &mut j)? {
          for _ in 0..2 {
            let l = leb(s, &mut j)? as usize;
            j += l;
          }
          let kind = *s.get(j)?;
          j += 1;
          match kind {
            0 => func_types.push(*types.get(leb(s, &mut j)? as usize)?),
            1 => {
              j += 1;
              skip_limits(s, &mut j)?;
            }
            2 => {
              skip_limits(s, &mut j)?;
            }
            3 => j += 2,
            _ => {
              j += 1;
              leb(s, &mut j)?;
            }
          }
        }
      }
      3 => {
        for _ in 0..leb(s, &mut j)? {
          func_types.push(*types.get(leb(s, &mut j)? as usize)?);
        }
      }
      5 => {
        if leb(s, &mut j)? >= 1 {
          pages = skip_limits(s, &mut j)?;
        }
      }
      10 => {
        let imported = func_types.len() - leb(s, &mut j.clone())? as usize;
        let n = leb(s, &mut j)?;
        for k in 0..n as usize {
          let bsize = leb(s, &mut j)? as usize;
          let bend = j + bsize;
          let mut locals = 0u64;
          for _ in 0..leb(s, &mut j)? {
            locals = locals.saturating_add(leb(s, &mut j)?);
            j += 1;
          }
          let params = *func_types.get(imported + k)?;
          max_locals = max_locals.max(params.saturating_add(locals));
          j = bend;
        }
      }
      _ => {}
    }
    i = end;
  }
  Some((pages, max_locals))
}

type HostResult<T> = Result<T, wasmi::Error>;

/// A fatal host error (§6.4): the frame traps inside the import.
fn fatal(caller: &mut Caller<'_, Frame>, msg: &str) -> wasmi::Error {
  let msg = format!("trap: {msg}");
  caller.data_mut().fatal = Some(msg.clone());
  wasmi::Error::new(msg)
}

/// Takes \`cost\` fuel. Running short is fatal (§6.4), and the charge that did not fit is not taken.
fn charge(caller: &mut Caller<'_, Frame>, cost: u64) -> HostResult<()> {
  let left = caller.get_fuel().unwrap_or(0);
  if cost > left {
    return Err(fatal(caller, "out of fuel in a host call"));
  }
  let _ = caller.set_fuel(left - cost);
  Ok(())
}

fn mem(caller: &Caller<'_, Frame>) -> Option<wasmi::Memory> {
  caller.get_export("memory").and_then(|e| e.into_memory())
}

/// \`[p, p + n)\` as an unsigned 32-bit offset, in bounds only when \`p + n\` ≤ the memory's size (§7).
fn span(m: &wasmi::Memory, caller: &Caller<'_, Frame>, ptr: i32, n: usize) -> Option<usize> {
  let p = ptr as u32 as usize;
  let end = p.checked_add(n)?;
  (end <= m.data(caller).len()).then_some(p)
}

fn read_m(caller: &Caller<'_, Frame>, m: &wasmi::Memory, ptr: i32, len: i32) -> Option<Vec<u8>> {
  let n = len.max(0) as usize;
  let p = span(m, caller, ptr, n)?;
  Some(m.data(caller)[p..p + n].to_vec())
}

fn write_m(caller: &mut Caller<'_, Frame>, m: &wasmi::Memory, ptr: i32, data: &[u8]) -> bool {
  let Some(p) = span(m, caller, ptr, data.len()) else { return false };
  m.data_mut(caller)[p..p + data.len()].copy_from_slice(data);
  true
}

fn valid_id(b: i64, tx: i64) -> Option<Id> {
  if b < 0 || tx < 0 || tx > u32::MAX as i64 {
    return None;
  }
  Some((b as u64, tx as u32))
}

fn amount(lo: i64, hi: i64) -> u128 {
  (lo as u64 as u128) | ((hi as u64 as u128) << 64)
}

fn link(engine: &Engine) -> Linker<Frame> {
  let mut l: Linker<Frame> = Linker::new(engine);
  // ---- storage (§7.1)
  l.func_wrap("env", "storage_get", |mut c: Caller<'_, Frame>, kp: i32, kl: i32, op: i32, om: i32| -> HostResult<i32> {
    let kl = kl.max(0);
    if kl > 256 {
      return Ok(-1);
    }
    charge(&mut c, 1000 + kl as u64)?;
    let Some(m) = mem(&c) else { return Ok(-1) };
    let Some(key) = read_m(&c, &m, kp, kl) else { return Ok(-1) };
    let me = c.data().myself;
    let v = c.data().shared.borrow().storage_get(me, &key).unwrap_or_default();
    let n = v.len().min(om.max(0) as usize);
    if !write_m(&mut c, &m, op, &v[..n]) {
      return Ok(-1);
    }
    Ok(n as i32)
  })
  .unwrap();
  l.func_wrap("env", "storage_set", |mut c: Caller<'_, Frame>, kp: i32, kl: i32, vp: i32, vl: i32| -> HostResult<()> {
    let (kl, vl) = (kl.max(0), vl.max(0));
    if kl > 256 || vl > 4096 {
      return Ok(());
    }
    charge(&mut c, 1000 + kl as u64 + vl as u64)?;
    let Some(m) = mem(&c) else { return Ok(()) };
    let Some(key) = read_m(&c, &m, kp, kl) else { return Ok(()) };
    let Some(val) = read_m(&c, &m, vp, vl) else { return Ok(()) };
    if !c.data().keys.contains(&key) {
      if c.data().keys.len() >= MAX_FRAME_KEYS {
        return Err(fatal(&mut c, "a 513th storage key in one frame"));
      }
      c.data_mut().keys.insert(key.clone());
    }
    let total = {
      let sh = c.data().shared.clone();
      let mut s = sh.borrow_mut();
      s.write_bytes += (kl + vl) as u64;
      s.write_bytes
    };
    if total > MAX_CALL_WRITE_BYTES {
      return Err(fatal(&mut c, "storage writes over 65,536 bytes in one call"));
    }
    let me = c.data().myself;
    c.data().shared.borrow_mut().storage_set(me, key, val);
    Ok(())
  })
  .unwrap();
  // ---- output (§7.2)
  l.func_wrap("env", "return_data", |mut c: Caller<'_, Frame>, p: i32, n: i32| -> HostResult<()> {
    let n = (n.max(0) as usize).min(MAX_RETURN);
    charge(&mut c, n as u64)?;
    let Some(m) = mem(&c) else { return Ok(()) };
    if let Some(b) = read_m(&c, &m, p, n as i32) {
      c.data_mut().ret = b;
    }
    Ok(())
  })
  .unwrap();
  l.func_wrap("env", "log", |mut c: Caller<'_, Frame>, p: i32, n: i32| -> HostResult<()> {
    let n = (n.max(0) as usize).min(MAX_LOG);
    charge(&mut c, 100 + n as u64)?;
    let Some(m) = mem(&c) else { return Ok(()) };
    if let Some(b) = read_m(&c, &m, p, n as i32) {
      if c.data().n_logs < MAX_LOGS {
        c.data_mut().n_logs += 1;
        c.data().shared.borrow_mut().logs.push(String::from_utf8_lossy(&b).into_owned());
      }
    }
    Ok(())
  })
  .unwrap();
  // ---- context (§7.3)
  l.func_wrap("env", "alkane_block", |c: Caller<'_, Frame>| -> i64 { c.data().shared.borrow().height as i64 }).unwrap();
  l.func_wrap("env", "alkane_tx", |c: Caller<'_, Frame>| -> i64 { c.data().tx as i64 }).unwrap();
  l.func_wrap("env", "alkane_time", |c: Caller<'_, Frame>| -> i64 { c.data().shared.borrow().time as i64 }).unwrap();
  l.func_wrap("env", "alkane_value", |c: Caller<'_, Frame>| -> i64 { c.data().value as i64 }).unwrap();
  l.func_wrap("env", "alkane_myself_block", |c: Caller<'_, Frame>| -> i64 { c.data().myself.0 as i64 }).unwrap();
  l.func_wrap("env", "alkane_myself_tx", |c: Caller<'_, Frame>| -> i64 { c.data().myself.1 as i64 }).unwrap();
  l.func_wrap("env", "alkane_caller_block", |c: Caller<'_, Frame>| -> i64 { c.data().caller.0 as i64 }).unwrap();
  l.func_wrap("env", "alkane_caller_tx", |c: Caller<'_, Frame>| -> i64 { c.data().caller.1 as i64 }).unwrap();
  l.func_wrap("env", "alkane_sender", |mut c: Caller<'_, Frame>, op: i32| -> HostResult<i32> {
    charge(&mut c, 1000)?;
    let Some(s) = c.data().sender else { return Ok(-1) };
    if c.data().depth > 0 {
      return Ok(-1);
    }
    let Some(m) = mem(&c) else { return Ok(-1) };
    if !write_m(&mut c, &m, op, &s) {
      return Ok(-1);
    }
    Ok(20)
  })
  .unwrap();
  l.func_wrap("env", "incoming_count", |c: Caller<'_, Frame>| -> i32 { c.data().incoming.len() as i32 }).unwrap();
  l.func_wrap("env", "incoming_get", |mut c: Caller<'_, Frame>, i: i32, op: i32| -> HostResult<i32> {
    let i = i as u32 as usize;
    if i >= c.data().incoming.len() {
      return Ok(-1);
    }
    let ((b, t), a) = c.data().incoming[i];
    let mut buf = [0u8; 32];
    buf[..8].copy_from_slice(&b.to_le_bytes());
    buf[8..16].copy_from_slice(&(t as u64).to_le_bytes());
    buf[16..].copy_from_slice(&a.to_le_bytes());
    let Some(m) = mem(&c) else { return Ok(-1) };
    if !write_m(&mut c, &m, op, &buf) {
      return Ok(-1);
    }
    Ok(32)
  })
  .unwrap();
  // ---- crypto (§7.4)
  l.func_wrap("env", "sha256", |mut c: Caller<'_, Frame>, p: i32, n: i32, op: i32| -> HostResult<i32> {
    let n = n.max(0).min(65_536);
    charge(&mut c, 2000 + SHA256_FUEL_PER_BYTE * n as u64)?;
    let Some(m) = mem(&c) else { return Ok(-1) };
    let Some(b) = read_m(&c, &m, p, n) else { return Ok(-1) };
    let d: [u8; 32] = Sha256::digest(&b).into();
    if !write_m(&mut c, &m, op, &d) {
      return Ok(-1);
    }
    Ok(32)
  })
  .unwrap();
  l.func_wrap("env", "verify_schnorr", |mut c: Caller<'_, Frame>, mp: i32, kp: i32, sp: i32| -> HostResult<i32> {
    charge(&mut c, 25_000)?;
    let Some(m) = mem(&c) else { return Ok(0) };
    let (Some(msg), Some(k), Some(s)) = (read_m(&c, &m, mp, 32), read_m(&c, &m, kp, 32), read_m(&c, &m, sp, 64)) else { return Ok(0) };
    Ok(super::sig::verify_schnorr(&msg, &k, &s) as i32)
  })
  .unwrap();
  // ---- host ledger (§7.5, §8)
  l.func_wrap("env", "ledger_get", |mut c: Caller<'_, Frame>, tb: i64, tt: i64, ap: i32, al: i32, op: i32| -> HostResult<i32> {
    charge(&mut c, 3000)?;
    let Some(tok) = valid_id(tb, tt) else { return Ok(-1) };
    if !(1..=32).contains(&al) {
      return Ok(-1);
    }
    let Some(m) = mem(&c) else { return Ok(-1) };
    let Some(acct) = read_m(&c, &m, ap, al) else { return Ok(-1) };
    let bal = c.data().shared.borrow().ledger_get(&ledger_key(tok, &acct));
    if !write_m(&mut c, &m, op, &bal.to_le_bytes()) {
      return Ok(-1);
    }
    Ok(16)
  })
  .unwrap();
  l.func_wrap("env", "ledger_mint", |mut c: Caller<'_, Frame>, tb: i64, tt: i64, ap: i32, al: i32, lo: i64, hi: i64| -> HostResult<i32> {
    charge(&mut c, 3000)?;
    let Some(tok) = valid_id(tb, tt) else { return Ok(0) };
    if !(1..=32).contains(&al) {
      return Ok(0);
    }
    let amt = amount(lo, hi);
    if tok != c.data().myself || amt == 0 {
      return Ok(0);
    }
    let Some(m) = mem(&c) else { return Ok(0) };
    let Some(acct) = read_m(&c, &m, ap, al) else { return Ok(0) };
    let k = ledger_key(tok, &acct);
    let sh = c.data().shared.clone();
    let mut s = sh.borrow_mut();
    let bal = s.ledger_get(&k).saturating_add(amt);
    s.ledger_set(k, bal);
    Ok(1)
  })
  .unwrap();
  l.func_wrap(
    "env",
    "ledger_transfer",
    |mut c: Caller<'_, Frame>, tb: i64, tt: i64, fp: i32, fl: i32, tp: i32, tl: i32, lo: i64, hi: i64| -> HostResult<i32> {
      charge(&mut c, 3000)?;
      let Some(tok) = valid_id(tb, tt) else { return Ok(0) };
      if !(1..=32).contains(&fl) || !(1..=32).contains(&tl) {
        return Ok(0);
      }
      let amt = amount(lo, hi);
      let me = c.data().myself;
      if tok != me || amt == 0 {
        return Ok(0);
      }
      let Some(m) = mem(&c) else { return Ok(0) };
      let (Some(from), Some(to)) = (read_m(&c, &m, fp, fl), read_m(&c, &m, tp, tl)) else { return Ok(0) };
      if from.len() == 12 && from[..] != id_key(me)[..] {
        return Ok(0);
      }
      let (fk, tk) = (ledger_key(tok, &from), ledger_key(tok, &to));
      let sh = c.data().shared.clone();
      let mut s = sh.borrow_mut();
      let fb = s.ledger_get(&fk);
      if fb < amt {
        return Ok(0);
      }
      if fk != tk {
        let tb2 = s.ledger_get(&tk);
        s.ledger_set(fk, fb - amt);
        s.ledger_set(tk, tb2.saturating_add(amt));
      }
      Ok(1)
    },
  )
  .unwrap();
  // ---- output parcels (§16)
  l.func_wrap("env", "parcel_mint", |mut c: Caller<'_, Frame>, vout: i32, lo: i64, hi: i64| -> HostResult<i32> {
    charge(&mut c, 3000)?;
    let amt = amount(lo, hi);
    if c.data().depth > 0 || vout < 0 || amt == 0 {
      return Ok(0);
    }
    let me = c.data().myself;
    c.data().shared.borrow_mut().push_outgoing(me, vout as u32, amt);
    Ok(1)
  })
  .unwrap();
  l.func_wrap("env", "parcel_withdraw", |mut c: Caller<'_, Frame>, vout: i32, lo: i64, hi: i64| -> HostResult<i32> {
    charge(&mut c, 3000)?;
    let me = c.data().myself;
    Ok(parcel_out(&mut c, me, vout, amount(lo, hi)))
  })
  .unwrap();
  l.func_wrap("env", "parcel_send", |mut c: Caller<'_, Frame>, tb: i64, tt: i64, vout: i32, lo: i64, hi: i64| -> HostResult<i32> {
    charge(&mut c, 3000)?;
    let Some(tok) = valid_id(tb, tt) else { return Ok(0) };
    Ok(parcel_out(&mut c, tok, vout, amount(lo, hi)))
  })
  .unwrap();
  // ---- nested calls (§7.6)
  l.func_wrap(
    "env",
    "staticcall",
    |mut c: Caller<'_, Frame>, tb: i64, tt: i64, cp: i32, cl: i32, op: i32, om: i32, fuel: i64| -> HostResult<i32> {
      nested(&mut c, true, tb, tt, cp, cl, op, om, fuel)
    },
  )
  .unwrap();
  l.func_wrap(
    "env",
    "call",
    |mut c: Caller<'_, Frame>, tb: i64, tt: i64, cp: i32, cl: i32, op: i32, om: i32, fuel: i64| -> HostResult<i32> {
      nested(&mut c, false, tb, tt, cp, cl, op, om, fuel)
    },
  )
  .unwrap();
  l
}

/// Debits this contract's own 12-byte account of \`tok\` and puts the units on output \`vout\`.
fn parcel_out(c: &mut Caller<'_, Frame>, tok: Id, vout: i32, amt: u128) -> i32 {
  if c.data().depth > 0 || vout < 0 || amt == 0 {
    return 0;
  }
  let me = c.data().myself;
  let k = ledger_key(tok, &id_key(me));
  let sh = c.data().shared.clone();
  let mut s = sh.borrow_mut();
  let bal = s.ledger_get(&k);
  if bal < amt {
    return 0;
  }
  s.ledger_set(k, bal - amt);
  s.push_outgoing(tok, vout as u32, amt);
  1
}

/// §7.6 in its 0.5.1 order: depth (no charge), the base charge, the id, memory, the calldata, the
/// target's code, the grant (0: the child does not run), the child, the return-data copy.
#[allow(clippy::too_many_arguments)]
fn nested(c: &mut Caller<'_, Frame>, is_static: bool, tb: i64, tt: i64, cp: i32, cl: i32, op: i32, om: i32, fuel: i64) -> HostResult<i32> {
  if c.data().depth >= MAX_DEPTH {
    return Ok(-1);
  }
  charge(c, 10_000)?;
  let Some(target) = valid_id(tb, tt) else { return Ok(-1) };
  let Some(m) = mem(c) else { return Ok(-1) };
  let cl = (cl.max(0) as usize).min(MAX_RETURN) as i32;
  let Some(calldata) = read_m(c, &m, cp, cl) else { return Ok(-1) };
  let sh = c.data().shared.clone();
  let code = {
    let s = sh.borrow();
    s.view.code(target, s.height, s.top_tx)
  };
  let Some(code) = code else { return Ok(-1) };
  let remaining = c.get_fuel().unwrap_or(0);
  let granted = remaining.min(fuel.max(0) as u64);
  if granted == 0 {
    return Ok(-1);
  }
  let (mark, logs) = {
    let s = sh.borrow();
    (s.journal.len(), s.logs.len())
  };
  let frame = new_frame(sh.clone(), target, c.data().myself, c.data().depth + 1, 0, 0, None, Vec::new());
  let r = run_frame(&code, frame, granted, &calldata);
  let _ = c.set_fuel(remaining.saturating_sub(r.fuel_used));
  let undo = |sh: &Rc<RefCell<Shared>>| {
    let mut s = sh.borrow_mut();
    s.rollback(mark);
    s.logs.truncate(logs);
  };
  if !r.ok {
    undo(&sh);
    return Ok(-1);
  }
  let n = r.ret.len().min(om.max(0) as usize);
  if !write_m(c, &m, op, &r.ret[..n]) {
    undo(&sh);
    return Ok(-1);
  }
  if is_static {
    undo(&sh);
  } else {
    // the caller adopts the child's logs, up to its own 64 (§7.2)
    let room = MAX_LOGS.saturating_sub(c.data().n_logs);
    let mut s = sh.borrow_mut();
    let added = (s.logs.len() - logs).min(room);
    s.logs.truncate(logs + added);
    drop(s);
    c.data_mut().n_logs += added;
  }
  c.data_mut().ret = r.ret;
  Ok(n as i32)
}

#[allow(clippy::too_many_arguments)]
fn new_frame(shared: Rc<RefCell<Shared>>, myself: Id, caller: Id, depth: u32, tx: u32, value: u64, sender: Option<[u8; 20]>, incoming: Vec<(Id, u128)>) -> Frame {
  Frame { shared, limits: FrameLimits, myself, caller, depth, tx, value, sender, incoming, ret: Vec::new(), keys: HashSet::new(), n_logs: 0, fatal: None }
}

struct FrameOut {
  ok: bool,
  fuel_used: u64,
  ret: Vec<u8>,
  error: Option<String>,
}

/// One frame (§6.2, §6.3): the code fee, decoding and the locals cap, the 32 MiB cap, the initial
/// memory fee, then instantiation (start function included), the calldata at 0x1000 and the call.
fn run_frame(code: &[u8], frame: Frame, granted: u64, calldata: &[u8]) -> FrameOut {
  let out = |ok: bool, fuel_used: u64, ret: Vec<u8>, e: Option<String>| FrameOut { ok, fuel_used, ret, error: e };
  let fee = CODE_FUEL_PER_BYTE.saturating_mul(code.len() as u64);
  if fee > granted {
    return out(false, granted, Vec::new(), Some("out of fuel".into()));
  }
  let shared = frame.shared.clone();
  let loaded = shared.borrow_mut().load(code);
  let loaded = match loaded {
    Ok(l) => l,
    Err(e) => return out(false, fee, Vec::new(), Some(e)),
  };
  if loaded.init_pages > MAX_MEMORY_PAGES {
    return out(false, fee, Vec::new(), Some(format!("instantiate: initial memory of {} pages is over 512", loaded.init_pages)));
  }
  let mem_fee = MEMORY_FUEL_PER_PAGE * loaded.init_pages.saturating_sub(FREE_MEMORY_PAGES);
  if mem_fee > granted - fee {
    return out(false, granted, Vec::new(), Some("out of fuel".into()));
  }
  let engine = shared.borrow().engine.clone();
  let mut store = Store::new(&engine, frame);
  store.limiter(|f: &mut Frame| -> &mut dyn ResourceLimiter { &mut f.limits });
  let _ = store.set_fuel(granted - fee - mem_fee);
  let used = |s: &Store<Frame>| granted.saturating_sub(s.get_fuel().unwrap_or(0));
  let linker = link(&engine);
  let inst = match linker.instantiate_and_start(&mut store, &loaded.module) {
    Ok(i) => i,
    Err(e) => {
      let text = e.to_string();
      if text.contains("out of system memory") {
        panic!("dalkanes: the host cannot allocate a frame's initial memory (§6.3): {text}");
      }
      let msg = store.data().fatal.clone().unwrap_or_else(|| match e.as_trap_code() {
        Some(_) => trap_text(&e),
        None => format!("instantiate: {e}"),
      });
      return out(false, used(&store), Vec::new(), Some(msg));
    }
  };
  let Some(memory) = inst.get_memory(&store, "memory") else { return out(false, used(&store), Vec::new(), Some("no exported memory".into())) };
  let Ok(exec) = inst.get_typed_func::<(i32, i32), i32>(&store, "__dalk_execute") else {
    return out(false, used(&store), Vec::new(), Some("no __dalk_execute export".into()));
  };
  if memory.write(&mut store, CALLDATA_PTR as usize, calldata).is_err() {
    return out(false, used(&store), Vec::new(), Some("calldata does not fit in memory".into()));
  }
  match exec.call(&mut store, (CALLDATA_PTR as i32, calldata.len() as i32)) {
    Ok(0) if store.data().fatal.is_none() => {
      let ret = std::mem::take(&mut store.data_mut().ret);
      out(true, used(&store), ret, None)
    }
    Ok(code) if store.data().fatal.is_none() => {
      // a non-zero status keeps the return data it set (§6.3)
      let ret = std::mem::take(&mut store.data_mut().ret);
      out(false, used(&store), ret, Some(format!("status {code}")))
    }
    // a trap, a fatal host error included, leaves no return data (§6.3, §6.4); wasmi traps out of
    // fuel without taking what it cannot pay, so fuel_used can be a little below the grant
    Ok(_) | Err(_) if store.data().fatal.is_some() => out(false, used(&store), Vec::new(), store.data().fatal.clone()),
    Ok(_) => unreachable!(),
    Err(e) => out(false, used(&store), Vec::new(), Some(trap_text(&e))),
  }
}

fn trap_text(e: &wasmi::Error) -> String {
  if let Some(t) = e.as_trap_code() {
    if t == wasmi::TrapCode::OutOfFuel {
      return "out of fuel".into();
    }
    return format!("trap: {t}");
  }
  if e.to_string().to_ascii_lowercase().contains("fuel") {
    return "out of fuel".into();
  }
  format!("trap: {e}")
}

/// Runs one top-level call against \`view\`, with \`env.fuel\` as its grant (the block budget, §6.2, is
/// the caller's business). Each call gets a fresh engine.
pub fn execute(view: Rc<dyn StateView>, env: &CallEnv) -> CallResult {
  let shared = Rc::new(RefCell::new(Shared {
    view,
    engine: engine(),
    height: env.height,
    top_tx: env.tx,
    time: env.time,
    storage: HashMap::new(),
    ledger: HashMap::new(),
    journal: Vec::new(),
    logs: Vec::new(),
    outgoing: Vec::new(),
    write_bytes: 0,
    modules: HashMap::new(),
  }));
  // A deposit sits on the contract's sheet while the call runs (§16); it only stays if the call succeeds.
  {
    let mut s = shared.borrow_mut();
    let sheet = id_key(env.target);
    for (tok, amt) in &env.incoming {
      let k = ledger_key(*tok, &sheet);
      let b = s.ledger_get(&k).saturating_add(*amt);
      s.ledger_set(k, b);
    }
  }
  let code = env.code.clone().or_else(|| {
    let s = shared.borrow();
    s.view.code(env.target, env.height, env.tx)
  });
  let Some(code) = code else {
    return CallResult { error: Some("no code".into()), ..Default::default() };
  };
  let frame = new_frame(shared.clone(), env.target, env.caller, 0, env.tx, env.value, env.sender, env.incoming.clone());
  let granted = env.fuel.min(MAX_FUEL).max(1);
  let r = run_frame(&code, frame, granted, &env.calldata);
  let mut s = shared.borrow_mut();
  let mut out = CallResult { ok: r.ok, fuel_used: r.fuel_used, ret: r.ret, error: r.error, logs: std::mem::take(&mut s.logs), write_bytes: s.write_bytes, ..Default::default() };
  if r.ok {
    out.storage = std::mem::take(&mut s.storage);
    out.ledger = std::mem::take(&mut s.ledger);
    out.outgoing = std::mem::take(&mut s.outgoing);
  }
  out
}

/// The calldata for a list of inputs: each a 16-byte little-endian u128 (§5.3).
pub fn calldata(inputs: &[u128]) -> Vec<u8> {
  inputs.iter().flat_map(|v| v.to_le_bytes()).collect()
}

/// §6.2 block budget: the grant for a call that wants \`fuel\`, with \`r\` budget and \`p\` floor pool left.
pub fn block_grant(fuel: u64, r: u64, p: u64) -> u64 {
  let want = fuel.min(MAX_FUEL).max(1);
  want.min(r.max(MIN_MESSAGE_FUEL.min(p)))
}

/// §6.2: pays \`used\` from the budget first and the rest from the pool.
pub fn block_pay(used: u64, r: &mut u64, p: &mut u64) {
  let from_r = (*r).min(used);
  *r -= from_r;
  *p = p.saturating_sub(used - from_r);
}

#[cfg(test)]
mod tests {
  use super::*;

  #[derive(Default)]
  struct Mem {
    code: HashMap<Id, Rc<Vec<u8>>>,
    storage: HashMap<(Id, Vec<u8>), Vec<u8>>,
  }
  impl StateView for Mem {
    fn code(&self, id: Id, _h: u64, _t: u32) -> Option<Rc<Vec<u8>>> {
      self.code.get(&id).cloned()
    }
    fn storage(&self, id: Id, key: &[u8]) -> Option<Vec<u8>> {
      self.storage.get(&(id, key.to_vec())).cloned()
    }
    fn ledger(&self, _key: &[u8]) -> u128 {
      0
    }
  }
  fn pid(s: &str) -> Id {
    let (a, b) = s.split_once(':').unwrap();
    (a.parse().unwrap(), b.parse().unwrap())
  }
  const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/src/dalkanes/vectors/host-abi/");
  /// Some vector files have a header comment that wrapped onto code-looking lines.
  fn wat(f: &str) -> Vec<u8> {
    let s = std::fs::read_to_string(format!("{DIR}{f}")).unwrap();
    wat::parse_str(&s[s.find("(module").unwrap()..]).unwrap()
  }

  /// Every host-ABI vector of the spec repository (vectors/host-abi/cases.json).
  #[test]
  fn host_abi_vectors() {
    let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(format!("{DIR}cases.json")).unwrap()).unwrap();
        for c in v["cases"].as_array().unwrap() {
      let p = &c["params"];
      let myself = p["myself"].as_str().map(pid).unwrap_or((1, 0));
      let mut m = Mem::default();
      m.code.insert(myself, Rc::new(wat(c["module"].as_str().unwrap())));
      if let Some(cs) = c["contracts"].as_object() {
        for (k, f) in cs {
          m.code.insert(pid(k), Rc::new(wat(f.as_str().unwrap())));
        }
      }
      if p["state_storage"].is_object() {
        for i in 0u64..20000 {
          m.storage.insert((myself, i.to_le_bytes().to_vec()), (i as u32).to_le_bytes().to_vec());
        }
      }
      let env = CallEnv {
        height: p["height"].as_u64().unwrap(),
        tx: p["tx_index"].as_u64().unwrap() as u32,
        time: p["block_time"].as_u64().unwrap(),
        target: myself,
        fuel: p["fuel"].as_u64().unwrap(),
        calldata: hex::decode(p["calldata_hex"].as_str().unwrap()).unwrap(),
        value: p["attached_value"].as_u64().unwrap_or(0),
        sender: p["sender_hex"].as_str().map(|s| hex::decode(s).unwrap().try_into().unwrap()),
        incoming: p["incoming"]
          .as_array()
          .map(|a| a.iter().map(|x| ((x["token_block"].as_u64().unwrap(), x["token_tx"].as_u64().unwrap() as u32), x["amount"].as_str().unwrap().parse().unwrap())).collect())
          .unwrap_or_default(),
        caller: (0, 0),
        code: None,
      };
      let r = execute(Rc::new(m), &env);
      let e = &c["expect"];
      let name = c["name"].as_str().unwrap();
      assert_eq!(r.ok, e["ok"].as_bool().unwrap(), "{name}: {:?}", r.error);
      if let Some(h) = e["return_hex"].as_str() {
        assert_eq!(hex::encode(&r.ret), h, "{name}");
      }
      if let Some(f) = e["fuel_used"].as_u64() {
        assert_eq!(r.fuel_used, f, "{name}");
      }
      if let Some(f) = e["fuel_used_gt"].as_u64() {
        assert!(r.fuel_used > f, "{name}");
      }
      if let Some(w) = e["storage_writes"].as_object().or(e["contract_writes"].as_object()) {
        let mut got: Vec<String> = r.storage.iter().map(|((id, k), v)| format!("{}:{} {}={}", id.0, id.1, hex::encode(k), hex::encode(v))).collect();
        got.sort();
        let mut want: Vec<String> = w.iter().flat_map(|(id, kv)| kv.as_object().unwrap().iter().map(move |(k, v)| format!("{id} {k}={}", v.as_str().unwrap()))).collect();
        want.sort();
        assert_eq!(got, want, "{name}");
      }
    }
  }

  /// vectors/profile2.json \`execution\` (spec 0.5.1): every case runs as 1:0 at height 50 with no
  /// calldata; \`profile2\` is the 0.5.1 outcome.
  #[test]
  fn profile2_execution_vectors() {
    let v: serde_json::Value = serde_json::from_str(include_str!("vectors/profile2.json")).unwrap();
    for c in v["execution"].as_array().unwrap() {
      let name = c["name"].as_str().unwrap();
      let e = &c["profile2"];
      if e["not_run"].as_bool() == Some(true) {
        continue;
      }
      let code = wat::parse_str(c["wat"].as_str().unwrap()).unwrap();
      let mut m = Mem::default();
      m.code.insert((1, 0), Rc::new(code.clone()));
      if let Some(cs) = c["contracts"].as_object() {
        for (k, w) in cs {
          m.code.insert(pid(k), Rc::new(wat::parse_str(w.as_str().unwrap()).unwrap()));
        }
      }
      let env = CallEnv { height: 50, tx: 0, time: 0, target: (1, 0), fuel: c["fuel"].as_u64().unwrap(), calldata: Vec::new(), value: 0, sender: None, incoming: vec![], caller: (0, 0), code: None };
      let r = execute(Rc::new(m), &env);
      assert_eq!(r.ok, e["ok"].as_bool().unwrap(), "{name}: {:?}", r.error);
      if let Some(p) = e["error_prefix"].as_str() {
        assert!(r.error.as_deref().unwrap_or("").starts_with(p), "{name}: {:?} does not start with {p}", r.error);
      }
      if let Some(h) = e["return_hex"].as_str() {
        assert_eq!(hex::encode(&r.ret), h, "{name}");
      }
      if let Some(n) = e["return_len"].as_u64() {
        assert_eq!(r.ret.len() as u64, n, "{name}");
      }
      if let Some(n) = e["logs_len"].as_u64() {
        assert_eq!(r.logs.len() as u64, n, "{name}");
      }
      if let Some(f) = e["fuel_used"].as_u64() {
        assert_eq!(r.fuel_used, f, "{name}: {:?}", r.error);
      }
      if e["fuel_used_is_code_fee"].as_bool() == Some(true) {
        assert_eq!(r.fuel_used, CODE_FUEL_PER_BYTE * code.len() as u64, "{name}");
      }
    }
  }

  /// vectors/block-fuel.json and profile2.json \`block_fuel\` (spec 0.5.1 §6.2): grants, fuel used and
  /// refusals in one block, every call to the burner that loops until it runs out.
  #[test]
  fn block_fuel_vectors() {
    let burner = Rc::new(wat(c_burner()));
    let run = |budget: u64, pool: u64, wants: &[u64]| {
      let (mut r, mut p) = (budget, pool);
      let mut out = Vec::new();
      for &want in wants {
        let g = block_grant(want, r, p);
        if g == 0 {
          out.push((0u64, 0u64, false, Some("block fuel budget exhausted".to_string()), r));
          continue;
        }
        let mut m = Mem::default();
        m.code.insert((1, 0), burner.clone());
        let env = CallEnv { height: 1, tx: 0, time: 0, target: (1, 0), fuel: g, calldata: Vec::new(), value: 0, sender: None, incoming: vec![], caller: (0, 0), code: None };
        let res = execute(Rc::new(m), &env);
        block_pay(res.fuel_used, &mut r, &mut p);
        out.push((g, res.fuel_used, res.ok, None, r));
      }
      (out, r, p)
    };
    let nums = |v: &serde_json::Value| -> Vec<u64> { v.as_array().unwrap().iter().map(|x| x.as_str().map(|s| s.parse().unwrap()).or(x.as_u64()).unwrap()).collect() };
    let v: serde_json::Value = serde_json::from_str(include_str!("vectors/block-fuel.json")).unwrap();
    for c in v["cases"].as_array().unwrap() {
      let name = c["name"].as_str().unwrap();
      let budget: u64 = c["budget"].as_str().unwrap().parse().unwrap();
      let pool: u64 = c["floor_pool"].as_str().map(|s| s.parse().unwrap()).unwrap_or(FLOOR_POOL);
      let (out, r, p) = run(budget, pool, &nums(&c["requested_fuel"]));
      let e = &c["expect"];
      assert_eq!(out.iter().map(|o| o.0).collect::<Vec<_>>(), nums(&e["granted"]), "{name} granted");
      if e["fuel_used"].is_array() {
        assert_eq!(out.iter().map(|o| o.1).collect::<Vec<_>>(), nums(&e["fuel_used"]), "{name} fuel_used");
      }
      if let Some(oks) = e["ok"].as_array() {
        assert_eq!(out.iter().map(|o| o.2).collect::<Vec<_>>(), oks.iter().map(|x| x.as_bool().unwrap()).collect::<Vec<_>>(), "{name} ok");
      }
      if e["budget_left_after_each"].is_array() {
        assert_eq!(out.iter().map(|o| o.4).collect::<Vec<_>>(), nums(&e["budget_left_after_each"]), "{name} budget");
      }
      if let Some(errs) = e["errors_at"].as_object() {
        for (k, msg) in errs {
          assert_eq!(out[k.parse::<usize>().unwrap()].3.as_deref(), msg.as_str(), "{name} error {k}");
        }
      }
      if let Some(x) = e["budget_left"].as_str() {
        assert_eq!(r.to_string(), x, "{name}");
      }
      if let Some(x) = e["floor_pool_left"].as_str() {
        assert_eq!(p.to_string(), x, "{name}");
      }
    }
    let v: serde_json::Value = serde_json::from_str(include_str!("vectors/profile2.json")).unwrap();
    for c in v["block_fuel"].as_array().unwrap() {
      let name = c["name"].as_str().unwrap();
      let budget: u64 = c["budget"].as_u64().or(c["budget"].as_str().map(|s| s.parse().unwrap())).unwrap();
      let wants = nums(&c["requested_fuel"]);
      let (mut r, mut p) = (budget, FLOOR_POOL);
      let mut got = Vec::new();
      for w in wants {
        let g = block_grant(w, r, p);
        got.push(g);
        // the profile2 grants assume each call uses its whole grant
        block_pay(g, &mut r, &mut p);
      }
      assert_eq!(got, nums(&c["profile2"]["granted"]), "{name}");
    }
  }

  fn c_burner() -> &'static str {
    "burner.wat"
  }

  /// The pinned configuration refuses floats, memory64 and a second memory at decode (§6.2).
  #[test]
  fn config_refuses_disabled_proposals() {
    let e = engine();
    for w in [
      r#"(module (func (result f32) (f32.const 1)))"#,
      r#"(module (memory i64 1))"#,
      r#"(module (memory 1) (memory 1))"#,
    ] {
      assert!(Module::new(&e, &wat::parse_str(w).unwrap()[..]).is_err(), "{w}");
    }
  }

  /// The live Howl claim at block 6,474,090: canonical Howl code, verified sender, 0.16 DOGE burned.
  #[test]
  fn live_howl_claim() {
    let body = hex::decode(include_str!("vectors/howl-deploy.hex").trim()).unwrap();
    let code = super::super::wire::deploy_code("application/wasm", &body).unwrap();
    let raw = hex::decode(include_str!("vectors/howl-call-tx.hex").trim()).unwrap();
    let sender = super::super::sig::sender(&raw);
    assert_eq!(sender.map(hex::encode).as_deref(), Some("9dabb48cc18082a37ff23d46f891f5f9256d8d12"));
    let mut m = Mem::default();
    m.code.insert((6474082, 35), Rc::new(code));
    let env = CallEnv { height: 6474090, tx: 15, time: 1795725477, target: (6474082, 35), fuel: 200_000, calldata: calldata(&[77, 1]), value: 16_000_000, sender, incoming: vec![], caller: (0, 0), code: None };
    let r = execute(Rc::new(m), &env);
    assert!(r.ok, "{:?}", r.error);
    assert_eq!(r.outgoing, vec![((6474082, 35), 1, 16)]);
    // without a sender the claim fails with status 3 (0.4 recorded 7,238 fuel; 0.5.1 adds the code fee)
    let env = CallEnv { sender: None, ..env };
    let mut m = Mem::default();
    m.code.insert((6474082, 35), Rc::new(super::super::wire::deploy_code("application/wasm", &body).unwrap()));
    let r = execute(Rc::new(m), &env);
    assert_eq!((r.ok, r.error.as_deref()), (false, Some("status 3")));
    assert!(r.fuel_used > 7238);
  }
}
