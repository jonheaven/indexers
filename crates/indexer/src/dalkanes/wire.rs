//! Dalkanes wire format: `0xD1` OP_RETURN messages (spec §5, §16) and deploy bodies (§4).

use super::vm::Id;

pub const MAGIC: u8 = 0xD1;
/// Edict output meaning "deposit into the call" (§16).
pub const DEPOSIT_VOUT: u32 = u32::MAX - 1;
pub const NO_POINTER: u32 = u32::MAX;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cellpack {
  pub target: Id,
  pub fuel: u64,
  pub inputs: Vec<u128>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Edict {
  pub token: Id,
  pub amount: u128,
  pub output: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
  /// Version 0x01: a contract call.
  Call(Cellpack),
  /// Version 0x02: parcel edicts, with an optional call.
  Parcel { pointer: u32, edicts: Vec<Edict>, call: Option<Cellpack> },
}

/// What a transaction's outputs say (§5.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TxMessage {
  /// No `0xD1` output.
  None,
  /// Exactly one, and it decodes.
  One { vout: u32, message: Message },
  /// One that does not decode, or more than one: no call, input parcels burn.
  Ambiguous,
}

/// Data pushes after OP_RETURN. `Err(true)` when a push runs past the end, with the pushes read so
/// far (the first one may be partial, which still marks a `0xD1` output).
fn pushes(script: &[u8]) -> (Vec<Vec<u8>>, bool, Option<Vec<u8>>) {
  let mut out = Vec::new();
  let mut i = 1;
  while i < script.len() {
    let op = script[i];
    let (len, hdr) = match op {
      0x00..=0x4b => (op as usize, 1),
      0x4c => match script.get(i + 1) {
        Some(&n) => (n as usize, 2),
        None => return (out, true, Some(Vec::new())),
      },
      0x4d => match script.get(i + 1..i + 3) {
        Some(b) => (u16::from_le_bytes([b[0], b[1]]) as usize, 3),
        None => return (out, true, Some(Vec::new())),
      },
      _ => break,
    };
    let start = i + hdr;
    if start + len > script.len() {
      let partial = script.get(start..).unwrap_or(&[]).to_vec();
      return (out, true, Some(partial));
    }
    out.push(script[start..start + len].to_vec());
    i = start + len;
  }
  (out, false, None)
}

/// Whether this output is a `0xD1` output (§5.1, spec 0.5.1): `OP_RETURN` whose first push, read with
/// its declared length, is exactly `D1`, or is 2 or more bytes long and the bytes of it that are present
/// begin `D1 01` or `D1 02`. A memo that merely starts with `D1` is not one.
pub fn is_d1_output(script: &[u8]) -> bool {
  if script.first() != Some(&0x6a) {
    return false;
  }
  let Some(&op) = script.get(1) else { return false };
  let (decl, hdr) = match op {
    0x00..=0x4b => (op as usize, 1),
    0x4c => match script.get(2) {
      Some(&n) => (n as usize, 2),
      None => return false,
    },
    0x4d => match script.get(2..4) {
      Some(b) => (u16::from_le_bytes([b[0], b[1]]) as usize, 3),
      None => return false,
    },
    _ => return false,
  };
  let start = 1 + hdr;
  let present = script.get(start..(start + decl).min(script.len())).unwrap_or(&[]);
  match decl {
    0 => false,
    1 => present == [MAGIC],
    _ => present.len() >= 2 && present[0] == MAGIC && matches!(present[1], 0x01 | 0x02),
  }
}

/// Version byte and the bytes after it (§5.1 forms A–C for calls, §16.1 forms A′ and C′ for parcels).
/// A call in form A is exactly one push and in form C exactly two; form B allows more pushes after
/// the cellpack. A parcel message allows trailing pushes after A′ or C′, but its version byte must
/// begin the push that carries the rest (`D1`, `02`, `rest` as three pushes does not decode).
fn version_and_body(script: &[u8]) -> Option<(u8, Vec<u8>)> {
  let (ps, truncated, _) = pushes(script);
  if truncated {
    return None;
  }
  let p0 = ps.first()?;
  if p0.first() != Some(&MAGIC) {
    return None;
  }
  if p0.len() > 1 {
    // form A / A′: D1 ver ‖ body
    let ver = p0[1];
    if ver == 0x01 && ps.len() != 1 {
      return None;
    }
    return Some((ver, p0[2..].to_vec()));
  }
  let p1 = ps.get(1)?;
  if p1.len() == 1 {
    // form B: D1, 01, cellpack (calls only)
    if p1[0] != 0x01 {
      return None;
    }
    return Some((0x01, ps.get(2)?.clone()));
  }
  // form C / C′: D1, ver ‖ body
  let ver = *p1.first()?;
  if ver == 0x01 && ps.len() != 2 {
    return None;
  }
  Some((ver, p1[1..].to_vec()))
}

struct Reader<'a> {
  b: &'a [u8],
  i: usize,
}

impl Reader<'_> {
  /// An unsigned LEB128 of at most 128 bits (§5.2).
  fn varint(&mut self) -> Option<u128> {
    let mut v: u128 = 0;
    for n in 0..19 {
      let byte = *self.b.get(self.i)?;
      self.i += 1;
      if n == 18 && (byte & 0x80 != 0 || byte & 0x7f > 0x03) {
        return None;
      }
      v |= ((byte & 0x7f) as u128) << (7 * n);
      if byte & 0x80 == 0 {
        return Some(v);
      }
    }
    None
  }
  fn u64(&mut self) -> Option<u64> {
    u64::try_from(self.varint()?).ok()
  }
  fn u32(&mut self) -> Option<u32> {
    u32::try_from(self.varint()?).ok()
  }
}

fn cellpack(r: &mut Reader) -> Option<Cellpack> {
  let block = r.u64()?;
  let tx = r.u32()?;
  let fuel = r.varint()?.min(u64::MAX as u128) as u64;
  let n = r.varint()?;
  if n > 256 {
    return None;
  }
  let mut inputs = Vec::with_capacity(n as usize);
  for _ in 0..n {
    inputs.push(r.varint()?);
  }
  Some(Cellpack { target: (block, tx), fuel, inputs })
}

pub fn decode_cellpack(b: &[u8]) -> Option<Cellpack> {
  cellpack(&mut Reader { b, i: 0 })
}

/// Decodes one `0xD1` output into a message, or `None` if it does not decode.
pub fn decode_message(script: &[u8]) -> Option<Message> {
  let (ver, body) = version_and_body(script)?;
  let mut r = Reader { b: &body, i: 0 };
  match ver {
    0x01 => Some(Message::Call(cellpack(&mut r)?)),
    0x02 => {
      let pointer = r.u32()?;
      let n = r.varint()?;
      if n > 16 {
        return None;
      }
      let mut edicts = Vec::new();
      for _ in 0..n {
        let block = r.u64()?;
        let tx = r.u32()?;
        let amount = r.varint()?;
        let output = r.u32()?;
        edicts.push(Edict { token: (block, tx), amount, output });
      }
      let call = match r.varint()? {
        0 => None,
        1 => Some(cellpack(&mut r)?),
        _ => return None,
      };
      Some(Message::Parcel { pointer, edicts, call })
    }
    _ => None,
  }
}

/// Reads a transaction's message from its output scripts (§5.1).
pub fn tx_message(outputs: &[&[u8]]) -> TxMessage {
  let d1: Vec<usize> = outputs.iter().enumerate().filter(|(_, s)| is_d1_output(s)).map(|(i, _)| i).collect();
  match d1.len() {
    0 => TxMessage::None,
    1 => match decode_message(outputs[d1[0]]) {
      Some(message) => TxMessage::One { vout: d1[0] as u32, message },
      None => TxMessage::Ambiguous,
    },
    _ => TxMessage::Ambiguous,
  }
}

// ---- deploys (§4)

const ALK: &[u8] = b"\0ALK";
const ASM: &[u8] = b"\0asm";
const GZ: &[u8] = &[0x1f, 0x8b];

/// Whether a completed reveal is a deploy candidate (§4.1, spec 0.5.1): the content type contains
/// `wasm` or `alkane`, or the body *begins with* `\0ALK` or `\0asm`. A body that only contains them
/// later on is not a candidate.
pub fn is_candidate(content_type: &str, body: &[u8]) -> bool {
  let ct = content_type.to_ascii_lowercase();
  ct.contains("wasm") || ct.contains("alkane") || body.starts_with(ALK) || body.starts_with(ASM)
}

/// Decodes a deploy body into code (§4.2, spec 0.5.1), or `None` if it is not a deploy. No scan for a
/// later offset; gzip is exactly one member, read by the strict reader of §4.2.1.
pub fn deploy_code(content_type: &str, body: &[u8]) -> Option<Vec<u8>> {
  if !is_candidate(content_type, body) {
    return None;
  }
  if !(body.starts_with(ALK) || body.starts_with(ASM) || body.starts_with(GZ)) {
    return None;
  }
  let payload = if body.starts_with(ALK) && body.len() >= 5 {
    if body[4] != 0x01 {
      return None;
    }
    &body[5..]
  } else {
    body
  };
  let code = if content_type.to_ascii_lowercase().contains("gzip") || payload.starts_with(GZ) {
    super::inflate::gunzip(payload)?
  } else {
    payload.to_vec()
  };
  if code.len() < 4 || code.len() > MAX_INFLATE || !code.starts_with(ASM) {
    return None;
  }
  Some(code)
}

const MAX_INFLATE: usize = super::vm::MAX_CODE;

// ---- deploy reveals (§4.1, spec 0.5.1)

/// A `scriptSig` as pushes, with ord-dogecoin's length quirks (§4.1). `None`: unreadable.
pub fn reveal_pushes(s: &[u8]) -> Option<Vec<Vec<u8>>> {
  let mut out = Vec::new();
  let mut i = 0usize;
  while i < s.len() {
    let op = s[i];
    let (len, hdr) = match op {
      0x00..=0x4b => (op as usize, 1),
      0x4c => (*s.get(i + 1)? as usize, 2),
      0x4d => (*s.get(i + 1)? as usize * 256 + 0x4d, 3),
      0x4e => {
        let b = s.get(i + 1..i + 5)?;
        ((b[2] as usize) << 24 | (b[1] as usize) << 16 | (b[0] as usize) << 8 | 0x4e, 5)
      }
      0x51..=0x60 => {
        out.push(vec![op - 0x50]);
        i += 1;
        continue;
      }
      _ => return None,
    };
    if s.len() < i + hdr {
      return None;
    }
    let end = (i + hdr).checked_add(len)?;
    out.push(s.get(i + hdr..end)?.to_vec());
    i = end;
  }
  Some(out)
}

/// A push read as a little-endian unsigned number (§4.1): empty is 0, over 8 bytes is not a number.
pub fn push_number(p: &[u8]) -> Option<u64> {
  if p.len() > 8 {
    return None;
  }
  let mut b = [0u8; 8];
  b[..p.len()].copy_from_slice(p);
  Some(u64::from_le_bytes(b))
}

/// A reveal chain waiting for its next script: the countdown, the content type and the body so far.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Pending {
  pub n: u64,
  pub content_type: Vec<u8>,
  pub body: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reveal {
  Nothing,
  Partial(Pending),
  /// Content type (empty when not UTF-8) and body.
  Complete(String, Vec<u8>),
}

fn reveal_run(mut p: Pending, pushes: &[Vec<u8>], mut i: usize) -> Reveal {
  while p.n > 0 && i + 2 <= pushes.len() {
    if push_number(&pushes[i]) == Some(p.n - 1) {
      p.body.extend_from_slice(&pushes[i + 1]);
      p.n -= 1;
      i += 2;
    } else {
      break;
    }
  }
  if p.n == 0 {
    Reveal::Complete(String::from_utf8(p.content_type).unwrap_or_default(), p.body)
  } else {
    Reveal::Partial(p)
  }
}

/// Reads a `scriptSig` alone (§4.1 grammar, step 1–2).
pub fn reveal_open(script: &[u8]) -> Reveal {
  let Some(ps) = reveal_pushes(script) else { return Reveal::Nothing };
  if ps.len() < 3 || ps[0] != b"ord" {
    return Reveal::Nothing;
  }
  let n = match push_number(&ps[1]) {
    Some(n) if n > 0 => n,
    _ => return Reveal::Nothing,
  };
  reveal_run(Pending { n, content_type: ps[2].clone(), body: Vec::new() }, &ps, 3)
}

/// Continues a pending chain with the next script (§4.1 grammar, step 2.4).
pub fn reveal_continue(p: &Pending, script: &[u8]) -> Reveal {
  let Some(ps) = reveal_pushes(script) else { return Reveal::Nothing };
  if ps.len() < 2 || push_number(&ps[0]) != Some(p.n - 1) {
    return Reveal::Nothing;
  }
  reveal_run(p.clone(), &ps, 0)
}

#[cfg(test)]
mod tests {
  use super::*;

  /// vectors/deploy-reveal.json (spec 0.5.1 §4.1): the push reader, the grammar and the candidate test.
  #[test]
  fn deploy_reveal_vectors() {
    let v: serde_json::Value = serde_json::from_str(include_str!("vectors/deploy-reveal.json")).unwrap();
    for c in v["cases"].as_array().unwrap() {
      let name = c["name"].as_str().unwrap();
      let mut state = Reveal::Nothing;
      for (k, s) in c["script_sigs"].as_array().unwrap().iter().enumerate() {
        let s = hex::decode(s.as_str().unwrap()).unwrap();
        state = match (&state, k) {
          (_, 0) => reveal_open(&s),
          (Reveal::Partial(p), _) => reveal_continue(p, &s),
          _ => Reveal::Nothing,
        };
      }
      let outcome = match &state {
        Reveal::Nothing => "none",
        Reveal::Partial(_) => "partial",
        Reveal::Complete(..) => "complete",
      };
      assert_eq!(outcome, c["outcome"].as_str().unwrap(), "{name}");
      if let Reveal::Complete(ct, body) = &state {
        assert_eq!(hex::encode(ct.as_bytes()), c["content_type_hex"].as_str().unwrap(), "{name}");
        assert_eq!(hex::encode(body), c["body_hex"].as_str().unwrap(), "{name}");
        assert_eq!(deploy_code(ct, body).is_some(), c["deploys"].as_bool().unwrap(), "{name}");
      }
    }
  }

  #[test]
  fn parser_vectors() {
    let v: serde_json::Value = serde_json::from_str(include_str!("vectors/parser.json")).unwrap();
    for c in v["cases"].as_array().unwrap() {
      let s = hex::decode(c["script_hex"].as_str().unwrap()).unwrap();
      let m = decode_message(&s);
      let valid = c["valid"].as_bool().unwrap();
      assert_eq!(matches!(m, Some(Message::Call(_))), valid, "{}", c["name"]);
      if let Some(Message::Call(cp)) = m {
        assert_eq!(format!("{}:{}", cp.target.0, cp.target.1), c["target"].as_str().unwrap());
        assert_eq!(cp.fuel.to_string(), c["fuel"].as_str().unwrap());
      }
    }
  }

  #[test]
  fn wire_vectors() {
    let v: serde_json::Value = serde_json::from_str(include_str!("vectors/wire.json")).unwrap();
    for c in v["cellpacks"].as_array().unwrap() {
      let s = hex::decode(c["script_hex"].as_str().unwrap()).unwrap();
      let Some(Message::Call(cp)) = decode_message(&s) else { panic!("{}", c["name"]) };
      let want = &c["cellpack"];
      assert_eq!(cp.target.0.to_string(), want["target_block"].as_str().unwrap());
      assert_eq!(cp.fuel.to_string(), want["fuel"].as_str().unwrap());
      let cd = crate::dalkanes::vm::calldata(&cp.inputs);
      assert_eq!(hex::encode(cd), c["calldata_hex"].as_str().unwrap());
    }
  }

  #[test]
  fn live_howl_call() {
    let s = hex::decode("6a0dd101e2928b0323c09a0c024d01").unwrap();
    let Some(Message::Call(cp)) = decode_message(&s) else { panic!() };
    assert_eq!(cp.target, (6474082, 35));
    assert_eq!(cp.fuel, 200_000);
    assert_eq!(cp.inputs, vec![77, 1]);
  }

  /// vectors/parcel.json `messages` (spec §5.1, §16.1): how a transaction's outputs classify.
  #[test]
  fn message_classification_vectors() {
    let v: serde_json::Value = serde_json::from_str(include_str!("vectors/parcel.json")).unwrap();
    for c in v["messages"].as_array().unwrap() {
      let scripts: Vec<Vec<u8>> = c["outputs"].as_array().unwrap().iter().map(|s| hex::decode(s.as_str().unwrap()).unwrap()).collect();
      let refs: Vec<&[u8]> = scripts.iter().map(|s| s.as_slice()).collect();
      let kind = match tx_message(&refs) {
        TxMessage::None => "none",
        TxMessage::Ambiguous => "ambiguous",
        TxMessage::One { message: Message::Call(_), .. } => "call",
        TxMessage::One { message: Message::Parcel { .. }, .. } => "parcel",
      };
      assert_eq!(kind, c["kind"].as_str().unwrap(), "{}", c["name"]);
    }
  }

  /// vectors/parcel.json `scripts`: canonical version 0x02 encodings decode to their message.
  #[test]
  fn parcel_script_vectors() {
    let v: serde_json::Value = serde_json::from_str(include_str!("vectors/parcel.json")).unwrap();
    for c in v["scripts"].as_array().unwrap() {
      let s = hex::decode(c["script_hex"].as_str().unwrap()).unwrap();
      let Some(Message::Parcel { pointer, edicts, call }) = decode_message(&s) else { panic!("{}", c["name"]) };
      let m = &c["message"];
      assert_eq!(Some(pointer as u64), m["pointer"].as_u64().or(Some(NO_POINTER as u64)), "{}", c["name"]);
      assert_eq!(edicts.len(), m["edicts"].as_array().unwrap().len());
      for (e, w) in edicts.iter().zip(m["edicts"].as_array().unwrap()) {
        assert_eq!(format!("{}:{}", e.token.0, e.token.1), w["id"].as_str().unwrap());
        assert_eq!(e.amount.to_string(), w["amount"].as_str().unwrap());
        assert_eq!(e.output as u64, w["output"].as_u64().unwrap());
      }
      assert_eq!(call.is_some(), !m["call"].is_null(), "{}", c["name"]);
      if let Some(cp) = call {
        assert_eq!(cp.target.0.to_string(), m["call"]["targetBlock"].as_str().unwrap());
        assert_eq!(cp.inputs.iter().map(|x| x.to_string()).collect::<Vec<_>>(), m["call"]["inputs"].as_array().unwrap().iter().map(|x| x.as_str().unwrap().to_string()).collect::<Vec<_>>());
      }
    }
  }
}

