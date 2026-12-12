//! The verified sender of a call (spec §6.5) and BIP-340 checks for `verify_schnorr` (§7.4).

use ripemd::Ripemd160;
use secp256k1::{ecdsa, schnorr, Message, PublicKey, Secp256k1, XOnlyPublicKey};
use sha2::{Digest, Sha256};

pub struct TxIn {
  pub prev: [u8; 36],
  pub script_sig: Vec<u8>,
  pub sequence: u32,
}

pub struct RawTx {
  pub version: i32,
  pub inputs: Vec<TxIn>,
  /// Serialized outputs (value ‖ script), exactly as in the transaction.
  pub outputs_raw: Vec<u8>,
  pub n_outputs: u64,
  pub lock_time: u32,
}

fn varint(b: &[u8], i: &mut usize) -> Option<u64> {
  let f = *b.get(*i)?;
  *i += 1;
  let n = match f {
    0xfd => 2,
    0xfe => 4,
    0xff => 8,
    _ => return Some(f as u64),
  };
  let s = b.get(*i..*i + n)?;
  *i += n;
  let mut v = [0u8; 8];
  v[..n].copy_from_slice(s);
  Some(u64::from_le_bytes(v))
}

pub(crate) fn put_varint(out: &mut Vec<u8>, n: u64) {
  match n {
    0..=0xfc => out.push(n as u8),
    0xfd..=0xffff => {
      out.push(0xfd);
      out.extend_from_slice(&(n as u16).to_le_bytes());
    }
    0x10000..=0xffff_ffff => {
      out.push(0xfe);
      out.extend_from_slice(&(n as u32).to_le_bytes());
    }
    _ => {
      out.push(0xff);
      out.extend_from_slice(&n.to_le_bytes());
    }
  }
}

pub fn parse_tx(b: &[u8]) -> Option<RawTx> {
  let mut i = 0;
  let version = i32::from_le_bytes(b.get(0..4)?.try_into().ok()?);
  i += 4;
  let nin = varint(b, &mut i)?;
  let mut inputs = Vec::new();
  for _ in 0..nin {
    let prev: [u8; 36] = b.get(i..i + 36)?.try_into().ok()?;
    i += 36;
    let l = varint(b, &mut i)? as usize;
    let script_sig = b.get(i..i + l)?.to_vec();
    i += l;
    let sequence = u32::from_le_bytes(b.get(i..i + 4)?.try_into().ok()?);
    i += 4;
    inputs.push(TxIn { prev, script_sig, sequence });
  }
  let n_outputs = varint(b, &mut i)?;
  let start = i;
  for _ in 0..n_outputs {
    i += 8;
    let l = varint(b, &mut i)? as usize;
    i += l;
  }
  let outputs_raw = b.get(start..i)?.to_vec();
  let lock_time = u32::from_le_bytes(b.get(i..i + 4)?.try_into().ok()?);
  Some(RawTx { version, inputs, outputs_raw, n_outputs, lock_time })
}

/// Legacy signature hash for input 0 with `script_code` (the sender only uses SIGHASH_ALL, 0x01).
pub(crate) fn sighash_all_input0(tx: &RawTx, script_code: &[u8], hash_type: u32) -> [u8; 32] {
  let anyone = hash_type & 0x80 != 0;
  let mut s = Vec::with_capacity(256);
  s.extend_from_slice(&tx.version.to_le_bytes());
  let ins: Vec<&TxIn> = if anyone { tx.inputs.iter().take(1).collect() } else { tx.inputs.iter().collect() };
  put_varint(&mut s, ins.len() as u64);
  for (n, inp) in ins.iter().enumerate() {
    s.extend_from_slice(&inp.prev);
    if n == 0 {
      put_varint(&mut s, script_code.len() as u64);
      s.extend_from_slice(script_code);
    } else {
      s.push(0);
    }
    s.extend_from_slice(&inp.sequence.to_le_bytes());
  }
  put_varint(&mut s, tx.n_outputs);
  s.extend_from_slice(&tx.outputs_raw);
  s.extend_from_slice(&tx.lock_time.to_le_bytes());
  s.extend_from_slice(&hash_type.to_le_bytes());
  let h1 = Sha256::digest(&s);
  Sha256::digest(h1).into()
}

/// §6.5 rule 2 (spec 0.5.1): exactly two direct pushes (`0x01`–`0x4b`), `<sig> <pubkey>`, and nothing else.
fn two_pushes(script: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
  let l1 = *script.first()? as usize;
  if !(0x01..=0x4b).contains(&l1) {
    return None;
  }
  let sig = script.get(1..1 + l1)?;
  let l2 = *script.get(1 + l1)? as usize;
  if !(0x01..=0x4b).contains(&l2) {
    return None;
  }
  let key = script.get(2 + l1..2 + l1 + l2)?;
  if 2 + l1 + l2 != script.len() {
    return None;
  }
  Some((sig.to_vec(), key.to_vec()))
}

/// Dogecoin Core's `IsValidSignatureEncoding` (BIP 66) on a signature without its hash-type byte.
fn strict_der(sig: &[u8]) -> Option<(&[u8], &[u8])> {
  let len = sig.len();
  if !(8..=72).contains(&len) || sig[0] != 0x30 || sig[1] as usize != len - 2 || sig[2] != 0x02 {
    return None;
  }
  let len_r = sig[3] as usize;
  if len_r == 0 || 5 + len_r >= len {
    return None;
  }
  let len_s = sig[5 + len_r] as usize;
  if len_s == 0 || len_r + len_s + 6 != len || sig[4 + len_r] != 0x02 {
    return None;
  }
  let r = &sig[4..4 + len_r];
  let s = &sig[6 + len_r..];
  for v in [r, s] {
    if v[0] & 0x80 != 0 || (v.len() > 1 && v[0] == 0 && v[1] & 0x80 == 0) {
      return None;
    }
  }
  Some((r, s))
}

/// A DER integer as 32 big-endian bytes, if it fits.
fn be32(v: &[u8]) -> Option<[u8; 32]> {
  let v = match v.iter().position(|&b| b != 0) {
    Some(i) => &v[i..],
    None => &[][..],
  };
  if v.len() > 32 {
    return None;
  }
  let mut out = [0u8; 32];
  out[32 - v.len()..].copy_from_slice(v);
  Some(out)
}

const ORDER_N: [u8; 32] = hex_literal(*b"fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141");
const HALF_N: [u8; 32] = hex_literal(*b"7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0");

const fn hex_literal(h: [u8; 64]) -> [u8; 32] {
  const fn nib(c: u8) -> u8 {
    if c >= b'a' { c - b'a' + 10 } else { c - b'0' }
  }
  let mut out = [0u8; 32];
  let mut i = 0;
  while i < 32 {
    out[i] = nib(h[2 * i]) << 4 | nib(h[2 * i + 1]);
    i += 1;
  }
  out
}

pub fn hash160(b: &[u8]) -> [u8; 20] {
  Ripemd160::digest(Sha256::digest(b)).into()
}

/// The verified sender (§6.5, spec 0.5.1): not a coinbase; input 0's `scriptSig` is exactly two direct
/// pushes; hash type exactly `0x01`; strict DER with `R`, `S` in [1, n − 1] and low S (rejected, not
/// normalised); a `02`/`03` 33-byte or `04` 65-byte key; then ECDSA over the legacy sighash with script
/// code `76 a9 14 ‖ HASH160(pubkey) ‖ 88 ac`.
pub fn sender(raw: &[u8]) -> Option<[u8; 20]> {
  let tx = parse_tx(raw)?;
  let in0 = tx.inputs.first()?;
  if in0.prev[..32] == [0u8; 32] && in0.prev[32..] == [0xff; 4] {
    return None;
  }
  let (sig, key) = two_pushes(&in0.script_sig)?;
  let (&ht, der) = sig.split_last()?;
  if ht != 0x01 {
    return None;
  }
  match (key.len(), key[0]) {
    (33, 0x02 | 0x03) | (65, 0x04) => {}
    _ => return None,
  }
  let (r, s) = strict_der(der)?;
  let (r, s) = (be32(r)?, be32(s)?);
  if r == [0u8; 32] || s == [0u8; 32] || r >= ORDER_N || s >= ORDER_N || s > HALF_N {
    return None;
  }
  let mut compact = [0u8; 64];
  compact[..32].copy_from_slice(&r);
  compact[32..].copy_from_slice(&s);
  let sg = ecdsa::Signature::from_compact(&compact).ok()?;
  let pk = PublicKey::from_slice(&key).ok()?;
  let h = hash160(&key);
  let mut code = vec![0x76, 0xa9, 0x14];
  code.extend_from_slice(&h);
  code.extend_from_slice(&[0x88, 0xac]);
  let digest = sighash_all_input0(&tx, &code, 0x01);
  let msg = Message::from_digest_slice(&digest).ok()?;
  Secp256k1::verification_only().verify_ecdsa(&msg, &sg, &pk).ok()?;
  Some(h)
}

/// BIP-340 verification of a 64-byte signature over a 32-byte message.
pub fn verify_schnorr(msg: &[u8], pk: &[u8], sig: &[u8]) -> bool {
  let (Ok(m), Ok(k), Ok(s)) = (Message::from_digest_slice(msg), XOnlyPublicKey::from_slice(pk), schnorr::Signature::from_slice(sig)) else {
    return false;
  };
  Secp256k1::verification_only().verify_schnorr(&s, &m, &k).is_ok()
}
