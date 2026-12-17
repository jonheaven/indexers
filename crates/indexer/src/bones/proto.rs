//! The Bones protocol messages and rules, ported from the reference indexer
//! github.com/bonesprotocol/bones-ord (master 72a9f3c, `src/relics/*`, `src/index/relics_entry.rs`,
//! `src/index/lot.rs`). Bones is the Relics protocol on Dogecoin, so the reference keeps the Relic
//! names in its code; this port keeps them too, which makes it easy to read side by side.
//!
//! Everything here is pure: a Keepsake is read from a transaction's output scripts, names and ids
//! are parsed and printed, and the pool arithmetic is the reference's, integer for integer.

use std::collections::{HashMap, VecDeque};
use std::fmt::{self, Display, Formatter};
use std::str::FromStr;

use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// Constants

/// The base token, BONE, is Relic 1:0.
pub const RELIC_ID: RelicId = RelicId { block: 1, tx: 0 };
pub const RELIC_NAME: &str = "BONE";
/// Bonestones are delegates of this inscription, made from `BONESTONES_START_BLOCK` up to (not
/// including) `BONESTONES_END_BLOCK`. Burning one mints `BONE_PER_STONE` BONE.
pub const BONESTONES_INSCRIPTION_ID: &str = "babc46e7095a90c814d4c161b1d9d47f921c566ea93ad483d78741cc27c07debi0";
pub const BONESTONES_START_BLOCK: u64 = 5_431_819;
pub const BONESTONES_END_BLOCK: u64 = 5_444_000;
/// `first_relic_height` of the reference's mainnet chain: the Bones rules run from here.
pub const FIRST_RELIC_HEIGHT: u64 = 5_543_210;
/// Syndicates and Chests were never switched on for mainnet (`first_relic_syndicate_height` is
/// `u32::MAX` there); their messages are read, so flaws come out the same, but never executed.
pub const FIRST_SYNDICATE_HEIGHT: u64 = u32::MAX as u64;
/// Mint terms of BONE: amount per burned bonestone (~21M in all) and the number of bonestones.
pub const BONE_PER_STONE: u128 = 572_000_000;
pub const BONE_CAP: u128 = 3_670_709;
pub const DIVISIBILITY: u8 = 8;

// ---------------------------------------------------------------------------
// Varints (LEB128, at most 19 bytes)

pub mod varint {
  #[derive(PartialEq, Debug)]
  pub enum Error {
    Overlong,
    Overflow,
    Unterminated,
  }

  pub fn encode_to_vec(mut n: u128, v: &mut Vec<u8>) {
    while n >> 7 > 0 {
      v.push(n.to_le_bytes()[0] | 0b1000_0000);
      n >>= 7;
    }
    v.push(n.to_le_bytes()[0]);
  }

  pub fn encode(n: u128) -> Vec<u8> {
    let mut v = Vec::new();
    encode_to_vec(n, &mut v);
    v
  }

  pub fn decode(buffer: &[u8]) -> Result<(u128, usize), Error> {
    let mut n = 0u128;
    for (i, &byte) in buffer.iter().enumerate() {
      if i > 18 {
        return Err(Error::Overlong);
      }
      let value = u128::from(byte) & 0b0111_1111;
      if i == 18 && value & 0b0111_1100 != 0 {
        return Err(Error::Overflow);
      }
      n |= value << (7 * i);
      if byte & 0b1000_0000 == 0 {
        return Ok((n, i + 1));
      }
    }
    Err(Error::Unterminated)
  }
}

// ---------------------------------------------------------------------------
// Names

#[derive(Default, Debug, Hash, PartialEq, Copy, Clone, PartialOrd, Ord, Eq)]
pub struct Relic(pub u128);

#[derive(Debug, PartialEq)]
pub enum NameError {
  Character(char),
  Range,
  LeadingSpacer,
  TrailingSpacer,
  DoubleSpacer,
}

impl Relic {
  pub fn length(self) -> u32 {
    let mut len = 0;
    let mut n = self.0;
    if n == u128::MAX {
      return 28;
    }
    n += 1;
    while n > 0 {
      n = (n - 1) / 26;
      len += 1;
    }
    len
  }

  /// 1 letter 210,000 BONE, 2: 21,000, 3: 2,100, 4-6: 500, 7-12: 10, 13+: 1.
  pub fn sealing_fee(self) -> u128 {
    let x: u128 = match self.length() {
      0 => unreachable!(),
      1 => 210_000,
      2 => 21_000,
      3 => 2_100,
      4..=6 => 500,
      7..=12 => 10,
      13.. => 1,
    };
    x * 10u128.pow(DIVISIBILITY.into())
  }
}

impl Display for Relic {
  fn fmt(&self, f: &mut Formatter) -> fmt::Result {
    let mut n = self.0;
    if n == u128::MAX {
      return write!(f, "BCGDENLQRQWDSLRUGSNLBTMFIJAV");
    }
    n += 1;
    let mut symbol = String::new();
    while n > 0 {
      symbol.push(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ"[((n - 1) % 26) as usize] as char);
      n = (n - 1) / 26;
    }
    for c in symbol.chars().rev() {
      write!(f, "{c}")?;
    }
    Ok(())
  }
}

impl FromStr for Relic {
  type Err = NameError;
  fn from_str(s: &str) -> Result<Self, NameError> {
    let mut x = 0u128;
    for (i, c) in s.chars().enumerate() {
      if i > 0 {
        x = x.checked_add(1).ok_or(NameError::Range)?;
      }
      x = x.checked_mul(26).ok_or(NameError::Range)?;
      match c {
        'A'..='Z' => x = x.checked_add(c as u128 - 'A' as u128).ok_or(NameError::Range)?,
        _ => return Err(NameError::Character(c)),
      }
    }
    Ok(Relic(x))
  }
}

#[derive(Debug, Copy, Clone, PartialEq, Ord, PartialOrd, Eq, Default, Hash)]
pub struct SpacedRelic {
  pub relic: Relic,
  pub spacers: u32,
}

impl SpacedRelic {
  pub const METADATA_KEY: &'static str = "BONE";

  pub fn new(relic: Relic, spacers: u32) -> Self {
    Self { relic, spacers }
  }

  /// The ticker in an inscription's CBOR metadata: a map whose first `"BONE"` key holds it.
  pub fn from_metadata(metadata: &ciborium::Value) -> Option<Self> {
    for (key, value) in metadata.as_map()? {
      if key.as_text() != Some(Self::METADATA_KEY) {
        continue;
      }
      return SpacedRelic::from_str(value.as_text()?).ok();
    }
    None
  }
}

impl FromStr for SpacedRelic {
  type Err = NameError;
  fn from_str(s: &str) -> Result<Self, NameError> {
    let mut relic = String::new();
    let mut spacers = 0u32;
    for c in s.chars() {
      match c {
        'A'..='Z' => relic.push(c),
        '.' | '•' => {
          let flag = 1 << relic.len().checked_sub(1).ok_or(NameError::LeadingSpacer)?;
          if spacers & flag != 0 {
            return Err(NameError::DoubleSpacer);
          }
          spacers |= flag;
        }
        _ => return Err(NameError::Character(c)),
      }
    }
    if 32 - spacers.leading_zeros() >= relic.len() as u32 {
      return Err(NameError::TrailingSpacer);
    }
    Ok(SpacedRelic { relic: relic.parse()?, spacers })
  }
}

impl Display for SpacedRelic {
  fn fmt(&self, f: &mut Formatter) -> fmt::Result {
    let relic = self.relic.to_string();
    for (i, c) in relic.chars().enumerate() {
      write!(f, "{c}")?;
      if i < relic.len() - 1 && self.spacers & 1 << i != 0 {
        write!(f, "•")?;
      }
    }
    Ok(())
  }
}

// ---------------------------------------------------------------------------
// Ids

#[derive(Debug, PartialEq, Copy, Clone, Hash, Eq, Ord, PartialOrd, Default)]
pub struct RelicId {
  pub block: u64,
  pub tx: u32,
}

impl RelicId {
  pub fn new(block: u64, tx: u32) -> Option<RelicId> {
    let id = RelicId { block, tx };
    if id.block == 0 && id.tx > 0 {
      return None;
    }
    Some(id)
  }

  pub fn delta(self, next: RelicId) -> Option<(u128, u128)> {
    let block = next.block.checked_sub(self.block)?;
    let tx = if block == 0 { next.tx.checked_sub(self.tx)? } else { next.tx };
    Some((block.into(), tx.into()))
  }

  pub fn next(self, block: u128, tx: u128) -> Option<RelicId> {
    RelicId::new(
      self.block.checked_add(block.try_into().ok()?)?,
      if block == 0 { self.tx.checked_add(tx.try_into().ok()?)? } else { tx.try_into().ok()? },
    )
  }

  pub fn key(self) -> [u8; 12] {
    let mut k = [0u8; 12];
    k[..8].copy_from_slice(&self.block.to_be_bytes());
    k[8..].copy_from_slice(&self.tx.to_be_bytes());
    k
  }

  pub fn from_key(k: &[u8]) -> Option<RelicId> {
    Some(RelicId { block: u64::from_be_bytes(k.get(..8)?.try_into().ok()?), tx: u32::from_be_bytes(k.get(8..12)?.try_into().ok()?) })
  }
}

impl Display for RelicId {
  fn fmt(&self, f: &mut Formatter) -> fmt::Result {
    write!(f, "{}:{}", self.block, self.tx)
  }
}

impl FromStr for RelicId {
  type Err = ();
  fn from_str(s: &str) -> Result<Self, ()> {
    let (b, t) = s.split_once(':').ok_or(())?;
    Ok(RelicId { block: b.parse().map_err(|_| ())?, tx: t.parse().map_err(|_| ())? })
  }
}

impl Serialize for RelicId {
  fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
    s.collect_str(self)
  }
}

impl<'de> Deserialize<'de> for RelicId {
  fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
    let s = String::deserialize(d)?;
    s.parse().map_err(|_| serde::de::Error::custom("bad bone id"))
  }
}

// ---------------------------------------------------------------------------
// Script reading, as rust-bitcoin 0.29's `Script::instructions` (not minimal)

#[derive(Debug, PartialEq)]
pub enum Instruction<'a> {
  PushBytes(&'a [u8]),
  Op(u8),
}

pub struct Instructions<'a> {
  data: &'a [u8],
}

pub fn instructions(script: &[u8]) -> Instructions<'_> {
  Instructions { data: script }
}

impl<'a> Iterator for Instructions<'a> {
  type Item = Result<Instruction<'a>, ()>;
  fn next(&mut self) -> Option<Self::Item> {
    let (&op, rest) = self.data.split_first()?;
    let (len, rest) = match op {
      0x00..=0x4b => (op as usize, rest),
      0x4c..=0x4e => {
        let n = match op {
          0x4c => 1,
          0x4d => 2,
          _ => 4,
        };
        if rest.len() < n {
          self.data = &[];
          return Some(Err(()));
        }
        let mut len = 0usize;
        for (i, b) in rest[..n].iter().enumerate() {
          len |= (*b as usize) << (8 * i);
        }
        (len, &rest[n..])
      }
      _ => {
        self.data = rest;
        return Some(Ok(Instruction::Op(op)));
      }
    };
    if rest.len() < len {
      self.data = &[];
      return Some(Err(()));
    }
    let (push, rest) = rest.split_at(len);
    self.data = rest;
    Some(Ok(Instruction::PushBytes(push)))
  }
}

pub fn is_op_return(script: &[u8]) -> bool {
  script.first() == Some(&0x6a)
}

// ---------------------------------------------------------------------------
// Keepsakes

pub const OP_RETURN: u8 = 0x6a;
/// Runes use OP_13, Relics (and so Bones) OP_14.
pub const MAGIC_NUMBER: u8 = 0x5e;

#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RelicFlaw {
  EnshriningAndSummoning,
  InvalidEnshrining,
  InvalidBaseTokenMint,
  InvalidScript,
  InvalidSwap,
  Opcode,
  TrailingIntegers,
  TransferFlag,
  TransferInvalidOrder,
  TransferOutput,
  TransferRelicId,
  TruncatedField,
  UnrecognizedEvenTag,
  UnrecognizedFlag,
  Varint,
}

impl Display for RelicFlaw {
  fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
    match self {
      Self::EnshriningAndSummoning => write!(f, "enshrining and summoning in one tx"),
      Self::InvalidEnshrining => write!(f, "invalid enshrining"),
      Self::InvalidBaseTokenMint => write!(f, "invalid mint: to mint the base token eligible inscriptions must be burned"),
      Self::InvalidScript => write!(f, "invalid script in OP_RETURN"),
      Self::InvalidSwap => write!(f, "invalid swap: input and output cannot be the same Relic"),
      Self::Opcode => write!(f, "non-pushdata opcode in OP_RETURN"),
      Self::TrailingIntegers => write!(f, "trailing integers in body"),
      Self::TransferFlag => write!(f, "unrecognized flag in transfer"),
      Self::TransferInvalidOrder => write!(f, "invalid transfer order"),
      Self::TransferOutput => write!(f, "transfer output greater than transaction output count"),
      Self::TransferRelicId => write!(f, "invalid relic ID in transfer"),
      Self::TruncatedField => write!(f, "field with missing value"),
      Self::UnrecognizedEvenTag => write!(f, "unrecognized even tag"),
      Self::UnrecognizedFlag => write!(f, "unrecognized field"),
      Self::Varint => write!(f, "invalid varint"),
    }
  }
}

#[derive(Copy, Clone, Debug)]
pub enum Flag {
  Sealing = 1,
  Enshrining = 2,
  MintTerms = 3,
  Swap = 4,
  SwapExactInput = 5,
  Summoning = 6,
  Gated = 7,
  LockSubsidy = 8,
  Release = 9,
  Turbo = 10,
  #[allow(unused)]
  Cenotaph = 127,
}

impl Flag {
  pub fn mask(self) -> u128 {
    1 << self as u128
  }
  fn take(self, flags: &mut u128) -> bool {
    let mask = self.mask();
    let set = *flags & mask != 0;
    *flags &= !mask;
    set
  }
  fn set(self, flags: &mut u128) {
    *flags |= self.mask()
  }
}

#[derive(Copy, Clone, Debug)]
pub enum Tag {
  Body = 0,
  Flags = 2,
  Pointer = 4,
  Claim = 6,
  Seed = 10,
  Amount = 12,
  Cap = 14,
  Price = 16,
  Subsidy = 18,
  SwapHeight = 22,
  Mint = 20,
  SwapInput = 30,
  SwapOutput = 32,
  SwapInputAmount = 34,
  SwapOutputAmount = 36,
  Treasure = 40,
  SyndicateCap = 42,
  Lock = 44,
  HeightStart = 46,
  HeightEnd = 48,
  Quota = 50,
  Royalty = 52,
  Reward = 54,
  Syndicate = 60,
  #[allow(unused)]
  Cenotaph = 126,
  Symbol = 5,
  #[allow(unused)]
  Nop = 127,
}

impl From<Tag> for u128 {
  fn from(tag: Tag) -> Self {
    tag as u128
  }
}

impl Tag {
  fn take<const N: usize, T>(self, fields: &mut HashMap<u128, VecDeque<u128>>, with: impl Fn([u128; N]) -> Option<T>) -> Option<T> {
    let field = fields.get_mut(&self.into())?;
    let mut values: [u128; N] = [0; N];
    for (i, v) in values.iter_mut().enumerate() {
      *v = *field.get(i)?;
    }
    let value = with(values)?;
    field.drain(0..N);
    if field.is_empty() {
      fields.remove(&self.into()).unwrap();
    }
    Some(value)
  }

  fn encode<const N: usize>(self, values: [u128; N], payload: &mut Vec<u8>) {
    for value in values {
      varint::encode_to_vec(self.into(), payload);
      varint::encode_to_vec(value, payload);
    }
  }

  fn encode_option<T: Into<u128>>(self, value: Option<T>, payload: &mut Vec<u8>) {
    if let Some(value) = value {
      self.encode([value.into()], payload)
    }
  }
}

/// Edict: `amount` of Relic `id` to `output`. Amount 0 means all that is left; output equal to the
/// output count splits among every non-OP_RETURN output.
#[derive(Default, Serialize, Deserialize, Debug, PartialEq, Copy, Clone, Eq)]
pub struct Transfer {
  pub id: RelicId,
  pub amount: u128,
  pub output: u32,
}

impl Transfer {
  fn from_integers(outputs: usize, id: RelicId, amount: u128, output: u128) -> Option<Self> {
    let output = u32::try_from(output).ok()?;
    if output as usize > outputs {
      return None;
    }
    Some(Self { id, amount, output })
  }
}

#[derive(Default, Serialize, Deserialize, Debug, PartialEq, Copy, Clone, Eq)]
pub struct MintTerms {
  pub amount: Option<u128>,
  pub cap: Option<u128>,
  pub price: Option<u128>,
  pub seed: Option<u128>,
  pub swap_height: Option<u64>,
}

#[derive(Default, Serialize, Deserialize, Debug, PartialEq, Copy, Clone, Eq)]
pub struct Enshrining {
  pub symbol: Option<char>,
  pub subsidy: Option<u128>,
  pub mint_terms: Option<MintTerms>,
  pub turbo: bool,
}

impl Enshrining {
  pub fn max_supply(&self) -> Option<u128> {
    let subsidy = self.subsidy.unwrap_or_default();
    let amount = self.mint_terms.and_then(|t| t.amount).unwrap_or_default();
    let cap = self.mint_terms.and_then(|t| t.cap).unwrap_or_default();
    let seed = self.mint_terms.and_then(|t| t.seed).unwrap_or_default();
    subsidy.checked_add(seed)?.checked_add(cap.checked_mul(amount)?)
  }

  pub fn total_mint_value(&self) -> Option<u128> {
    let cap = self.mint_terms.and_then(|t| t.cap).unwrap_or_default();
    let price = self.mint_terms.and_then(|t| t.price).unwrap_or_default();
    cap.checked_mul(price)
  }
}

#[derive(Default, Serialize, Deserialize, Debug, PartialEq, Copy, Clone, Eq)]
pub struct Swap {
  pub input: Option<RelicId>,
  pub output: Option<RelicId>,
  pub input_amount: Option<u128>,
  pub output_amount: Option<u128>,
  pub is_exact_input: bool,
}

#[derive(Default, Serialize, Deserialize, Debug, PartialEq, Copy, Clone, Eq)]
pub struct Summoning {
  pub treasure: Option<RelicId>,
  pub height: (Option<u64>, Option<u64>),
  pub cap: Option<u32>,
  pub quota: Option<u128>,
  pub royalty: Option<u128>,
  pub gated: bool,
  pub lock: Option<u64>,
  pub reward: Option<u128>,
  pub lock_subsidy: bool,
  pub turbo: bool,
}

#[derive(Default, Serialize, Deserialize, Debug, PartialEq, Eq)]
pub struct Keepsake {
  pub transfers: Vec<Transfer>,
  pub pointer: Option<u32>,
  pub claim: Option<u32>,
  pub sealing: bool,
  pub enshrining: Option<Enshrining>,
  pub mint: Option<RelicId>,
  pub swap: Option<Swap>,
  pub summoning: Option<Summoning>,
  pub encasing: Option<RelicId>,
  pub release: bool,
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq, Copy, Clone)]
pub struct RelicCenotaph {
  pub flaw: Option<RelicFlaw>,
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
pub enum RelicArtifact {
  Keepsake(Keepsake),
  Cenotaph(RelicCenotaph),
}

#[derive(Debug, PartialEq)]
enum Payload {
  Valid(Vec<u8>),
  Invalid(RelicFlaw),
}

impl Keepsake {
  /// The first `OP_RETURN OP_14` output's message, if any. `outputs` are the output scripts.
  pub fn decipher<S: AsRef<[u8]>>(outputs: &[S]) -> Option<RelicArtifact> {
    let payload = match Keepsake::payload(outputs) {
      Some(Payload::Valid(payload)) => payload,
      Some(Payload::Invalid(flaw)) => return Some(RelicArtifact::Cenotaph(RelicCenotaph { flaw: Some(flaw) })),
      None => return None,
    };
    let Ok(integers) = Keepsake::integers(&payload) else {
      return Some(RelicArtifact::Cenotaph(RelicCenotaph { flaw: Some(RelicFlaw::Varint) }));
    };
    let n_outputs = outputs.len();
    let (mut flaw, transfers, mut fields) = message_from_integers(n_outputs, &integers);

    let mut flags = Tag::Flags.take(&mut fields, |[flags]| Some(flags)).unwrap_or_default();
    let get_non_zero = |tag: Tag, fields: &mut HashMap<u128, VecDeque<u128>>| -> Option<u128> { tag.take(fields, |[value]| (value > 0).then_some(value)) };
    let get_output_option = |tag: Tag, fields: &mut HashMap<u128, VecDeque<u128>>| -> Option<u32> {
      tag.take(fields, |[value]| {
        let value = u32::try_from(value).ok()?;
        ((value as u64) < n_outputs as u64).then_some(value)
      })
    };
    let get_relic_id = |tag: Tag, fields: &mut HashMap<u128, VecDeque<u128>>| -> Option<RelicId> { tag.take(fields, |[block, tx]| RelicId::new(block.try_into().ok()?, tx.try_into().ok()?)) };

    let sealing = Flag::Sealing.take(&mut flags);
    let release = Flag::Release.take(&mut flags);

    let enshrining = Flag::Enshrining.take(&mut flags).then(|| Enshrining {
      symbol: Tag::Symbol.take(&mut fields, |[symbol]| char::from_u32(u32::try_from(symbol).ok()?)),
      subsidy: get_non_zero(Tag::Subsidy, &mut fields),
      mint_terms: Flag::MintTerms.take(&mut flags).then(|| MintTerms {
        amount: Tag::Amount.take(&mut fields, |[amount]| Some(amount)),
        cap: Tag::Cap.take(&mut fields, |[cap]| Some(cap)),
        price: Tag::Price.take(&mut fields, |[price]| Some(price)),
        seed: get_non_zero(Tag::Seed, &mut fields),
        swap_height: Tag::SwapHeight.take(&mut fields, |[height]| u64::try_from(height).ok()),
      }),
      turbo: Flag::Turbo.take(&mut flags),
    });

    let mint = get_relic_id(Tag::Mint, &mut fields);

    let swap = Flag::Swap.take(&mut flags).then(|| Swap {
      input: get_relic_id(Tag::SwapInput, &mut fields),
      output: get_relic_id(Tag::SwapOutput, &mut fields),
      input_amount: get_non_zero(Tag::SwapInputAmount, &mut fields),
      output_amount: get_non_zero(Tag::SwapOutputAmount, &mut fields),
      is_exact_input: Flag::SwapExactInput.take(&mut flags),
    });

    let summoning = Flag::Summoning.take(&mut flags).then(|| Summoning {
      treasure: Tag::Treasure.take(&mut fields, |[block, tx]| RelicId::new(block.try_into().ok()?, tx.try_into().ok()?)),
      height: (
        Tag::HeightStart.take(&mut fields, |[h]| u64::try_from(h).ok()),
        Tag::HeightEnd.take(&mut fields, |[h]| u64::try_from(h).ok()),
      ),
      cap: Tag::SyndicateCap.take(&mut fields, |[cap]| u32::try_from(cap).ok()),
      quota: Tag::Quota.take(&mut fields, |[quota]| Some(quota)),
      royalty: Tag::Royalty.take(&mut fields, |[royalty]| Some(royalty)),
      gated: Flag::Gated.take(&mut flags),
      lock: Tag::Lock.take(&mut fields, |[lock]| u64::try_from(lock).ok()),
      reward: Tag::Reward.take(&mut fields, |[reward]| Some(reward)),
      lock_subsidy: Flag::LockSubsidy.take(&mut flags),
      turbo: Flag::Turbo.take(&mut flags),
    });

    let encasing = get_relic_id(Tag::Syndicate, &mut fields);
    let pointer = get_output_option(Tag::Pointer, &mut fields);
    let claim = get_output_option(Tag::Claim, &mut fields);

    if enshrining.is_some() && summoning.is_some() {
      flaw.get_or_insert(RelicFlaw::EnshriningAndSummoning);
    }
    if enshrining
      .map(|e| {
        let invalid_mint_cap = e.mint_terms.map(|t| t.cap.unwrap_or_default() == 0).unwrap_or_default();
        invalid_mint_cap || e.max_supply().is_none() || e.total_mint_value().is_none()
      })
      .unwrap_or_default()
    {
      flaw.get_or_insert(RelicFlaw::InvalidEnshrining);
    }
    // the base token is only minted by burning bonestones
    if mint.map(|id| id == RELIC_ID).unwrap_or_default() {
      flaw.get_or_insert(RelicFlaw::InvalidBaseTokenMint);
    }
    if swap.map(|s| s.input.unwrap_or(RELIC_ID) == s.output.unwrap_or(RELIC_ID)).unwrap_or_default() {
      flaw.get_or_insert(RelicFlaw::InvalidSwap);
    }
    if flags != 0 {
      flaw.get_or_insert(RelicFlaw::UnrecognizedFlag);
    }
    if fields.keys().any(|tag| tag % 2 == 0) {
      flaw.get_or_insert(RelicFlaw::UnrecognizedEvenTag);
    }
    if let Some(flaw) = flaw {
      return Some(RelicArtifact::Cenotaph(RelicCenotaph { flaw: Some(flaw) }));
    }
    Some(RelicArtifact::Keepsake(Self { transfers, pointer, claim, sealing, enshrining, mint, swap, summoning, encasing, release }))
  }

  fn payload<S: AsRef<[u8]>>(outputs: &[S]) -> Option<Payload> {
    for output in outputs {
      let mut ins = instructions(output.as_ref());
      if ins.next() != Some(Ok(Instruction::Op(OP_RETURN))) {
        continue;
      }
      if ins.next() != Some(Ok(Instruction::Op(MAGIC_NUMBER))) {
        continue;
      }
      let mut payload = Vec::new();
      for result in ins {
        match result {
          Ok(Instruction::PushBytes(push)) => payload.extend_from_slice(push),
          Ok(Instruction::Op(_)) => return Some(Payload::Invalid(RelicFlaw::Opcode)),
          Err(_) => return Some(Payload::Invalid(RelicFlaw::InvalidScript)),
        }
      }
      return Some(Payload::Valid(payload));
    }
    None
  }

  fn integers(payload: &[u8]) -> Result<Vec<u128>, varint::Error> {
    let mut integers = Vec::new();
    let mut i = 0;
    while i < payload.len() {
      let (integer, length) = varint::decode(&payload[i..])?;
      integers.push(integer);
      i += length;
    }
    Ok(integers)
  }

  /// The message payload (without `OP_RETURN OP_14`), as the reference writes it.
  pub fn encipher_payload(&self) -> Vec<u8> {
    let mut payload = Vec::new();
    let mut flags = 0;
    if self.sealing {
      Flag::Sealing.set(&mut flags);
    }
    if self.release {
      Flag::Release.set(&mut flags);
    }
    if let Some(e) = self.enshrining {
      Flag::Enshrining.set(&mut flags);
      if e.turbo {
        Flag::Turbo.set(&mut flags);
      }
      Tag::Symbol.encode_option(e.symbol, &mut payload);
      Tag::Subsidy.encode_option(e.subsidy, &mut payload);
      if let Some(t) = e.mint_terms {
        Flag::MintTerms.set(&mut flags);
        Tag::Amount.encode_option(t.amount, &mut payload);
        Tag::Cap.encode_option(t.cap, &mut payload);
        Tag::Price.encode_option(t.price, &mut payload);
        Tag::Seed.encode_option(t.seed, &mut payload);
        Tag::SwapHeight.encode_option(t.swap_height, &mut payload);
      }
    }
    if let Some(RelicId { block, tx }) = self.mint {
      Tag::Mint.encode([block.into(), tx.into()], &mut payload);
    }
    if let Some(s) = &self.swap {
      Flag::Swap.set(&mut flags);
      if s.is_exact_input {
        Flag::SwapExactInput.set(&mut flags);
      }
      if let Some(RelicId { block, tx }) = s.input {
        Tag::SwapInput.encode([block.into(), tx.into()], &mut payload);
      }
      if let Some(RelicId { block, tx }) = s.output {
        Tag::SwapOutput.encode([block.into(), tx.into()], &mut payload);
      }
      Tag::SwapInputAmount.encode_option(s.input_amount, &mut payload);
      Tag::SwapOutputAmount.encode_option(s.output_amount, &mut payload);
    }
    if let Some(s) = self.summoning {
      Flag::Summoning.set(&mut flags);
      if s.gated {
        Flag::Gated.set(&mut flags);
      }
      if s.lock_subsidy {
        Flag::LockSubsidy.set(&mut flags);
      }
      if s.turbo {
        Flag::Turbo.set(&mut flags);
      }
      if let Some(RelicId { block, tx }) = s.treasure {
        Tag::Treasure.encode([block.into(), tx.into()], &mut payload);
      }
      Tag::SyndicateCap.encode_option(s.cap, &mut payload);
      Tag::Lock.encode_option(s.lock, &mut payload);
      Tag::HeightStart.encode_option(s.height.0, &mut payload);
      Tag::HeightEnd.encode_option(s.height.1, &mut payload);
      Tag::Quota.encode_option(s.quota, &mut payload);
      Tag::Royalty.encode_option(s.royalty, &mut payload);
      Tag::Reward.encode_option(s.reward, &mut payload);
    }
    if let Some(RelicId { block, tx }) = self.encasing {
      Tag::Syndicate.encode([block.into(), tx.into()], &mut payload);
    }
    if flags != 0 {
      Tag::Flags.encode([flags], &mut payload);
    }
    Tag::Pointer.encode_option(self.pointer, &mut payload);
    Tag::Claim.encode_option(self.claim, &mut payload);
    if !self.transfers.is_empty() {
      varint::encode_to_vec(Tag::Body.into(), &mut payload);
      let mut transfers = self.transfers.clone();
      transfers.sort_by_key(|t| t.id);
      let mut previous = RelicId::default();
      for t in transfers {
        let (block, tx) = previous.delta(t.id).unwrap();
        varint::encode_to_vec(block, &mut payload);
        varint::encode_to_vec(tx, &mut payload);
        varint::encode_to_vec(t.amount, &mut payload);
        varint::encode_to_vec(t.output.into(), &mut payload);
        previous = t.id;
      }
    }
    payload
  }

  /// The whole output script: `OP_RETURN OP_14` and the payload in pushes of at most 520 bytes.
  pub fn encipher(&self) -> Vec<u8> {
    let mut script = vec![OP_RETURN, MAGIC_NUMBER];
    for chunk in self.encipher_payload().chunks(520) {
      push_slice(&mut script, chunk);
    }
    script
  }
}

/// Appends a minimal push of `data` (as rust-bitcoin's `Builder::push_slice`).
pub fn push_slice(script: &mut Vec<u8>, data: &[u8]) {
  let n = data.len();
  if n < 0x4c {
    script.push(n as u8);
  } else if n < 0x100 {
    script.push(0x4c);
    script.push(n as u8);
  } else if n < 0x10000 {
    script.push(0x4d);
    script.extend_from_slice(&(n as u16).to_le_bytes());
  } else {
    script.push(0x4e);
    script.extend_from_slice(&(n as u32).to_le_bytes());
  }
  script.extend_from_slice(data);
}

type Fields = HashMap<u128, VecDeque<u128>>;

fn message_from_integers(outputs: usize, payload: &[u128]) -> (Option<RelicFlaw>, Vec<Transfer>, Fields) {
  let mut transfers = Vec::new();
  let mut fields = Fields::new();
  let mut flaw = None;
  for i in (0..payload.len()).step_by(2) {
    let tag = payload[i];
    if tag == Tag::Body as u128 {
      let mut id = RelicId::default();
      for chunk in payload[i + 1..].chunks(4) {
        if chunk.len() != 4 {
          flaw.get_or_insert(RelicFlaw::TrailingIntegers);
          break;
        }
        let Some(next) = id.next(chunk[0], chunk[1]) else {
          flaw.get_or_insert(RelicFlaw::TransferRelicId);
          break;
        };
        let Some(transfer) = Transfer::from_integers(outputs, next, chunk[2], chunk[3]) else {
          flaw.get_or_insert(RelicFlaw::TransferOutput);
          break;
        };
        id = next;
        transfers.push(transfer)
      }
      break;
    }
    let Some(&value) = payload.get(i + 1) else {
      flaw.get_or_insert(RelicFlaw::TruncatedField);
      break;
    };
    fields.entry(tag).or_default().push_back(value);
  }
  (flaw, transfers, fields)
}

// ---------------------------------------------------------------------------
// Errors a valid message can still run into (the reference's RelicError, with its texts)

#[derive(Debug, PartialEq, Clone, Serialize, Deserialize)]
pub enum RelicError {
  SealingAlreadyExists(String),
  SealingInsufficientBalance(u128),
  SealingBaseToken,
  SealingNotFound,
  Unmintable,
  MintCap(u128),
  MintInsufficientBalance(u128),
  SwapNotAvailable,
  SwapHeightNotReached(u64),
  SwapFailed(PoolError),
  SwapInsufficientBalance(u128),
  InscriptionMissing,
  InscriptionMetadataMissing,
  InvalidMetadata,
  RelicAlreadyEnshrined,
  RelicNotFound(RelicId),
  NoClaimableBalance,
}

impl Display for RelicError {
  fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
    match self {
      RelicError::Unmintable => write!(f, "not mintable"),
      RelicError::MintCap(cap) => write!(f, "limited to {cap} mints"),
      RelicError::MintInsufficientBalance(price) => write!(f, "insufficient balance for mint price of {price}"),
      RelicError::SwapNotAvailable => write!(f, "liquidity pool for swap not available (yet)"),
      RelicError::SwapHeightNotReached(h) => write!(f, "this Bone cannot be swapped yet: minimum block height of {h} not reached"),
      RelicError::SwapFailed(cause) => write!(f, "swap failed: {cause}"),
      RelicError::SwapInsufficientBalance(required) => write!(f, "insufficient balance for swap {required}"),
      RelicError::InscriptionMissing => write!(f, "no Inscription found in transaction"),
      RelicError::InscriptionMetadataMissing => write!(f, "no metadata on Inscription found"),
      RelicError::InvalidMetadata => write!(f, "Inscription metadata does not contain a valid Bone ticker"),
      RelicError::SealingAlreadyExists(relic) => write!(f, "Bone has already been sealed: {relic}"),
      RelicError::SealingInsufficientBalance(fee) => write!(f, "insufficient balance for sealing fee: {fee}"),
      RelicError::SealingNotFound => write!(f, "Sealing not found"),
      RelicError::SealingBaseToken => write!(f, "Sealing base token is invalid"),
      RelicError::RelicAlreadyEnshrined => write!(f, "Bone has already been enshrined"),
      RelicError::RelicNotFound(id) => write!(f, "Bone not found: {id}"),
      RelicError::NoClaimableBalance => write!(f, "unable to claim: No claimable balance for given output"),
    }
  }
}

// ---------------------------------------------------------------------------
// The pool

#[derive(Debug, PartialEq, Copy, Clone, Serialize, Deserialize)]
pub enum SwapDirection {
  BaseToQuote,
  QuoteToBase,
}

#[derive(Debug, PartialEq, Copy, Clone)]
pub enum PoolSwap {
  /// exact-output swap
  Output { direction: SwapDirection, output: u128, max_input: Option<u128> },
  /// exact-input swap
  Input { direction: SwapDirection, input: u128, min_output: Option<u128> },
}

#[derive(Debug, PartialEq, Copy, Clone, Serialize, Deserialize)]
pub struct BalanceDiff {
  pub direction: SwapDirection,
  pub input: u128,
  pub output: u128,
  pub fee: u128,
}

#[derive(Debug, PartialEq, Copy, Clone, Serialize, Deserialize)]
pub enum PoolError {
  Underflow,
  Overflow,
  Slippage,
}

impl Display for PoolError {
  fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
    match self {
      PoolError::Underflow => write!(f, "pool supply underflow"),
      PoolError::Overflow => write!(f, "pool supply overflow"),
      PoolError::Slippage => write!(f, "slippage over acceptable limit set by the user"),
    }
  }
}

#[derive(Debug, PartialEq, Copy, Clone, Serialize, Deserialize)]
pub struct Pool {
  pub base_supply: u128,
  pub quote_supply: u128,
  pub fee_percentage: u8,
}

impl Pool {
  fn calc_output(from: u128, to: u128, input: u128) -> Result<u128, PoolError> {
    let output = to.checked_mul(input).ok_or(PoolError::Overflow)? / from.checked_add(input).ok_or(PoolError::Overflow)?;
    if output >= to {
      return Err(PoolError::Underflow);
    }
    Ok(output)
  }

  fn calc_input(from: u128, to: u128, output: u128) -> Result<u128, PoolError> {
    if output >= to {
      return Err(PoolError::Underflow);
    }
    let input = from.checked_mul(output).ok_or(PoolError::Overflow)?.div_ceil(to - output);
    from.checked_add(input).ok_or(PoolError::Overflow)?;
    Ok(input)
  }

  fn calc_fee(&self, base_amount: u128) -> Result<u128, PoolError> {
    Ok(base_amount.checked_mul(self.fee_percentage as u128).ok_or(PoolError::Overflow)?.div_ceil(100))
  }

  pub fn calculate(&self, swap: PoolSwap) -> Result<BalanceDiff, PoolError> {
    use SwapDirection::*;
    match swap {
      PoolSwap::Output { direction, output, max_input } => {
        let (input, fee) = match direction {
          BaseToQuote => {
            let input = Self::calc_input(self.base_supply, self.quote_supply, output)?;
            let fee = self.calc_fee(input)?;
            (input.checked_add(fee).ok_or(PoolError::Overflow)?, fee)
          }
          QuoteToBase => {
            let fee = self.calc_fee(output)?;
            let output_with_fee = output.checked_add(fee).ok_or(PoolError::Overflow)?;
            (Self::calc_input(self.quote_supply, self.base_supply, output_with_fee)?, fee)
          }
        };
        if let Some(max_input) = max_input
          && input > max_input
        {
          return Err(PoolError::Slippage);
        }
        Ok(BalanceDiff { direction, input, output, fee })
      }
      PoolSwap::Input { direction, input, min_output } => {
        let (output, fee) = match direction {
          BaseToQuote => {
            let fee = self.calc_fee(input)?;
            let input_without_fee = input.checked_sub(fee).ok_or(PoolError::Overflow)?;
            (Self::calc_output(self.base_supply, self.quote_supply, input_without_fee)?, fee)
          }
          QuoteToBase => {
            let output = Self::calc_output(self.quote_supply, self.base_supply, input)?;
            let fee = self.calc_fee(output)?;
            (output.checked_sub(fee).ok_or(PoolError::Overflow)?, fee)
          }
        };
        if let Some(min_output) = min_output
          && output < min_output
        {
          return Err(PoolError::Slippage);
        }
        Ok(BalanceDiff { direction, input, output, fee })
      }
    }
  }

  pub fn apply(&mut self, diff: BalanceDiff) {
    match diff.direction {
      SwapDirection::BaseToQuote => {
        self.base_supply += diff.input - diff.fee;
        self.quote_supply -= diff.output;
      }
      SwapDirection::QuoteToBase => {
        self.quote_supply += diff.input;
        self.base_supply -= diff.output + diff.fee;
      }
    }
  }

  /// BONE per whole token, in BONE's smallest unit (as the reference shows it).
  pub fn lossy_price(&self) -> u128 {
    ((self.base_supply as f64 / self.quote_supply as f64) * 10f64.powf(DIVISIBILITY as f64)) as u128
  }
}

// ---------------------------------------------------------------------------
// A Bone's ledger entry

#[derive(Debug, Default, PartialEq, Copy, Clone, Serialize, Deserialize)]
pub struct RelicState {
  pub burned: u128,
  pub mints: u128,
  pub subsidy: u128,
  pub subsidy_remaining: u128,
  pub subsidy_locked: bool,
}

#[derive(Debug, PartialEq, Clone, Serialize, Deserialize)]
pub struct RelicEntry {
  pub block: u64,
  /// txid of the enshrining (all zeros for BONE).
  pub enshrining: String,
  pub number: u64,
  pub relic: u128,
  pub spacers: u32,
  pub symbol: Option<char>,
  /// the sealed inscription that owns this Bone (receives swap fees)
  pub owner: Option<String>,
  pub mint_terms: Option<MintTerms>,
  pub state: RelicState,
  pub pool: Option<Pool>,
  pub timestamp: u64,
  pub turbo: bool,
}

impl RelicEntry {
  pub fn spaced(&self) -> SpacedRelic {
    SpacedRelic::new(Relic(self.relic), self.spacers)
  }

  /// BONE as the reference makes it when the index is created.
  pub fn bone() -> RelicEntry {
    RelicEntry {
      block: RELIC_ID.block,
      enshrining: "0".repeat(64),
      number: 0,
      relic: RELIC_NAME.parse::<Relic>().unwrap().0,
      spacers: 0,
      symbol: Some('🦴'),
      owner: None,
      mint_terms: Some(MintTerms { amount: Some(BONE_PER_STONE), cap: Some(BONE_CAP), price: None, seed: None, swap_height: None }),
      state: RelicState { subsidy_locked: true, ..Default::default() },
      pool: None,
      timestamp: 0,
      turbo: true,
    }
  }

  pub fn mintable(&self, base_balance: u128) -> Result<(u128, u128), RelicError> {
    let Some(terms) = self.mint_terms else {
      return Err(RelicError::Unmintable);
    };
    let cap = terms.cap.unwrap_or_default();
    if self.state.mints >= cap {
      return Err(RelicError::MintCap(cap));
    }
    let price = terms.price.unwrap_or_default();
    if base_balance < price {
      return Err(RelicError::MintInsufficientBalance(price));
    }
    Ok((terms.amount.unwrap_or_default(), price))
  }

  pub fn swap(&self, swap: PoolSwap, balance: Option<u128>, height: u64) -> Result<BalanceDiff, RelicError> {
    let Some(pool) = self.pool else {
      return Err(RelicError::SwapNotAvailable);
    };
    if let Some(swap_height) = self.mint_terms.and_then(|t| t.swap_height)
      && height < swap_height
    {
      return Err(RelicError::SwapHeightNotReached(swap_height));
    }
    match pool.calculate(swap) {
      Ok(diff) => {
        if let Some(balance) = balance
          && diff.input > balance
        {
          return Err(RelicError::SwapInsufficientBalance(diff.input));
        }
        Ok(diff)
      }
      Err(cause) => Err(RelicError::SwapFailed(cause)),
    }
  }

  pub fn max_supply(&self) -> u128 {
    self.state.subsidy
      + self.mint_terms.map(|t| t.amount.unwrap_or_default() * t.cap.unwrap_or_default() + t.seed.unwrap_or_default()).unwrap_or_default()
  }

  /// Minted or swapped out of the pool, less burned.
  pub fn circulating_supply(&self) -> u128 {
    let amount = self.mint_terms.and_then(|t| t.amount).unwrap_or_default();
    let seed = self.mint_terms.and_then(|t| t.seed).unwrap_or_default();
    let pool_quote_supply = self.pool.map(|p| p.quote_supply).unwrap_or(seed);
    (self.state.mints * amount + self.state.subsidy - self.state.subsidy_remaining + seed)
      .saturating_sub(pool_quote_supply)
      .saturating_sub(self.state.burned)
  }

  pub fn locked_base_supply(&self) -> u128 {
    self.pool.map(|p| p.base_supply).unwrap_or(self.state.mints * self.mint_terms.and_then(|t| t.price).unwrap_or_default())
  }
}

/// An amount with 8 decimals, as the reference prints a Pile (without the symbol).
pub fn amount_str(amount: u128) -> String {
  let cutoff = 10u128.pow(DIVISIBILITY.into());
  let whole = amount / cutoff;
  let mut fractional = amount % cutoff;
  if fractional == 0 {
    return whole.to_string();
  }
  let mut width = usize::from(DIVISIBILITY);
  while fractional % 10 == 0 {
    fractional /= 10;
    width -= 1;
  }
  format!("{whole}.{fractional:0>width$}")
}

// ---------------------------------------------------------------------------
// Inscription envelopes, as bones-ord reads them (for a sealing's metadata)

/// The pushes of a scriptSig, as the reference's `decode_push_datas` (including its OP_PUSHDATA2
/// length, which reads the opcode byte as the low byte).
pub fn decode_push_datas(script: &[u8]) -> Option<Vec<Vec<u8>>> {
  let mut bytes = script;
  let mut push_datas = vec![];
  while !bytes.is_empty() {
    if bytes[0] == 0 {
      push_datas.push(vec![]);
      bytes = &bytes[1..];
      continue;
    }
    if (81..=96).contains(&bytes[0]) {
      push_datas.push(vec![bytes[0] - 80]);
      bytes = &bytes[1..];
      continue;
    }
    if (1..=75).contains(&bytes[0]) {
      let len = bytes[0] as usize;
      if bytes.len() < 1 + len {
        return None;
      }
      push_datas.push(bytes[1..1 + len].to_vec());
      bytes = &bytes[1 + len..];
      continue;
    }
    if bytes[0] == 76 {
      if bytes.len() < 2 {
        return None;
      }
      let len = bytes[1] as usize;
      if bytes.len() < 2 + len {
        return None;
      }
      push_datas.push(bytes[2..2 + len].to_vec());
      bytes = &bytes[2 + len..];
      continue;
    }
    if bytes[0] == 77 {
      if bytes.len() < 3 {
        return None;
      }
      let len = ((bytes[1] as usize) << 8) + (bytes[0] as usize);
      if bytes.len() < 3 + len {
        return None;
      }
      push_datas.push(bytes[3..3 + len].to_vec());
      bytes = &bytes[3 + len..];
      continue;
    }
    if bytes[0] == 78 {
      if bytes.len() < 5 {
        return None;
      }
      let len = ((bytes[3] as usize) << 24) + ((bytes[2] as usize) << 16) + ((bytes[1] as usize) << 8) + (bytes[0] as usize);
      if bytes.len() < 5 + len {
        return None;
      }
      push_datas.push(bytes[5..5 + len].to_vec());
      bytes = &bytes[5 + len..];
      continue;
    }
    return None;
  }
  Some(push_datas)
}

fn push_data_to_number(data: &[u8]) -> Option<u64> {
  if data.is_empty() {
    return Some(0);
  }
  if data.len() > 8 {
    return None;
  }
  let mut n: u64 = 0;
  for (i, b) in data.iter().enumerate() {
    n += (*b as u64) << (8 * i);
  }
  Some(n)
}

#[derive(Debug, PartialEq)]
pub enum Envelope {
  None,
  Partial,
  /// the metadata bytes (tag 5, chunks joined) and the delegate (the first tag 11), if any
  Complete { metadata: Option<Vec<u8>>, delegate: Option<Vec<u8>> },
}

/// The reference's `Inscription::inscription_id_field`: a 32-byte txid (internal order) and an
/// index of up to 4 little-endian bytes, as `<txid>i<index>`.
pub fn inscription_id_field(value: &[u8]) -> Option<String> {
  if value.len() < 32 || value.len() > 36 {
    return None;
  }
  let (txid, index) = value.split_at(32);
  if let Some(last) = index.last()
    && index.len() != 4
    && *last == 0
  {
    return None;
  }
  let mut le = [0u8; 4];
  le[..index.len()].copy_from_slice(index);
  let txid: String = txid.iter().rev().map(|b| format!("{b:02x}")).collect();
  Some(format!("{txid}i{}", u32::from_le_bytes(le)))
}

/// The reference's `InscriptionParser::parse` over the input-0 scriptSigs of an inscription's
/// transactions, keeping only what a sealing reads: whether it is complete, and its metadata.
pub fn parse_envelope(sig_scripts: &[&[u8]]) -> Envelope {
  let Some(first) = sig_scripts.first() else {
    return Envelope::None;
  };
  let Some(mut push_datas_vec) = decode_push_datas(first) else {
    return Envelope::None;
  };
  if push_datas_vec.len() < 3 || push_datas_vec[0] != b"ord" {
    return Envelope::None;
  }
  let Some(mut npieces) = push_data_to_number(&push_datas_vec[1]) else {
    return Envelope::None;
  };
  if npieces == 0 {
    return Envelope::None;
  }
  let mut start = 3usize;
  let mut rest = &sig_scripts[..];
  loop {
    let push_datas = &push_datas_vec[start..];
    let mut i = 0usize;
    loop {
      if npieces == 0 {
        let mut metadata: Vec<Vec<u8>> = Vec::new();
        let mut delegate: Option<Vec<u8>> = None;
        for item in push_datas[i..].chunks(2) {
          if let [key, value] = item {
            if key.len() != 1 {
              break;
            }
            if key[0] == 5 {
              metadata.push(value.clone());
            }
            if key[0] == 11 && delegate.is_none() {
              delegate = Some(value.clone());
            }
          }
        }
        return Envelope::Complete { metadata: (!metadata.is_empty()).then(|| metadata.concat()), delegate };
      }
      if push_datas.len() - i < 2 {
        break;
      }
      let Some(next) = push_data_to_number(&push_datas[i]) else {
        break;
      };
      if next != npieces - 1 {
        break;
      }
      i += 2;
      npieces -= 1;
    }
    if rest.len() <= 1 {
      return Envelope::Partial;
    }
    rest = &rest[1..];
    push_datas_vec = match decode_push_datas(rest[0]) {
      Some(p) => p,
      None => return Envelope::None,
    };
    if push_datas_vec.len() < 2 {
      return Envelope::None;
    }
    match push_data_to_number(&push_datas_vec[0]) {
      Some(next) if next == npieces - 1 => {}
      _ => return Envelope::None,
    }
    start = 0;
  }
}

/// The ticker a sealing names: its metadata parsed as CBOR, then the `"BONE"` entry.
pub fn ticker_of_metadata(metadata: Option<&[u8]>) -> Result<SpacedRelic, RelicError> {
  let Some(raw) = metadata else {
    return Err(RelicError::InscriptionMetadataMissing);
  };
  let Ok(value) = ciborium::from_reader::<ciborium::Value, _>(std::io::Cursor::new(raw)) else {
    return Err(RelicError::InscriptionMetadataMissing);
  };
  SpacedRelic::from_metadata(&value).ok_or(RelicError::InvalidMetadata)
}

/// The subsidy bones-ord's `Height::subsidy` gives: Bitcoin's schedule over the rust-dogecoin
/// constants it builds with (50 coins halving every 210,000 blocks). It is the size of the coinbase
/// input in the inscription flow, so it decides where an inscription spent as a fee lands.
pub fn ord_subsidy(height: u64) -> u64 {
  let epoch = height / 210_000;
  if epoch < 33 { (50 * 100_000_000u64) >> epoch } else { 0 }
}

#[cfg(test)]
mod tests;
