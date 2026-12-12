//! Ðalkanes deploy inflation (spec 0.5.1 §4.2.1): exactly one gzip member with nothing after it,
//! read bit by bit after zlib's `puff`. Incomplete Huffman codes are refused except the two cases
//! RFC 1951 allows (one used symbol of length 1; a distance code with no codes). No library decides
//! a deploy: `flate2` and `zlib-rs` disagree with each other on incomplete codes.

/// One past the code cap (§4.2 step 4): a stream that would write more is refused.
pub const MAX_OUT: usize = 524_289;

const MAXBITS: usize = 15;
const MAXLCODES: usize = 286;
const MAXDCODES: usize = 30;
const FIXLCODES: usize = 288;

struct State<'a> {
  inp: &'a [u8],
  pos: usize,
  bitbuf: u32,
  bitcnt: u32,
  out: Vec<u8>,
}

impl State<'_> {
  fn bits(&mut self, need: u32) -> Option<u32> {
    let mut val = self.bitbuf as u64;
    while self.bitcnt < need {
      let b = *self.inp.get(self.pos)?;
      self.pos += 1;
      val |= (b as u64) << self.bitcnt;
      self.bitcnt += 8;
    }
    self.bitbuf = (val >> need) as u32;
    self.bitcnt -= need;
    Some((val & ((1u64 << need) - 1)) as u32)
  }
  fn put(&mut self, b: u8) -> Option<()> {
    if self.out.len() >= MAX_OUT {
      return None;
    }
    self.out.push(b);
    Some(())
  }
}

struct Huffman {
  count: [u16; MAXBITS + 1],
  symbol: Vec<u16>,
}

/// Builds a canonical code from lengths. Returns the code and `left`: 0 complete, > 0 incomplete,
/// < 0 over-subscribed (puff's `construct`).
fn construct(lengths: &[u16]) -> (Huffman, i32) {
  let mut h = Huffman { count: [0; MAXBITS + 1], symbol: vec![0; lengths.len()] };
  for &l in lengths {
    h.count[l as usize] += 1;
  }
  if h.count[0] as usize == lengths.len() {
    return (h, 0);
  }
  let mut left: i32 = 1;
  for len in 1..=MAXBITS {
    left <<= 1;
    left -= h.count[len] as i32;
    if left < 0 {
      return (h, left);
    }
  }
  let mut offs = [0u16; MAXBITS + 1];
  for len in 1..MAXBITS {
    offs[len + 1] = offs[len] + h.count[len];
  }
  for (sym, &l) in lengths.iter().enumerate() {
    if l != 0 {
      h.symbol[offs[l as usize] as usize] = sym as u16;
      offs[l as usize] += 1;
    }
  }
  (h, left)
}

fn decode(s: &mut State, h: &Huffman) -> Option<usize> {
  let (mut code, mut first, mut index) = (0i32, 0i32, 0i32);
  for len in 1..=MAXBITS {
    code |= s.bits(1)? as i32;
    let count = h.count[len] as i32;
    if code - count < first {
      return Some(h.symbol[(index + (code - first)) as usize] as usize);
    }
    index += count;
    first += count;
    first <<= 1;
    code <<= 1;
  }
  None // ran out of codes: an incomplete code's empty slot
}

const LBASE: [u16; 29] = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];
const LEXT: [u16; 29] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
const DBASE: [u16; 30] = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577];
const DEXT: [u16; 30] = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];

fn codes(s: &mut State, lencode: &Huffman, distcode: &Huffman) -> Option<()> {
  loop {
    let symbol = decode(s, lencode)?;
    if symbol < 256 {
      s.put(symbol as u8)?;
    } else if symbol == 256 {
      return Some(());
    } else {
      let symbol = symbol - 257;
      if symbol >= 29 {
        return None; // 286, 287
      }
      let len = LBASE[symbol] as usize + s.bits(LEXT[symbol] as u32)? as usize;
      let ds = decode(s, distcode)?;
      if ds >= 30 {
        return None; // 30, 31
      }
      let dist = DBASE[ds] as usize + s.bits(DEXT[ds] as u32)? as usize;
      if dist > s.out.len() {
        return None;
      }
      for _ in 0..len {
        let b = s.out[s.out.len() - dist];
        s.put(b)?;
      }
    }
  }
}

fn stored(s: &mut State) -> Option<()> {
  s.bitbuf = 0;
  s.bitcnt = 0;
  let h = s.inp.get(s.pos..s.pos + 4)?;
  let len = u16::from_le_bytes([h[0], h[1]]);
  let nlen = u16::from_le_bytes([h[2], h[3]]);
  if len != !nlen {
    return None;
  }
  s.pos += 4;
  let data = s.inp.get(s.pos..s.pos + len as usize)?;
  s.pos += len as usize;
  for &b in data {
    s.put(b)?;
  }
  Some(())
}

fn fixed(s: &mut State) -> Option<()> {
  let mut lengths = [0u16; FIXLCODES];
  for (i, l) in lengths.iter_mut().enumerate() {
    *l = match i {
      0..=143 => 8,
      144..=255 => 9,
      256..=279 => 7,
      _ => 8,
    };
  }
  let (lencode, _) = construct(&lengths);
  let (distcode, _) = construct(&[5u16; MAXDCODES]);
  codes(s, &lencode, &distcode)
}

const ORDER: [usize; 19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];

fn dynamic(s: &mut State) -> Option<()> {
  let nlen = s.bits(5)? as usize + 257;
  let ndist = s.bits(5)? as usize + 1;
  let ncode = s.bits(4)? as usize + 4;
  if nlen > MAXLCODES || ndist > MAXDCODES {
    return None;
  }
  let mut lengths = [0u16; MAXLCODES + MAXDCODES];
  for &o in ORDER.iter().take(ncode) {
    lengths[o] = s.bits(3)? as u16;
  }
  let (lencode, err) = construct(&lengths[..19]);
  if err != 0 {
    return None; // the code-length code must be complete
  }
  let mut index = 0;
  while index < nlen + ndist {
    let symbol = decode(s, &lencode)?;
    if symbol < 16 {
      lengths[index] = symbol as u16;
      index += 1;
    } else {
      let (len, rep) = match symbol {
        16 => {
          if index == 0 {
            return None;
          }
          (lengths[index - 1], 3 + s.bits(2)? as usize)
        }
        17 => (0, 3 + s.bits(3)? as usize),
        _ => (0, 11 + s.bits(7)? as usize),
      };
      if index + rep > nlen + ndist {
        return None;
      }
      for _ in 0..rep {
        lengths[index] = len;
        index += 1;
      }
    }
  }
  if lengths[256] == 0 {
    return None;
  }
  let (lencode, err) = construct(&lengths[..nlen]);
  if err < 0 || (err > 0 && nlen != lencode.count[0] as usize + lencode.count[1] as usize) {
    return None;
  }
  let (distcode, err) = construct(&lengths[nlen..nlen + ndist]);
  if err < 0 || (err > 0 && ndist != distcode.count[0] as usize + distcode.count[1] as usize) {
    return None;
  }
  codes(s, &lencode, &distcode)
}

/// A raw deflate stream from `inp`: the output and the index of the first byte after the stream.
pub fn inflate_raw(inp: &[u8]) -> Option<(Vec<u8>, usize)> {
  let mut s = State { inp, pos: 0, bitbuf: 0, bitcnt: 0, out: Vec::new() };
  loop {
    let last = s.bits(1)?;
    match s.bits(2)? {
      0 => stored(&mut s)?,
      1 => fixed(&mut s)?,
      2 => dynamic(&mut s)?,
      _ => return None,
    }
    if last == 1 {
      break;
    }
  }
  // bits left in the last byte are ignored
  Some((s.out, s.pos))
}

pub fn crc32(data: &[u8]) -> u32 {
  let mut c = 0xffff_ffffu32;
  for &b in data {
    c ^= b as u32;
    for _ in 0..8 {
      c = if c & 1 != 0 { (c >> 1) ^ 0xedb8_8320 } else { c >> 1 };
    }
  }
  !c
}

/// One gzip member (RFC 1952) whose trailer is the last 8 bytes of `p` (§4.2.1).
pub fn gunzip(p: &[u8]) -> Option<Vec<u8>> {
  if p.len() < 10 || p[0] != 0x1f || p[1] != 0x8b || p[2] != 8 || p[3] & 0xe0 != 0 {
    return None;
  }
  let flg = p[3];
  let mut i = 10;
  if flg & 0x04 != 0 {
    let x = p.get(i..i + 2)?;
    i += 2 + u16::from_le_bytes([x[0], x[1]]) as usize;
    if i > p.len() {
      return None;
    }
  }
  for bit in [0x08u8, 0x10] {
    if flg & bit != 0 {
      let z = p.get(i..)?.iter().position(|&b| b == 0)?;
      i += z + 1;
    }
  }
  if flg & 0x02 != 0 {
    let x = p.get(i..i + 2)?;
    if u16::from_le_bytes([x[0], x[1]]) != (crc32(&p[..i]) & 0xffff) as u16 {
      return None;
    }
    i += 2;
  }
  let (out, used) = inflate_raw(p.get(i..)?)?;
  let t = i + used;
  if p.len() != t + 8 {
    return None;
  }
  let crc = u32::from_le_bytes(p[t..t + 4].try_into().ok()?);
  let isize = u32::from_le_bytes(p[t + 4..t + 8].try_into().ok()?);
  if crc != crc32(&out) || isize != out.len() as u32 {
    return None;
  }
  Some(out)
}

#[cfg(test)]
mod tests {
  /// vectors/deflate.json (spec 0.5.1 §4.2.1).
  #[test]
  fn deflate_vectors() {
    let v: serde_json::Value = serde_json::from_str(include_str!("vectors/deflate.json")).unwrap();
    for c in v["cases"].as_array().unwrap() {
      let name = c["name"].as_str().unwrap();
      let gz = hex::decode(c["gzip_hex"].as_str().unwrap()).unwrap();
      let got = super::gunzip(&gz);
      assert_eq!(got.is_some(), c["inflates"].as_bool().unwrap(), "{name}");
      if let (Some(g), Some(h)) = (&got, c["output_hex"].as_str()) {
        assert_eq!(hex::encode(g), h, "{name}");
      }
    }
  }
}
