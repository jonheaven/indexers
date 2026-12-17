//! Reads over the ord fields for the explorer: the lists behind its
//! Provenance pages (parents, children, galleries, metadata, metaprotocols),
//! and ord's gallery properties and CBOR metadata decoded.
//!
//! Gallery properties are read as ord reads them (`ord/src/properties.rs`):
//! a CBOR map with the gallery under key 0 (items `{0: id, 1: {0: title,
//! 1: traits}, 2: index}`), the gallery's own attributes under 1, and, in the
//! packed form, every item's txid in one byte string under 2. Property
//! encoding `br` is Brotli; any other encoding is not read. An item without
//! an id empties the gallery, as in ord. One case ord refuses and this
//! accepts: an indefinite-length traits map (the CBOR reader here does not
//! say how a map was encoded); no ord tool writes one.

use super::*;
use crate::insc_index::{self as ii, Genesis};
use ciborium::value::Value as Cbor;
use serde_json::Value as Json;

/// Rows read at most from each tree when building the lists.
const SCAN_CAP: usize = 500_000;
/// ord's limits on Brotli-compressed properties.
const MAX_PROPERTIES: usize = 4_000_000;
const MAX_PROPERTIES_RATIO: usize = 30;

#[derive(Debug, Clone, Serialize, Default, PartialEq)]
pub struct Attributes {
  #[serde(skip_serializing_if = "Option::is_none")]
  pub title: Option<String>,
  /// name -> bool, integer, null or text, in the order inscribed
  #[serde(skip_serializing_if = "Vec::is_empty")]
  pub traits: Vec<(String, Json)>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct GalleryItem {
  pub id: String,
  #[serde(flatten)]
  pub attributes: Attributes,
}

#[derive(Debug, Clone, Serialize, Default, PartialEq)]
pub struct OrdProperties {
  #[serde(flatten)]
  pub attributes: Attributes,
  pub gallery: Vec<GalleryItem>,
}

/// One inscription on a Provenance list, with what it is listed for: a
/// parent's child count, a gallery's item count, the metadata's size, or the
/// metaprotocol's name.
#[derive(Debug, Clone, Serialize)]
pub struct ProvenanceEntry {
  pub id: String,
  pub number: Option<u64>,
  pub count: Option<u64>,
  pub label: Option<String>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct ProvenanceLists {
  pub parents: Vec<ProvenanceEntry>,
  pub children: Vec<ProvenanceEntry>,
  pub galleries: Vec<ProvenanceEntry>,
  pub metadata: Vec<ProvenanceEntry>,
  pub metaprotocols: Vec<ProvenanceEntry>,
  /// A tree had more rows than were read.
  pub capped: bool,
}

pub const PROVENANCE_TABS: &[&str] = &["parents", "children", "galleries", "metadata", "metaprotocols"];

impl ProvenanceLists {
  pub fn tab(&self, name: &str) -> Option<&[ProvenanceEntry]> {
    Some(match name {
      "parents" => &self.parents,
      "children" => &self.children,
      "galleries" => &self.galleries,
      "metadata" => &self.metadata,
      "metaprotocols" => &self.metaprotocols,
      _ => return None,
    })
  }
}

/// Every list, each newest first (inscriptions without a number yet first).
pub fn provenance_lists(config: &Config) -> Result<ProvenanceLists> {
  let db = ii::db_of(config)?;
  let fields_tree = db.open_tree("inscription_fields")?;
  let children_tree = db.open_tree("inscription_children")?;
  let genesis = db.open_tree("inscription_genesis")?;
  let mut out = ProvenanceLists::default();

  let mut per_parent: Vec<(String, u64)> = Vec::new();
  let mut rows = 0usize;
  children_tree.for_each_prefix(b"", |k, _| {
    rows += 1;
    if rows > SCAN_CAP {
      out.capped = true;
      return Ok(false);
    }
    let key = String::from_utf8_lossy(k);
    let parent = key.split('|').next().unwrap_or("").to_string();
    match per_parent.last_mut() {
      Some((p, n)) if *p == parent => *n += 1,
      _ => per_parent.push((parent, 1)),
    }
    Ok(true)
  })?;
  out.parents = per_parent.into_iter().map(|(id, n)| ProvenanceEntry { id, number: None, count: Some(n), label: None }).collect();

  let mut rows = 0usize;
  fields_tree.for_each_prefix(b"", |k, v| {
    rows += 1;
    if rows > SCAN_CAP {
      out.capped = true;
      return Ok(false);
    }
    let id = String::from_utf8_lossy(k).into_owned();
    let Ok(f) = bincode::deserialize::<InscriptionFields>(v) else { return Ok(true) };
    let entry = |count: Option<u64>, label: Option<String>| ProvenanceEntry { id: id.clone(), number: None, count, label };
    if !f.parents.is_empty() {
      out.children.push(entry(Some(f.parents.len() as u64), None));
    }
    if f.is_gallery() {
      out.galleries.push(entry(ord_properties(&f).map(|p| p.gallery.len() as u64), None));
    }
    if let Some(m) = &f.metadata {
      out.metadata.push(entry(Some(m.len() as u64), None));
    }
    if let Some(p) = &f.metaprotocol {
      out.metaprotocols.push(entry(None, Some(p.clone())));
    }
    Ok(true)
  })?;

  for list in [&mut out.parents, &mut out.children, &mut out.galleries, &mut out.metadata, &mut out.metaprotocols] {
    let ids: Vec<&str> = list.iter().map(|e| e.id.as_str()).collect();
    let mut numbers = Vec::with_capacity(ids.len());
    for chunk in ids.chunks(4096) {
      for raw in genesis.multi_get(chunk)? {
        numbers.push(raw.map(|r| bincode::deserialize::<Genesis>(r.as_ref()).map(|g| g.number)).transpose()?);
      }
    }
    for (e, n) in list.iter_mut().zip(numbers) {
      e.number = n;
    }
    list.sort_by(|a, b| b.number.unwrap_or(u64::MAX).cmp(&a.number.unwrap_or(u64::MAX)).then(b.id.cmp(&a.id)));
  }
  Ok(out)
}

/// Number, height, time and kinds of these inscriptions, in the same order
/// (for showing them as tiles).
pub fn listed_inscriptions(config: &Config, ids: &[String]) -> Result<Vec<ii::ListedInscription>> {
  let genesis = ii::db_of(config)?.open_tree("inscription_genesis")?;
  let raws = genesis.multi_get(ids)?;
  let mut out = Vec::with_capacity(ids.len());
  for (id, raw) in ids.iter().zip(raws) {
    let g: Option<Genesis> = raw.map(|r| bincode::deserialize(r.as_ref())).transpose()?;
    out.push(ii::ListedInscription {
      id: id.clone(),
      number: g.as_ref().map(|g| g.number),
      height: g.as_ref().map(|g| g.height).unwrap_or(0),
      time: g.as_ref().map(|g| g.time).unwrap_or(0),
      kinds: g.map(|g| g.kinds).unwrap_or(0),
    });
  }
  Ok(out)
}

/// An inscription's gallery and attributes, if its properties read as ord
/// reads them.
pub fn ord_properties(fields: &InscriptionFields) -> Option<OrdProperties> {
  let raw = fields.properties.as_deref()?;
  let cbor = match fields.property_encoding.as_deref() {
    None => raw.to_vec(),
    Some("br") => brotli_bounded(raw, raw.len().saturating_mul(MAX_PROPERTIES_RATIO).min(MAX_PROPERTIES))?,
    Some(_) => return None,
  };
  Some(decode_properties(&cbor))
}

fn brotli_bounded(input: &[u8], max: usize) -> Option<Vec<u8>> {
  use std::io::Read;
  let mut reader = brotli_decompressor::Decompressor::new(input, 4096);
  let mut out = Vec::new();
  let mut buf = [0u8; 4096];
  loop {
    let n = reader.read(&mut buf).ok()?;
    if n == 0 {
      return Some(out);
    }
    if out.len() + n > max {
      return None;
    }
    out.extend_from_slice(&buf[..n]);
  }
}

fn map_get(map: &[(Cbor, Cbor)], key: u64) -> Option<&Cbor> {
  map.iter().find(|(k, _)| k.as_integer().and_then(|i| u64::try_from(i).ok()) == Some(key)).map(|(_, v)| v)
}

fn read_attributes(v: Option<&Cbor>) -> Option<Attributes> {
  let Some(v) = v else { return Some(Attributes::default()) };
  let map = v.as_map()?;
  let title = match map_get(map, 0) {
    None | Some(Cbor::Null) => None,
    Some(Cbor::Text(t)) => Some(t.clone()),
    Some(_) => return None,
  };
  let mut traits = Vec::new();
  if let Some(t) = map_get(map, 1) {
    for (k, v) in t.as_map()? {
      let Cbor::Text(name) = k else { return None };
      // ord refuses a repeated trait name (DuplicateTrait).
      if traits.iter().any(|(n, _)| n == name) {
        return None;
      }
      let value = match v {
        Cbor::Bool(b) => Json::Bool(*b),
        Cbor::Null => Json::Null,
        Cbor::Text(s) => Json::String(s.clone()),
        Cbor::Integer(i) => Json::from(i64::try_from(i128::from(*i)).ok()?),
        _ => return None,
      };
      traits.push((name.clone(), value));
    }
  }
  Some(Attributes { title, traits })
}

/// ord's `Properties::from_cbor`: anything that does not decode gives no
/// gallery and no attributes.
pub fn decode_properties(cbor: &[u8]) -> OrdProperties {
  let Ok(Cbor::Map(top)) = ciborium::de::from_reader::<Cbor, _>(cbor) else { return OrdProperties::default() };
  let read = || -> Option<OrdProperties> {
    let attributes = read_attributes(map_get(&top, 1))?;
    let txids: &[u8] = match map_get(&top, 2) {
      None => &[],
      Some(Cbor::Bytes(b)) => b,
      Some(_) => return None,
    };
    // As ord: each item's own id, replaced for the first items by the packed
    // txids (with the item's index); an id that does not decode fails the
    // whole read, and an item left without an id empties the gallery.
    let mut packed = txids.chunks_exact(32);
    let mut gallery = Vec::new();
    let mut complete = true;
    if let Some(items) = map_get(&top, 0) {
      for item in items.as_array()? {
        let map = item.as_map()?;
        let attributes = read_attributes(map_get(map, 1))?;
        let index = match map_get(map, 2) {
          None | Some(Cbor::Null) => 0,
          Some(Cbor::Integer(n)) => u32::try_from(i128::from(*n)).ok()?,
          Some(_) => return None,
        };
        let own = match map_get(map, 0) {
          None | Some(Cbor::Null) => None,
          Some(Cbor::Bytes(b)) => Some(decode_inscription_id_field(b)?),
          Some(_) => return None,
        };
        let id = match packed.next() {
          Some(txid) => {
            let mut v = txid.to_vec();
            let le = index.to_le_bytes();
            v.extend_from_slice(&le[..4 - le.iter().rev().take_while(|b| **b == 0).count()]);
            decode_inscription_id_field(&v)
          }
          None => own,
        };
        match id {
          Some(id) => gallery.push(GalleryItem { id, attributes }),
          None => complete = false,
        }
      }
    }
    if !complete {
      gallery.clear();
    }
    Some(OrdProperties { attributes, gallery })
  };
  read().unwrap_or_default()
}

/// Metadata (CBOR in ord) as JSON for showing: byte strings as hex, map keys
/// as text. None if it is not one CBOR value.
pub fn cbor_to_json(bytes: &[u8]) -> Option<Json> {
  fn conv(v: &Cbor, depth: usize) -> Json {
    if depth > 32 {
      return Json::Null;
    }
    match v {
      Cbor::Integer(i) => {
        let i = i128::from(*i);
        i64::try_from(i).map(Json::from).unwrap_or_else(|_| Json::String(i.to_string()))
      }
      Cbor::Bytes(b) => Json::String(format!("0x{}", hex::encode(b))),
      Cbor::Float(f) => serde_json::Number::from_f64(*f).map(Json::Number).unwrap_or(Json::Null),
      Cbor::Text(s) => Json::String(s.clone()),
      Cbor::Bool(b) => Json::Bool(*b),
      Cbor::Null => Json::Null,
      Cbor::Tag(_, inner) => conv(inner, depth + 1),
      Cbor::Array(a) => Json::Array(a.iter().map(|x| conv(x, depth + 1)).collect()),
      Cbor::Map(m) => Json::Object(
        m.iter()
          .map(|(k, v)| {
            let key = match conv(k, depth + 1) {
              Json::String(s) => s,
              other => other.to_string(),
            };
            (key, conv(v, depth + 1))
          })
          .collect(),
      ),
      _ => Json::Null,
    }
  }
  let v: Cbor = ciborium::de::from_reader(bytes).ok()?;
  Some(conv(&v, 0))
}

#[cfg(test)]
mod tests {
  use super::*;

  fn id_bytes(n: u8, index: u32) -> Vec<u8> {
    let mut v = vec![n; 32];
    let le = index.to_le_bytes();
    let keep = 4 - le.iter().rev().take_while(|b| **b == 0).count();
    v.extend_from_slice(&le[..keep]);
    v
  }

  fn enc(v: &Cbor) -> Vec<u8> {
    let mut out = Vec::new();
    ciborium::ser::into_writer(v, &mut out).unwrap();
    out
  }

  fn int(n: u64) -> Cbor {
    Cbor::Integer(n.into())
  }

  #[test]
  fn inline_gallery_with_titles_and_traits() {
    let props = Cbor::Map(vec![
      (
        int(0),
        Cbor::Array(vec![
          Cbor::Map(vec![(int(0), Cbor::Bytes(id_bytes(0xaa, 0)))]),
          Cbor::Map(vec![
            (int(0), Cbor::Bytes(id_bytes(0xbb, 1))),
            (
              int(1),
              Cbor::Map(vec![
                (int(0), Cbor::Text("Doge #2".into())),
                (int(1), Cbor::Map(vec![(Cbor::Text("eyes".into()), Cbor::Text("laser".into())), (Cbor::Text("rare".into()), Cbor::Bool(true))])),
              ]),
            ),
          ]),
        ]),
      ),
      (int(1), Cbor::Map(vec![(int(0), Cbor::Text("Much gallery".into()))])),
    ]);
    let p = decode_properties(&enc(&props));
    assert_eq!(p.attributes.title.as_deref(), Some("Much gallery"));
    assert_eq!(p.gallery.len(), 2);
    assert_eq!(p.gallery[0].id, format!("{}i0", "aa".repeat(32)));
    assert_eq!(p.gallery[1].id, format!("{}i1", "bb".repeat(32)));
    assert_eq!(p.gallery[1].attributes.title.as_deref(), Some("Doge #2"));
    assert_eq!(p.gallery[1].attributes.traits, vec![("eyes".into(), Json::String("laser".into())), ("rare".into(), Json::Bool(true))]);
  }

  #[test]
  fn packed_gallery_takes_ids_from_the_txid_string() {
    let mut txids = vec![0x11u8; 32];
    txids.extend(vec![0x22u8; 32]);
    let props = Cbor::Map(vec![
      (int(0), Cbor::Array(vec![Cbor::Map(vec![]), Cbor::Map(vec![(int(2), int(3))])])),
      (int(2), Cbor::Bytes(txids)),
    ]);
    let p = decode_properties(&enc(&props));
    assert_eq!(p.gallery.iter().map(|g| g.id.clone()).collect::<Vec<_>>(), vec![format!("{}i0", "11".repeat(32)), format!("{}i3", "22".repeat(32))]);
  }

  #[test]
  fn an_item_without_an_id_empties_the_gallery_and_bad_cbor_gives_nothing() {
    let props = Cbor::Map(vec![(int(0), Cbor::Array(vec![Cbor::Map(vec![(int(0), Cbor::Bytes(id_bytes(1, 0)))]), Cbor::Map(vec![])]))]);
    assert!(decode_properties(&enc(&props)).gallery.is_empty());
    assert_eq!(decode_properties(&[0xff, 0x00]), OrdProperties::default());
  }

  #[test]
  fn brotli_properties_are_read_and_other_encodings_are_not() {
    let props = Cbor::Map(vec![(int(0), Cbor::Array(vec![Cbor::Map(vec![(int(0), Cbor::Bytes(id_bytes(7, 0)))])]))]);
    let raw = enc(&props);
    // A Brotli stream of one uncompressed meta-block holding `raw`.
    let compressed = brotli_store(&raw);
    let f = InscriptionFields { properties: Some(compressed), property_encoding: Some("br".into()), ..Default::default() };
    assert_eq!(ord_properties(&f).unwrap().gallery.len(), 1);
    let f = InscriptionFields { properties: Some(raw.clone()), property_encoding: Some("gzip".into()), ..Default::default() };
    assert!(ord_properties(&f).is_none());
    let f = InscriptionFields { properties: Some(raw), ..Default::default() };
    assert_eq!(ord_properties(&f).unwrap().gallery.len(), 1);
  }

  /// The smallest valid Brotli stream for `data` (< 64 KiB): window 16, one
  /// uncompressed meta-block, then an empty last block.
  fn brotli_store(data: &[u8]) -> Vec<u8> {
    struct Bits {
      out: Vec<u8>,
      acc: u64,
      n: u32,
    }
    impl Bits {
      fn put(&mut self, v: u64, bits: u32) {
        self.acc |= v << self.n;
        self.n += bits;
        while self.n >= 8 {
          self.out.push(self.acc as u8);
          self.acc >>= 8;
          self.n -= 8;
        }
      }
      fn align(&mut self) {
        if self.n > 0 {
          self.out.push(self.acc as u8);
          self.acc = 0;
          self.n = 0;
        }
      }
    }
    let mut b = Bits { out: Vec::new(), acc: 0, n: 0 };
    b.put(0, 1); // WBITS = 16
    b.put(0, 1); // ISLAST = 0
    b.put(0, 2); // MNIBBLES = 4
    b.put((data.len() - 1) as u64, 16); // MLEN - 1
    b.put(1, 1); // ISUNCOMPRESSED
    b.align();
    b.out.extend_from_slice(data);
    b.put(1, 1); // ISLAST
    b.put(1, 1); // ISLASTEMPTY
    b.align();
    b.out
  }

  #[test]
  fn a_repeated_trait_name_fails_the_read_as_in_ord() {
    let traits = Cbor::Map(vec![(Cbor::Text("eyes".into()), Cbor::Text("laser".into())), (Cbor::Text("eyes".into()), Cbor::Text("blue".into()))]);
    let props = Cbor::Map(vec![
      (int(0), Cbor::Array(vec![Cbor::Map(vec![(int(0), Cbor::Bytes(id_bytes(9, 0)))])])),
      (int(1), Cbor::Map(vec![(int(0), Cbor::Text("x".into())), (int(1), traits)])),
    ]);
    assert_eq!(decode_properties(&enc(&props)), OrdProperties::default());
  }

  #[test]
  fn metadata_reads_as_json() {
    let m = Cbor::Map(vec![(Cbor::Text("name".into()), Cbor::Text("doge".into())), (Cbor::Text("n".into()), int(7)), (int(1), Cbor::Bytes(vec![1, 2]))]);
    let j = cbor_to_json(&enc(&m)).unwrap();
    assert_eq!(j, serde_json::json!({ "name": "doge", "n": 7, "1": "0x0102" }));
    assert!(cbor_to_json(&[0xff]).is_none());
  }
}
