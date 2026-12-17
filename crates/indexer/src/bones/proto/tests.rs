//! The reference's tests (bones-ord `src/relics/keepsake.rs` and `src/relics/pool.rs`), run against
//! this port. The Keepsake tests build rust-bitcoin transactions; a small stand-in for those types
//! keeps them as written.

use super::*;

fn default<T: Default>() -> T {
  Default::default()
}

pub mod opcodes {
  pub mod all {
    #[derive(Clone, Copy)]
    pub struct Op(pub u8);
    impl Op {
      pub fn to_u8(self) -> u8 {
        self.0
      }
    }
    pub const OP_RETURN: Op = Op(0x6a);
    pub const OP_PUSHNUM_14: Op = Op(0x5e);
    pub const OP_PUSHNUM_1: Op = Op(0x51);
    pub const OP_VERIFY: Op = Op(0x69);
    pub const OP_PUSHBYTES_4: Op = Op(0x04);
    pub const OP_PUSHBYTES_9: Op = Op(0x09);
  }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Script(Vec<u8>);
impl Script {
  pub fn new() -> Self {
    Script(Vec::new())
  }
  pub fn into_bytes(self) -> Vec<u8> {
    self.0
  }
}
impl From<Vec<u8>> for Script {
  fn from(v: Vec<u8>) -> Self {
    Script(v)
  }
}

pub mod script {
  pub struct Builder(Vec<u8>);
  impl Builder {
    pub fn new() -> Self {
      Builder(Vec::new())
    }
    pub fn push_opcode(mut self, op: super::opcodes::all::Op) -> Self {
      self.0.push(op.0);
      self
    }
    pub fn push_slice(mut self, data: &[u8]) -> Self {
      super::push_slice(&mut self.0, data);
      self
    }
    pub fn into_script(self) -> super::Script {
      super::Script(self.0)
    }
  }
}

pub struct PackedLockTime;
impl PackedLockTime {
  pub const ZERO: PackedLockTime = PackedLockTime;
}
pub struct OutPoint;
impl OutPoint {
  pub fn null() -> Self {
    OutPoint
  }
}
pub struct Sequence;
impl Sequence {
  pub const ENABLE_RBF_NO_LOCKTIME: Sequence = Sequence;
}
pub struct Witness;
impl Witness {
  pub fn new() -> Self {
    Witness
  }
}
#[allow(dead_code)]
pub struct TxIn {
  pub previous_output: OutPoint,
  pub script_sig: Script,
  pub sequence: Sequence,
  pub witness: Witness,
}
pub struct TxOut {
  pub script_pubkey: Script,
  #[allow(dead_code)]
  pub value: u64,
}
#[allow(dead_code)]
pub struct Transaction {
  pub input: Vec<TxIn>,
  pub output: Vec<TxOut>,
  pub lock_time: PackedLockTime,
  pub version: i32,
}

fn scripts(tx: &Transaction) -> Vec<Vec<u8>> {
  tx.output.iter().map(|o| o.script_pubkey.0.clone()).collect()
}
fn decipher_tx(tx: &Transaction) -> Option<RelicArtifact> {
  Keepsake::decipher(&scripts(tx))
}
fn payload_tx(tx: &Transaction) -> Option<Payload> {
  Keepsake::payload(&scripts(tx))
}

// ---- keepsake.rs tests


  pub(crate) fn relic_id(tx: u32) -> RelicId {
    RelicId { block: 1, tx }
  }

  fn decipher(integers: &[u128]) -> RelicArtifact {
    let payload = payload(integers);

    let payload = payload.as_slice().try_into().unwrap();

    decipher_tx(&Transaction {
      input: Vec::new(),
      output: vec![TxOut {
        script_pubkey: script::Builder::new()
          .push_opcode(opcodes::all::OP_RETURN)
          .push_opcode(opcodes::all::OP_PUSHNUM_14)
          .push_slice(payload)
          .into_script(),
        value: 0,
      }],
      lock_time: PackedLockTime::ZERO,
      version: 2,
    })
    .unwrap()
  }

  fn payload(integers: &[u128]) -> Vec<u8> {
    let mut payload = Vec::new();

    for integer in integers {
      payload.extend(varint::encode(*integer));
    }

    payload
  }

  #[test]
  fn decipher_returns_none_if_first_opcode_is_malformed() {
    assert_eq!(
      decipher_tx(&Transaction {
        input: Vec::new(),
        output: vec![TxOut {
          script_pubkey: Script::from(vec![opcodes::all::OP_PUSHBYTES_4.to_u8()]),
          value: 0,
        }],
        lock_time: PackedLockTime::ZERO,
        version: 2,
      }),
      None,
    );
  }

  #[test]
  fn deciphering_transaction_with_no_outputs_returns_none() {
    assert_eq!(
      decipher_tx(&Transaction {
        input: Vec::new(),
        output: Vec::new(),
        lock_time: PackedLockTime::ZERO,
        version: 2,
      }),
      None,
    );
  }

  #[test]
  fn deciphering_transaction_with_non_op_return_output_returns_none() {
    assert_eq!(
      decipher_tx(&Transaction {
        input: Vec::new(),
        output: vec![TxOut {
          script_pubkey: script::Builder::new().push_slice(&[]).into_script(),
          value: 0
        }],
        lock_time: PackedLockTime::ZERO,
        version: 2,
      }),
      None,
    );
  }

  #[test]
  fn deciphering_transaction_with_bare_op_return_returns_none() {
    assert_eq!(
      decipher_tx(&Transaction {
        input: Vec::new(),
        output: vec![TxOut {
          script_pubkey: script::Builder::new()
            .push_opcode(opcodes::all::OP_RETURN)
            .into_script(),
          value: 0
        }],
        lock_time: PackedLockTime::ZERO,
        version: 2,
      }),
      None,
    );
  }

  #[test]
  fn deciphering_transaction_with_non_matching_op_return_returns_none() {
    assert_eq!(
      decipher_tx(&Transaction {
        input: Vec::new(),
        output: vec![TxOut {
          script_pubkey: script::Builder::new()
            .push_opcode(opcodes::all::OP_RETURN)
            .push_slice(b"FOOO")
            .into_script(),
          value: 0
        }],
        lock_time: PackedLockTime::ZERO,
        version: 2,
      }),
      None,
    );
  }

  #[test]
  fn deciphering_valid_runestone_with_invalid_script_postfix_returns_invalid_payload() {
    let mut script_pubkey = script::Builder::new()
      .push_opcode(opcodes::all::OP_RETURN)
      .push_opcode(opcodes::all::OP_PUSHNUM_14)
      .into_script()
      .into_bytes();

    script_pubkey.push(opcodes::all::OP_PUSHBYTES_4.to_u8());

    assert_eq!(
      payload_tx(&Transaction {
        input: Vec::new(),
        output: vec![TxOut {
          script_pubkey: Script::from(script_pubkey),
          value: 0,
        }],
        lock_time: PackedLockTime::ZERO,
        version: 2,
      }),
      Some(Payload::Invalid(RelicFlaw::InvalidScript))
    );
  }

  #[test]
  fn deciphering_runestone_with_truncated_varint_succeeds() {
    decipher_tx(&Transaction {
      input: Vec::new(),
      output: vec![TxOut {
        script_pubkey: script::Builder::new()
          .push_opcode(opcodes::all::OP_RETURN)
          .push_opcode(opcodes::all::OP_PUSHNUM_14)
          .push_slice(&[128])
          .into_script(),
        value: 0,
      }],
      lock_time: PackedLockTime::ZERO,
      version: 2,
    })
    .unwrap();
  }

  #[test]
  fn outputs_with_non_pushdata_opcodes_are_cenotaph() {
    assert_eq!(
      decipher_tx(&Transaction {
        input: Vec::new(),
        output: vec![
          TxOut {
            script_pubkey: script::Builder::new()
              .push_opcode(opcodes::all::OP_RETURN)
              .push_opcode(opcodes::all::OP_PUSHNUM_14)
              .push_opcode(opcodes::all::OP_VERIFY)
              .push_slice(&[0])
              .push_slice(varint::encode(1).as_slice().try_into().unwrap())
              .push_slice(varint::encode(1).as_slice().try_into().unwrap())
              .push_slice(&[2, 0])
              .into_script(),
            value: 0,
          },
          TxOut {
            script_pubkey: script::Builder::new()
              .push_opcode(opcodes::all::OP_RETURN)
              .push_opcode(opcodes::all::OP_PUSHNUM_14)
              .push_slice(&[0])
              .push_slice(varint::encode(1).as_slice().try_into().unwrap())
              .push_slice(varint::encode(2).as_slice().try_into().unwrap())
              .push_slice(&[3, 0])
              .into_script(),
            value: 0,
          },
        ],
        lock_time: PackedLockTime::ZERO,
        version: 2,
      })
      .unwrap(),
      RelicArtifact::Cenotaph(RelicCenotaph {
        flaw: Some(RelicFlaw::Opcode),
      }),
    );
  }

  #[test]
  fn pushnum_opcodes_in_runestone_produce_cenotaph() {
    assert_eq!(
      decipher_tx(&Transaction {
        input: Vec::new(),
        output: vec![TxOut {
          script_pubkey: script::Builder::new()
            .push_opcode(opcodes::all::OP_RETURN)
            .push_opcode(opcodes::all::OP_PUSHNUM_14)
            .push_opcode(opcodes::all::OP_PUSHNUM_1)
            .into_script(),
          value: 0,
        },],
        lock_time: PackedLockTime::ZERO,
        version: 2,
      })
      .unwrap(),
      RelicArtifact::Cenotaph(RelicCenotaph {
        flaw: Some(RelicFlaw::Opcode),
      }),
    );
  }

  #[test]
  fn deciphering_empty_runestone_is_successful() {
    assert_eq!(
      decipher_tx(&Transaction {
        input: Vec::new(),
        output: vec![TxOut {
          script_pubkey: script::Builder::new()
            .push_opcode(opcodes::all::OP_RETURN)
            .push_opcode(opcodes::all::OP_PUSHNUM_14)
            .into_script(),
          value: 0
        }],
        lock_time: PackedLockTime::ZERO,
        version: 2,
      })
      .unwrap(),
      RelicArtifact::Keepsake(Keepsake::default()),
    );
  }

  #[test]
  fn invalid_input_scripts_are_skipped_when_searching_for_runestone() {
    let payload = payload(&[Tag::Pointer.into(), 1]);

    let payload = payload.as_slice().try_into().unwrap();

    let script_pubkey = vec![
      opcodes::all::OP_RETURN.to_u8(),
      opcodes::all::OP_PUSHBYTES_9.to_u8(),
      opcodes::all::OP_PUSHNUM_14.to_u8(),
      opcodes::all::OP_PUSHBYTES_4.to_u8(),
    ];

    assert_eq!(
      decipher_tx(&Transaction {
        input: Vec::new(),
        output: vec![
          TxOut {
            script_pubkey: Script::from(script_pubkey),
            value: 0,
          },
          TxOut {
            script_pubkey: script::Builder::new()
              .push_opcode(opcodes::all::OP_RETURN)
              .push_opcode(opcodes::all::OP_PUSHNUM_14)
              .push_slice(payload)
              .into_script(),
            value: 0,
          },
        ],
        lock_time: PackedLockTime::ZERO,
        version: 2,
      })
      .unwrap(),
      RelicArtifact::Keepsake(Keepsake {
        pointer: Some(1),
        ..default()
      }),
    );
  }

  #[test]
  fn deciphering_non_empty_runestone_is_successful() {
    assert_eq!(
      decipher(&[Tag::Body.into(), 1, 1, 2, 0]),
      RelicArtifact::Keepsake(Keepsake {
        transfers: vec![Transfer {
          id: relic_id(1),
          amount: 2,
          output: 0,
        }],
        ..default()
      }),
    );
  }

  #[test]
  fn decipher_enshrining() {
    assert_eq!(
      decipher(&[
        Tag::Flags.into(),
        Flag::Enshrining.mask(),
        Tag::Body.into(),
        1,
        1,
        2,
        0,
      ]),
      RelicArtifact::Keepsake(Keepsake {
        transfers: vec![Transfer {
          id: relic_id(1),
          amount: 2,
          output: 0,
        }],
        enshrining: Some(Enshrining::default()),
        ..default()
      }),
    );
  }

  #[test]
  fn decipher_etching_with_rune() {
    assert_eq!(
      decipher(&[
        Tag::Flags.into(),
        Flag::Enshrining.mask(),
        Tag::Symbol.into(),
        'R'.into(),
        Tag::Body.into(),
        1,
        1,
        2,
        0,
      ]),
      RelicArtifact::Keepsake(Keepsake {
        transfers: vec![Transfer {
          id: relic_id(1),
          amount: 2,
          output: 0,
        }],
        enshrining: Some(Enshrining {
          symbol: Some('R'),
          ..default()
        }),
        ..default()
      }),
    );
  }

  #[test]
  fn turbo_flag_without_etching_flag_produces_cenotaph() {
    assert_eq!(
      decipher(&[
        Tag::Flags.into(),
        Flag::Turbo.mask(),
        Tag::Body.into(),
        0,
        0,
        0,
        0,
      ]),
      RelicArtifact::Cenotaph(RelicCenotaph {
        flaw: Some(RelicFlaw::UnrecognizedFlag),
      }),
    );
  }

  #[test]
  fn recognized_fields_without_flag_produces_cenotaph() {
    #[track_caller]
    fn case(integers: &[u128]) {
      assert_eq!(
        decipher(integers),
        RelicArtifact::Cenotaph(RelicCenotaph {
          flaw: Some(RelicFlaw::UnrecognizedEvenTag),
        }),
      );
    }

    case(&[Tag::Seed.into(), 0]);
    case(&[Tag::Amount.into(), 0]);
    case(&[Tag::Cap.into(), 0]);
    case(&[Tag::Price.into(), 0]);
    case(&[Tag::Mint.into(), 0]);
    case(&[Tag::SwapInput.into(), 0]);
    case(&[Tag::SwapOutput.into(), 0]);
    case(&[Tag::SwapInputAmount.into(), 0]);
    case(&[Tag::SwapOutputAmount.into(), 0]);

    // case(&[Tag::Flags.into(), Flag::Enshrining.into(), Tag::Cap.into(), 0]);
    // case(&[
    //   Tag::Flags.into(),
    //   Flag::Enshrining.into(),
    //   Tag::Amount.into(),
    //   0,
    // ]);
    // case(&[
    //   Tag::Flags.into(),
    //   Flag::Enshrining.into(),
    //   Tag::OffsetStart.into(),
    //   0,
    // ]);
    // case(&[
    //   Tag::Flags.into(),
    //   Flag::Enshrining.into(),
    //   Tag::OffsetEnd.into(),
    //   0,
    // ]);
    // case(&[
    //   Tag::Flags.into(),
    //   Flag::Enshrining.into(),
    //   Tag::HeightStart.into(),
    //   0,
    // ]);
    // case(&[
    //   Tag::Flags.into(),
    //   Flag::Enshrining.into(),
    //   Tag::HeightEnd.into(),
    //   0,
    // ]);
  }

  // #[test]
  // fn decipher_etching_with_term() {
  //   assert_eq!(
  //     decipher(&[
  //       Tag::Flags.into(),
  //       Flag::Enshrining.mask() | Flag::Terms.mask(),
  //       Tag::OffsetEnd.into(),
  //       4,
  //       Tag::Body.into(),
  //       1,
  //       1,
  //       2,
  //       0
  //     ]),
  //     Artifact::Keepsake(Keepsake {
  //       transfers: vec![Transfer {
  //         id: relic_id(1),
  //         amount: 2,
  //         output: 0,
  //       }],
  //       enshrining: Some(Enshrining {
  //         terms: Some(Terms {
  //           offset: (None, Some(4)),
  //           ..default()
  //         }),
  //         ..default()
  //       }),
  //       ..default()
  //     }),
  //   );
  // }

  // #[test]
  // fn decipher_etching_with_amount() {
  //   assert_eq!(
  //     decipher(&[
  //       Tag::Flags.into(),
  //       Flag::Enshrining.mask() | Flag::Terms.mask(),
  //       Tag::Amount.into(),
  //       4,
  //       Tag::Body.into(),
  //       1,
  //       1,
  //       2,
  //       0
  //     ]),
  //     Artifact::Keepsake(Keepsake {
  //       transfers: vec![Transfer {
  //         id: relic_id(1),
  //         amount: 2,
  //         output: 0,
  //       }],
  //       enshrining: Some(Enshrining {
  //         terms: Some(Terms {
  //           amount: Some(4),
  //           ..default()
  //         }),
  //         ..default()
  //       }),
  //       ..default()
  //     }),
  //   );
  // }

  #[test]
  fn invalid_varint_produces_cenotaph() {
    assert_eq!(
      decipher_tx(&Transaction {
        input: Vec::new(),
        output: vec![TxOut {
          script_pubkey: script::Builder::new()
            .push_opcode(opcodes::all::OP_RETURN)
            .push_opcode(opcodes::all::OP_PUSHNUM_14)
            .push_slice(&[128])
            .into_script(),
          value: 0,
        }],
        lock_time: PackedLockTime::ZERO,
        version: 2,
      })
      .unwrap(),
      RelicArtifact::Cenotaph(RelicCenotaph {
        flaw: Some(RelicFlaw::Varint),
      }),
    );
  }

  #[test]
  fn duplicate_even_tags_produce_cenotaph() {
    assert_eq!(
      decipher(&[
        Tag::Flags.into(),
        Flag::Enshrining.mask(),
        Tag::Seed.into(),
        4,
        Tag::Seed.into(),
        5,
        Tag::Body.into(),
        1,
        1,
        2,
        0,
      ]),
      RelicArtifact::Cenotaph(RelicCenotaph {
        flaw: Some(RelicFlaw::UnrecognizedEvenTag),
      }),
    );
  }

  #[test]
  fn duplicate_odd_tags_are_ignored() {
    assert_eq!(
      decipher(&[
        Tag::Flags.into(),
        Flag::Enshrining.mask(),
        Tag::Symbol.into(),
        'a'.into(),
        Tag::Symbol.into(),
        'b'.into(),
        Tag::Body.into(),
        1,
        1,
        2,
        0,
      ]),
      RelicArtifact::Keepsake(Keepsake {
        transfers: vec![Transfer {
          id: relic_id(1),
          amount: 2,
          output: 0,
        }],
        enshrining: Some(Enshrining {
          symbol: Some('a'),
          ..default()
        }),
        ..default()
      })
    );
  }

  #[test]
  fn unrecognized_odd_tag_is_ignored() {
    assert_eq!(
      decipher(&[Tag::Nop.into(), 100, Tag::Body.into(), 1, 1, 2, 0]),
      RelicArtifact::Keepsake(Keepsake {
        transfers: vec![Transfer {
          id: relic_id(1),
          amount: 2,
          output: 0,
        }],
        ..default()
      }),
    );
  }

  #[test]
  fn runestone_with_unrecognized_even_tag_is_cenotaph() {
    assert_eq!(
      decipher(&[Tag::Cenotaph.into(), 0, Tag::Body.into(), 1, 1, 2, 0]),
      RelicArtifact::Cenotaph(RelicCenotaph {
        flaw: Some(RelicFlaw::UnrecognizedEvenTag),
      }),
    );
  }

  #[test]
  fn runestone_with_unrecognized_flag_is_cenotaph() {
    assert_eq!(
      decipher(&[
        Tag::Flags.into(),
        Flag::Cenotaph.mask(),
        Tag::Body.into(),
        1,
        1,
        2,
        0
      ]),
      RelicArtifact::Cenotaph(RelicCenotaph {
        flaw: Some(RelicFlaw::UnrecognizedFlag),
      }),
    );
  }

  #[test]
  fn runestone_with_edict_id_with_zero_block_and_nonzero_tx_is_cenotaph() {
    assert_eq!(
      decipher(&[Tag::Body.into(), 0, 1, 2, 0, 0, 0]),
      RelicArtifact::Cenotaph(RelicCenotaph {
        flaw: Some(RelicFlaw::TransferRelicId),
      }),
    );
  }

  #[test]
  fn runestone_with_overflowing_edict_id_delta_is_cenotaph() {
    assert_eq!(
      decipher(&[Tag::Body.into(), 1, 0, 0, 0, u64::MAX.into(), 0, 0, 0]),
      RelicArtifact::Cenotaph(RelicCenotaph {
        flaw: Some(RelicFlaw::TransferRelicId),
      }),
    );

    assert_eq!(
      decipher(&[Tag::Body.into(), 1, 1, 0, 0, 0, u64::MAX.into(), 0, 0,]),
      RelicArtifact::Cenotaph(RelicCenotaph {
        flaw: Some(RelicFlaw::TransferRelicId),
      }),
    );
  }

  #[test]
  fn runestone_with_output_over_max_is_cenotaph() {
    assert_eq!(
      decipher(&[Tag::Body.into(), 1, 1, 2, 2, 0, 0]),
      RelicArtifact::Cenotaph(RelicCenotaph {
        flaw: Some(RelicFlaw::TransferOutput),
      }),
    );
  }

  #[test]
  fn tag_with_no_value_is_cenotaph() {
    assert_eq!(
      decipher(&[Tag::Flags.into(), 1, Tag::Flags.into()]),
      RelicArtifact::Cenotaph(RelicCenotaph {
        flaw: Some(RelicFlaw::TruncatedField),
      }),
    );
  }

  #[test]
  fn trailing_integers_in_body_is_cenotaph() {
    let mut integers = vec![Tag::Body.into(), 1, 1, 2, 0];

    for i in 0..4 {
      assert_eq!(
        decipher(&integers),
        if i == 0 {
          RelicArtifact::Keepsake(Keepsake {
            transfers: vec![Transfer {
              id: relic_id(1),
              amount: 2,
              output: 0,
            }],
            ..default()
          })
        } else {
          RelicArtifact::Cenotaph(RelicCenotaph {
            flaw: Some(RelicFlaw::TrailingIntegers),
          })
        }
      );

      integers.push(0);
    }
  }

  #[test]
  fn decipher_etching_with_supply() {
    assert_eq!(
      decipher(&[
        Tag::Flags.into(),
        Flag::Enshrining.mask(),
        Tag::Subsidy.into(),
        1234,
        Tag::Body.into(),
        1,
        1,
        2,
        0,
      ]),
      RelicArtifact::Keepsake(Keepsake {
        transfers: vec![Transfer {
          id: relic_id(1),
          amount: 2,
          output: 0,
        }],
        enshrining: Some(Enshrining {
          subsidy: Some(1234),
          ..default()
        }),
        ..default()
      }),
    );
  }

  // #[test]
  // fn divisibility_above_max_is_ignored() {
  //   assert_eq!(
  //     decipher(&[
  //       Tag::Flags.into(),
  //       Flag::Enshrining.mask(),
  //       Tag::Relic.into(),
  //       4,
  //       Tag::Divisibility.into(),
  //       (Enshrining::MAX_DIVISIBILITY + 1).into(),
  //       Tag::Body.into(),
  //       1,
  //       1,
  //       2,
  //       0,
  //     ]),
  //     RelicArtifact::Keepsake(Keepsake {
  //       transfers: vec![Transfer {
  //         id: relic_id(1),
  //         amount: 2,
  //         output: 0,
  //       }],
  //       enshrining: Some(Enshrining {
  //         relic: Some(Relic(4)),
  //         ..default()
  //       }),
  //       ..default()
  //     }),
  //   );
  // }

  #[test]
  fn symbol_above_max_is_ignored() {
    assert_eq!(
      decipher(&[
        Tag::Flags.into(),
        Flag::Enshrining.mask(),
        Tag::Symbol.into(),
        u128::from(u32::from(char::MAX) + 1),
        Tag::Body.into(),
        1,
        1,
        2,
        0,
      ]),
      RelicArtifact::Keepsake(Keepsake {
        transfers: vec![Transfer {
          id: relic_id(1),
          amount: 2,
          output: 0,
        }],
        enshrining: Some(Enshrining::default()),
        ..default()
      }),
    );
  }

  #[test]
  fn decipher_etching_with_symbol() {
    assert_eq!(
      decipher(&[
        Tag::Flags.into(),
        Flag::Enshrining.mask(),
        Tag::Symbol.into(),
        'a'.into(),
        Tag::Body.into(),
        1,
        1,
        2,
        0,
      ]),
      RelicArtifact::Keepsake(Keepsake {
        transfers: vec![Transfer {
          id: relic_id(1),
          amount: 2,
          output: 0,
        }],
        enshrining: Some(Enshrining {
          symbol: Some('a'),
          ..default()
        }),
        ..default()
      }),
    );
  }

  #[test]
  fn decipher_etching_with_all_etching_tags() {
    assert_eq!(
      decipher(&[
        Tag::Flags.into(),
        Flag::Sealing.mask()
          | Flag::Enshrining.mask()
          | Flag::MintTerms.mask()
          | Flag::Swap.mask()
          | Flag::SwapExactInput.mask()
          | Flag::Release.mask()
          | Flag::Turbo.mask(),
        Tag::Symbol.into(),
        'a'.into(),
        Tag::Subsidy.into(),
        400,
        Tag::Amount.into(),
        100,
        Tag::Cap.into(),
        100_000,
        Tag::Price.into(),
        321,
        Tag::Seed.into(),
        300,
        Tag::SwapHeight.into(),
        400_000,
        Tag::Mint.into(),
        1,
        Tag::Mint.into(),
        5,
        Tag::SwapInput.into(),
        1,
        Tag::SwapInput.into(),
        42,
        Tag::SwapOutput.into(),
        1,
        Tag::SwapOutput.into(),
        43,
        Tag::SwapInputAmount.into(),
        123,
        Tag::SwapOutputAmount.into(),
        456,
        Tag::Pointer.into(),
        0,
        Tag::Claim.into(),
        0,
        Tag::Body.into(),
        1,
        1,
        2,
        0,
      ]),
      RelicArtifact::Keepsake(Keepsake {
        transfers: vec![Transfer {
          id: relic_id(1),
          amount: 2,
          output: 0,
        }],
        sealing: true,
        enshrining: Some(Enshrining {
          symbol: Some('a'),
          subsidy: Some(400),
          mint_terms: Some(MintTerms {
            amount: Some(100),
            cap: Some(100_000),
            price: Some(321),
            seed: Some(300),
            swap_height: Some(400_000),
          }),
          turbo: true,
        }),
        mint: Some(relic_id(5)),
        swap: Some(Swap {
          input: Some(relic_id(42)),
          output: Some(relic_id(43)),
          input_amount: Some(123),
          output_amount: Some(456),
          is_exact_input: true,
        }),
        summoning: None,
        encasing: None,
        release: true,
        pointer: Some(0),
        claim: Some(0),
      }),
    );
  }

  #[test]
  fn recognized_even_etching_fields_produce_cenotaph_if_etching_flag_is_not_set() {
    assert_eq!(
      decipher(&[Tag::Seed.into(), 4]),
      RelicArtifact::Cenotaph(RelicCenotaph {
        flaw: Some(RelicFlaw::UnrecognizedEvenTag),
      }),
    );
  }

  #[test]
  fn decipher_etching_with_min_height_and_symbol() {
    assert_eq!(
      decipher(&[
        Tag::Flags.into(),
        Flag::Enshrining.mask(),
        Tag::Subsidy.into(),
        1234,
        Tag::Symbol.into(),
        'a'.into(),
        Tag::Body.into(),
        1,
        1,
        2,
        0,
      ]),
      RelicArtifact::Keepsake(Keepsake {
        transfers: vec![Transfer {
          id: relic_id(1),
          amount: 2,
          output: 0,
        }],
        enshrining: Some(Enshrining {
          subsidy: Some(1234),
          symbol: Some('a'),
          ..default()
        }),
        ..default()
      }),
    );
  }

  #[test]
  fn tag_values_are_not_parsed_as_tags() {
    assert_eq!(
      decipher(&[
        Tag::Flags.into(),
        Flag::Enshrining.mask(),
        Tag::Symbol.into(),
        Tag::Body.into(),
        Tag::Body.into(),
        1,
        1,
        2,
        0,
      ]),
      RelicArtifact::Keepsake(Keepsake {
        transfers: vec![Transfer {
          id: relic_id(1),
          amount: 2,
          output: 0,
        }],
        enshrining: Some(Enshrining {
          symbol: Some(0.into()),
          ..default()
        }),
        ..default()
      }),
    );
  }

  #[test]
  fn runestone_may_contain_multiple_edicts() {
    assert_eq!(
      decipher(&[Tag::Body.into(), 1, 1, 2, 0, 0, 3, 5, 0]),
      RelicArtifact::Keepsake(Keepsake {
        transfers: vec![
          Transfer {
            id: relic_id(1),
            amount: 2,
            output: 0,
          },
          Transfer {
            id: relic_id(4),
            amount: 5,
            output: 0,
          },
        ],
        ..default()
      }),
    );
  }

  #[test]
  fn runestones_with_invalid_rune_id_blocks_are_cenotaph() {
    assert_eq!(
      decipher(&[Tag::Body.into(), 1, 1, 2, 0, u128::MAX, 1, 0, 0]),
      RelicArtifact::Cenotaph(RelicCenotaph {
        flaw: Some(RelicFlaw::TransferRelicId),
      }),
    );
  }

  #[test]
  fn runestones_with_invalid_rune_id_txs_are_cenotaph() {
    assert_eq!(
      decipher(&[Tag::Body.into(), 1, 1, 2, 0, 1, u128::MAX, 0, 0]),
      RelicArtifact::Cenotaph(RelicCenotaph {
        flaw: Some(RelicFlaw::TransferRelicId),
      }),
    );
  }

  #[test]
  fn keepsakes_recognize_syndicates() {
    assert_eq!(
      decipher(&[
        Tag::Flags.into(),
        Flag::Summoning.mask(),
        Tag::Treasure.into(),
        1,
        Tag::Treasure.into(),
        100,
      ]),
      RelicArtifact::Keepsake(Keepsake {
        summoning: Some(Summoning {
          treasure: Some(relic_id(100)),
          turbo: false,
          ..default()
        }),
        ..default()
      }),
    );
  }

  #[test]
  fn keepsakes_recognize_minimal_syndicates() {
    assert_eq!(
      decipher(&[
        Tag::Flags.into(),
        Flag::Summoning.mask(),
        Tag::Treasure.into(),
        1,
        Tag::Treasure.into(),
        100,
      ]),
      RelicArtifact::Keepsake(Keepsake {
        summoning: Some(Summoning {
          treasure: Some(relic_id(100)),
          turbo: false,
          ..default()
        }),
        ..default()
      }),
    );
  }

  #[test]
  fn keepsake_with_enshrining_and_summoning_is_cenotaph() {
    assert_eq!(
      decipher(&[
        Tag::Flags.into(),
        Flag::Enshrining.mask() | Flag::Summoning.mask(),
        Tag::Treasure.into(),
        1,
        Tag::Treasure.into(),
        100,
      ]),
      RelicArtifact::Cenotaph(RelicCenotaph {
        flaw: Some(RelicFlaw::EnshriningAndSummoning),
      }),
    );
  }

  #[test]
  fn keepsakes_recognize_chests() {
    assert_eq!(
      decipher(&[Tag::Syndicate.into(), 1, Tag::Syndicate.into(), 100,]),
      RelicArtifact::Keepsake(Keepsake {
        encasing: Some(relic_id(100)),
        ..default()
      }),
    );
  }

  #[test]
  fn payload_pushes_are_concatenated() {
    assert_eq!(
      decipher_tx(&Transaction {
        input: Vec::new(),
        output: vec![TxOut {
          script_pubkey: script::Builder::new()
            .push_opcode(opcodes::all::OP_RETURN)
            .push_opcode(opcodes::all::OP_PUSHNUM_14)
            .push_slice(varint::encode(Tag::Flags.into()).as_slice())
            .push_slice(varint::encode(Flag::Enshrining.mask()).as_slice())
            .push_slice(varint::encode(Tag::Subsidy.into()).as_slice())
            .push_slice(varint::encode(5).as_slice())
            .push_slice(varint::encode(Tag::Body.into()).as_slice())
            .push_slice(varint::encode(1).as_slice())
            .push_slice(varint::encode(1).as_slice())
            .push_slice(varint::encode(2).as_slice())
            .push_slice(varint::encode(0).as_slice())
            .into_script(),
          value: 0
        }],
        lock_time: PackedLockTime::ZERO,
        version: 2,
      })
      .unwrap(),
      RelicArtifact::Keepsake(Keepsake {
        transfers: vec![Transfer {
          id: relic_id(1),
          amount: 2,
          output: 0,
        }],
        enshrining: Some(Enshrining {
          subsidy: Some(5),
          ..default()
        }),
        ..default()
      }),
    );
  }

  #[test]
  fn runestone_may_be_in_second_output() {
    let payload = payload(&[0, 1, 1, 2, 0]);

    let payload = payload.as_slice().try_into().unwrap();

    assert_eq!(
      decipher_tx(&Transaction {
        input: Vec::new(),
        output: vec![
          TxOut {
            script_pubkey: Script::new(),
            value: 0,
          },
          TxOut {
            script_pubkey: script::Builder::new()
              .push_opcode(opcodes::all::OP_RETURN)
              .push_opcode(opcodes::all::OP_PUSHNUM_14)
              .push_slice(payload)
              .into_script(),
            value: 0
          }
        ],
        lock_time: PackedLockTime::ZERO,
        version: 2,
      })
      .unwrap(),
      RelicArtifact::Keepsake(Keepsake {
        transfers: vec![Transfer {
          id: relic_id(1),
          amount: 2,
          output: 0,
        }],
        ..default()
      }),
    );
  }

  #[test]
  fn runestone_may_be_after_non_matching_op_return() {
    let payload = payload(&[0, 1, 1, 2, 0]);

    let payload = payload.as_slice().try_into().unwrap();

    assert_eq!(
      decipher_tx(&Transaction {
        input: Vec::new(),
        output: vec![
          TxOut {
            script_pubkey: script::Builder::new()
              .push_opcode(opcodes::all::OP_RETURN)
              .push_slice(b"FOO")
              .into_script(),
            value: 0,
          },
          TxOut {
            script_pubkey: script::Builder::new()
              .push_opcode(opcodes::all::OP_RETURN)
              .push_opcode(opcodes::all::OP_PUSHNUM_14)
              .push_slice(payload)
              .into_script(),
            value: 0
          }
        ],
        lock_time: PackedLockTime::ZERO,
        version: 2,
      })
      .unwrap(),
      RelicArtifact::Keepsake(Keepsake {
        transfers: vec![Transfer {
          id: relic_id(1),
          amount: 2,
          output: 0,
        }],
        ..default()
      })
    );
  }

  #[test]
  fn enshrining_size() {
    #[track_caller]
    fn case(transfers: Vec<Transfer>, enshrining: Option<Enshrining>, size: usize) {
      assert_eq!(
        Keepsake {
          transfers,
          enshrining,
          ..default()
        }
        .encipher()
        .len(),
        size
      );
    }

    case(Vec::new(), None, 2);

    case(Vec::new(), Some(Enshrining::default()), 5);

    case(
      Vec::new(),
      Some(Enshrining {
        subsidy: Some(12),
        ..default()
      }),
      7,
    );

    case(
      Vec::new(),
      Some(Enshrining {
        symbol: Some('\u{10FFFF}'),
        subsidy: Some(300),
        mint_terms: Some(MintTerms {
          amount: Some(100),
          cap: Some(100_000),
          price: Some(123),
          seed: Some(200),
          swap_height: Some(400_000),
        }),
        turbo: true,
      }),
      28,
    );

    case(
      Vec::new(),
      Some(Enshrining {
        subsidy: Some(u128::MAX),
        ..default()
      }),
      25,
    );

    case(
      vec![Transfer {
        amount: 0,
        id: RelicId { block: 0, tx: 0 },
        output: 0,
      }],
      Some(Enshrining {
        subsidy: Some(12),
        ..default()
      }),
      12,
    );

    case(
      vec![Transfer {
        amount: u128::MAX,
        id: RelicId { block: 0, tx: 0 },
        output: 0,
      }],
      Some(Enshrining {
        subsidy: Some(12),
        ..default()
      }),
      30,
    );

    case(
      vec![Transfer {
        amount: 0,
        id: RelicId {
          block: 1_000_000,
          tx: u32::MAX,
        },
        output: 0,
      }],
      None,
      14,
    );

    case(
      vec![Transfer {
        amount: u128::MAX,
        id: RelicId {
          block: 1_000_000,
          tx: u32::MAX,
        },
        output: 0,
      }],
      None,
      32,
    );

    case(
      vec![
        Transfer {
          amount: u128::MAX,
          id: RelicId {
            block: 1_000_000,
            tx: u32::MAX,
          },
          output: 0,
        },
        Transfer {
          amount: u128::MAX,
          id: RelicId {
            block: 1_000_000,
            tx: u32::MAX,
          },
          output: 0,
        },
      ],
      None,
      54,
    );

    case(
      vec![
        Transfer {
          amount: u128::MAX,
          id: RelicId {
            block: 1_000_000,
            tx: u32::MAX,
          },
          output: 0,
        },
        Transfer {
          amount: u128::MAX,
          id: RelicId {
            block: 1_000_000,
            tx: u32::MAX,
          },
          output: 0,
        },
        Transfer {
          amount: u128::MAX,
          id: RelicId {
            block: 1_000_000,
            tx: u32::MAX,
          },
          output: 0,
        },
      ],
      None,
      76,
    );

    case(
      vec![
        Transfer {
          amount: u64::MAX.into(),
          id: RelicId {
            block: 1_000_000,
            tx: u32::MAX,
          },
          output: 0,
        };
        4
      ],
      None,
      62,
    );

    case(
      vec![
        Transfer {
          amount: u64::MAX.into(),
          id: RelicId {
            block: 1_000_000,
            tx: u32::MAX,
          },
          output: 0,
        };
        5
      ],
      None,
      75,
    );

    case(
      vec![
        Transfer {
          amount: u64::MAX.into(),
          id: RelicId {
            block: 0,
            tx: u32::MAX,
          },
          output: 0,
        };
        5
      ],
      None,
      73,
    );

    case(
      vec![
        Transfer {
          amount: 1_000_000_000_000_000_000,
          id: RelicId {
            block: 1_000_000,
            tx: u32::MAX,
          },
          output: 0,
        };
        5
      ],
      None,
      70,
    );
  }

  #[test]
  fn summoning_size() {
    #[track_caller]
    fn case(transfers: Vec<Transfer>, summoning: Option<Summoning>, size: usize) {
      assert_eq!(
        Keepsake {
          transfers,
          summoning,
          ..default()
        }
        .encipher()
        .len(),
        size
      );
    }

    case(
      vec![],
      Some(Summoning {
        treasure: Some(relic_id(1)),
        gated: true,
        cap: Some(12312),
        lock: Some(10000),
        height: (Some(450_000), Some(550_000)),
        quota: Some(1_000_000_000),
        royalty: Some(1_000_000_000),
        reward: Some(1_000_000_000),
        lock_subsidy: true,
        turbo: true,
      }),
      42,
    );

    case(
      vec![
        Transfer {
          amount: 1_000_000_000,
          id: RelicId {
            block: 1_000_000,
            tx: 1000,
          },
          output: 12,
        };
        3
      ],
      Some(Summoning {
        treasure: Some(relic_id(1)),
        gated: true,
        cap: Some(1_000_000),
        lock: Some(100_000),
        height: (Some(450_000), Some(550_000)),
        quota: Some(10_000_000_000),
        royalty: Some(1_000_000_000),
        reward: Some(10_000_000),
        lock_subsidy: true,
        turbo: true,
      }),
      71,
    );
  }

  // #[test]
  // fn etching_with_term_greater_than_maximum_is_still_an_etching() {
  //   assert_eq!(
  //     decipher(&[
  //       Tag::Flags.into(),
  //       Flag::Enshrining.mask(),
  //       Tag::OffsetEnd.into(),
  //       u128::from(u64::MAX) + 1,
  //     ]),
  //     Artifact::Cenotaph(Cenotaph {
  //       flaw: Some(Flaw::UnrecognizedEvenTag),
  //     }),
  //   );
  // }

  #[test]
  fn encipher() {
    #[track_caller]
    fn case(keepsake: Keepsake, expected: &[u128]) {
      let script_pubkey = keepsake.encipher();

      let transaction = Transaction {
        input: Vec::new(),
        output: vec![TxOut {
          script_pubkey: script_pubkey.into(),
          value: 0,
        }],
        lock_time: PackedLockTime::ZERO,
        version: 2,
      };

      let Payload::Valid(payload) = payload_tx(&transaction).unwrap() else {
        panic!("invalid payload")
      };

      assert_eq!(Keepsake::integers(&payload).unwrap(), expected);

      let keepsake = {
        let mut transfers = keepsake.transfers;
        transfers.sort_by_key(|edict| edict.id);
        Keepsake {
          transfers,
          ..keepsake
        }
      };

      assert_eq!(
        decipher_tx(&transaction).unwrap(),
        RelicArtifact::Keepsake(keepsake),
      );
    }

    case(Keepsake::default(), &[]);

    case(
      Keepsake {
        transfers: vec![
          Transfer {
            id: RelicId::new(2, 3).unwrap(),
            amount: 1,
            output: 0,
          },
          Transfer {
            id: RelicId::new(5, 6).unwrap(),
            amount: 4,
            output: 1,
          },
        ],
        sealing: true,
        enshrining: Some(Enshrining {
          symbol: Some('@'),
          subsidy: Some(300),
          mint_terms: Some(MintTerms {
            amount: Some(100),
            cap: Some(100_000),
            price: Some(123),
            seed: Some(200),
            swap_height: Some(400_000),
          }),
          turbo: true,
        }),
        mint: Some(relic_id(5)),
        swap: Some(Swap {
          input: Some(relic_id(42)),
          output: Some(relic_id(43)),
          input_amount: Some(123),
          output_amount: Some(456),
          is_exact_input: true,
        }),
        summoning: None,
        encasing: None,
        release: false,
        pointer: Some(0),
        claim: Some(0),
      },
      &[
        Tag::Symbol.into(),
        '@'.into(),
        Tag::Subsidy.into(),
        300,
        Tag::Amount.into(),
        100,
        Tag::Cap.into(),
        100_000,
        Tag::Price.into(),
        123,
        Tag::Seed.into(),
        200,
        Tag::SwapHeight.into(),
        400_000,
        Tag::Mint.into(),
        1,
        Tag::Mint.into(),
        5,
        Tag::SwapInput.into(),
        1,
        Tag::SwapInput.into(),
        42,
        Tag::SwapOutput.into(),
        1,
        Tag::SwapOutput.into(),
        43,
        Tag::SwapInputAmount.into(),
        123,
        Tag::SwapOutputAmount.into(),
        456,
        Tag::Flags.into(),
        Flag::Sealing.mask()
          | Flag::Enshrining.mask()
          | Flag::MintTerms.mask()
          | Flag::Swap.mask()
          | Flag::SwapExactInput.mask()
          | Flag::Turbo.mask(),
        Tag::Pointer.into(),
        0,
        Tag::Claim.into(),
        0,
        Tag::Body.into(),
        2,
        3,
        1,
        0,
        3,
        6,
        4,
        1,
      ],
    );

    case(
      Keepsake {
        transfers: vec![
          Transfer {
            id: RelicId::new(2, 3).unwrap(),
            amount: 1,
            output: 0,
          },
          Transfer {
            id: RelicId::new(5, 6).unwrap(),
            amount: 4,
            output: 1,
          },
        ],
        sealing: false,
        enshrining: None,
        mint: None,
        swap: None,
        summoning: Some(Summoning {
          treasure: Some(relic_id(20)),
          gated: true,
          cap: Some(21),
          lock: Some(22),
          height: (Some(23), Some(24)),
          quota: Some(25),
          royalty: Some(26),
          reward: Some(27),
          lock_subsidy: true,
          turbo: true,
        }),
        encasing: Some(relic_id(30)),
        release: true,
        pointer: Some(0),
        claim: Some(0),
      },
      &[
        Tag::Treasure.into(),
        1,
        Tag::Treasure.into(),
        20,
        Tag::SyndicateCap.into(),
        21,
        Tag::Lock.into(),
        22,
        Tag::HeightStart.into(),
        23,
        Tag::HeightEnd.into(),
        24,
        Tag::Quota.into(),
        25,
        Tag::Royalty.into(),
        26,
        Tag::Reward.into(),
        27,
        Tag::Syndicate.into(),
        1,
        Tag::Syndicate.into(),
        30,
        Tag::Flags.into(),
        Flag::Summoning.mask()
          | Flag::Gated.mask()
          | Flag::LockSubsidy.mask()
          | Flag::Release.mask()
          | Flag::Turbo.mask(),
        Tag::Pointer.into(),
        0,
        Tag::Claim.into(),
        0,
        Tag::Body.into(),
        2,
        3,
        1,
        0,
        3,
        6,
        4,
        1,
      ],
    );

    case(
      Keepsake {
        enshrining: Some(Enshrining {
          symbol: None,
          subsidy: Some(3),
          mint_terms: None,
          turbo: false,
        }),
        ..default()
      },
      &[
        Tag::Subsidy.into(),
        3,
        Tag::Flags.into(),
        Flag::Enshrining.mask(),
      ],
    );

    case(
      Keepsake {
        enshrining: Some(Enshrining {
          symbol: None,
          subsidy: None,
          mint_terms: None,
          turbo: false,
        }),
        ..default()
      },
      &[Tag::Flags.into(), Flag::Enshrining.mask()],
    );
  }

  #[test]
  fn runestone_payload_is_chunked() {
    let script = Keepsake {
      transfers: vec![
        Transfer {
          id: RelicId::default(),
          amount: 0,
          output: 0,
        };
        129
      ],
      ..default()
    }
    .encipher();

    assert_eq!(instructions(&script).count(), 3);

    let script = Keepsake {
      transfers: vec![
        Transfer {
          id: RelicId::default(),
          amount: 0,
          output: 0,
        };
        130
      ],
      ..default()
    }
    .encipher();

    assert_eq!(instructions(&script).count(), 4);
  }

  #[test]
  fn edict_output_greater_than_32_max_produces_cenotaph() {
    assert_eq!(
      decipher(&[Tag::Body.into(), 1, 1, 1, u128::from(u32::MAX) + 1, 0, 0]),
      RelicArtifact::Cenotaph(RelicCenotaph {
        flaw: Some(RelicFlaw::TransferOutput),
      }),
    );
  }

  #[test]
  fn partial_swap_produces_cenotaph() {
    assert_eq!(
      decipher(&[Tag::SwapInput.into(), 1]),
      RelicArtifact::Cenotaph(RelicCenotaph {
        flaw: Some(RelicFlaw::UnrecognizedEvenTag),
      }),
    );
  }

  #[test]
  fn invalid_swap_produces_cenotaph() {
    assert_eq!(
      decipher(&[Tag::SwapInput.into(), 0, Tag::SwapInput.into(), 1]),
      RelicArtifact::Cenotaph(RelicCenotaph {
        flaw: Some(RelicFlaw::UnrecognizedEvenTag),
      }),
    );
  }

  // #[test]
  // fn invalid_deadline_produces_cenotaph() {
  //   assert_eq!(
  //     decipher(&[Tag::OffsetEnd.into(), u128::MAX]),
  //     Artifact::Cenotaph(Cenotaph {
  //       flaw: Some(Flaw::UnrecognizedEvenTag),
  //     }),
  //   );
  // }

  #[test]
  fn invalid_default_output_produces_cenotaph() {
    assert_eq!(
      decipher(&[Tag::Pointer.into(), 1]),
      RelicArtifact::Cenotaph(RelicCenotaph {
        flaw: Some(RelicFlaw::UnrecognizedEvenTag),
      }),
    );
    assert_eq!(
      decipher(&[Tag::Pointer.into(), u128::MAX]),
      RelicArtifact::Cenotaph(RelicCenotaph {
        flaw: Some(RelicFlaw::UnrecognizedEvenTag),
      }),
    );
  }

  // #[test]
  // fn invalid_divisibility_does_not_produce_cenotaph() {
  //   assert_eq!(
  //     decipher(&[Tag::Divisibility.into(), u128::MAX]),
  //     RelicArtifact::Keepsake(default()),
  //   );
  // }

  // #[test]
  // fn min_and_max_runes_are_not_cenotaphs() {
  //   assert_eq!(
  //     decipher(&[
  //       Tag::Flags.into(),
  //       Flag::Enshrining.into(),
  //       Tag::Relic.into(),
  //       0
  //     ]),
  //     RelicArtifact::Keepsake(Keepsake {
  //       enshrining: Some(Enshrining {
  //         relic: Some(Relic(0)),
  //         ..default()
  //       }),
  //       ..default()
  //     }),
  //   );
  //   assert_eq!(
  //     decipher(&[
  //       Tag::Flags.into(),
  //       Flag::Enshrining.into(),
  //       Tag::Relic.into(),
  //       u128::MAX
  //     ]),
  //     RelicArtifact::Keepsake(Keepsake {
  //       enshrining: Some(Enshrining {
  //         relic: Some(Relic(u128::MAX)),
  //         ..default()
  //       }),
  //       ..default()
  //     }),
  //   );
  // }

  // #[test]
  // fn invalid_spacers_does_not_produce_cenotaph() {
  //   assert_eq!(
  //     decipher(&[Tag::Spacers.into(), u128::MAX]),
  //     RelicArtifact::Keepsake(default()),
  //   );
  // }

  #[test]
  fn invalid_symbol_does_not_produce_cenotaph() {
    assert_eq!(
      decipher(&[Tag::Symbol.into(), u128::MAX]),
      RelicArtifact::Keepsake(default()),
    );
  }

  // #[test]
  // fn invalid_term_produces_cenotaph() {
  //   assert_eq!(
  //     decipher(&[Tag::OffsetEnd.into(), u128::MAX]),
  //     Artifact::Cenotaph(Cenotaph {
  //       flaw: Some(Flaw::UnrecognizedEvenTag),
  //     }),
  //   );
  // }

  // #[test]
  // fn invalid_supply_produces_cenotaph() {
  //   assert_eq!(
  //     decipher(&[
  //       Tag::Flags.into(),
  //       Flag::Enshrining.mask() | Flag::Terms.mask(),
  //       Tag::Cap.into(),
  //       1,
  //       Tag::Amount.into(),
  //       u128::MAX
  //     ]),
  //     Artifact::Keepsake(Keepsake {
  //       enshrining: Some(Enshrining {
  //         terms: Some(Terms {
  //           cap: Some(1),
  //           amount: Some(u128::MAX),
  //           height: (None, None),
  //           offset: (None, None),
  //         }),
  //         ..default()
  //       }),
  //       ..default()
  //     }),
  //   );
  //
  //   assert_eq!(
  //     decipher(&[
  //       Tag::Flags.into(),
  //       Flag::Enshrining.mask() | Flag::Terms.mask(),
  //       Tag::Cap.into(),
  //       2,
  //       Tag::Amount.into(),
  //       u128::MAX
  //     ]),
  //     Artifact::Cenotaph(Cenotaph {
  //       flaw: Some(Flaw::SupplyOverflow),
  //     }),
  //   );
  //
  //   assert_eq!(
  //     decipher(&[
  //       Tag::Flags.into(),
  //       Flag::Enshrining.mask() | Flag::Terms.mask(),
  //       Tag::Cap.into(),
  //       2,
  //       Tag::Amount.into(),
  //       u128::MAX / 2 + 1
  //     ]),
  //     Artifact::Cenotaph(Cenotaph {
  //       flaw: Some(Flaw::SupplyOverflow),
  //     }),
  //   );
  //
  //   assert_eq!(
  //     decipher(&[
  //       Tag::Flags.into(),
  //       Flag::Enshrining.mask() | Flag::Terms.mask(),
  //       Tag::Premine.into(),
  //       1,
  //       Tag::Cap.into(),
  //       1,
  //       Tag::Amount.into(),
  //       u128::MAX
  //     ]),
  //     Artifact::Cenotaph(Cenotaph {
  //       flaw: Some(Flaw::SupplyOverflow),
  //     }),
  //   );
  // }

  #[test]
  fn invalid_scripts_in_op_returns_without_magic_number_are_ignored() {
    assert_eq!(
      decipher_tx(&Transaction {
        version: 2,
        lock_time: PackedLockTime::ZERO,
        input: vec![TxIn {
          previous_output: OutPoint::null(),
          script_sig: Script::new(),
          sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
          witness: Witness::new(),
        }],
        output: vec![TxOut {
          script_pubkey: Script::from(vec![
            opcodes::all::OP_RETURN.to_u8(),
            opcodes::all::OP_PUSHBYTES_4.to_u8(),
          ]),
          value: 0,
        }],
      }),
      None
    );

    assert_eq!(
      decipher_tx(&Transaction {
        version: 2,
        lock_time: PackedLockTime::ZERO,
        input: vec![TxIn {
          previous_output: OutPoint::null(),
          script_sig: Script::new(),
          sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
          witness: Witness::new(),
        }],
        output: vec![
          TxOut {
            script_pubkey: Script::from(vec![
              opcodes::all::OP_RETURN.to_u8(),
              opcodes::all::OP_PUSHBYTES_4.to_u8(),
            ]),
            value: 0,
          },
          TxOut {
            script_pubkey: Keepsake::default().encipher().into(),
            value: 0,
          }
        ],
      })
      .unwrap(),
      RelicArtifact::Keepsake(Keepsake::default()),
    );
  }

  #[test]
  fn invalid_scripts_in_op_returns_with_magic_number_produce_cenotaph() {
    assert_eq!(
      decipher_tx(&Transaction {
        version: 2,
        lock_time: PackedLockTime::ZERO,
        input: vec![TxIn {
          previous_output: OutPoint::null(),
          script_sig: Script::new(),
          sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
          witness: Witness::new(),
        }],
        output: vec![TxOut {
          script_pubkey: Script::from(vec![
            opcodes::all::OP_RETURN.to_u8(),
            opcodes::all::OP_PUSHNUM_14.to_u8(),
            opcodes::all::OP_PUSHBYTES_4.to_u8(),
          ]),
          value: 0,
        }],
      })
      .unwrap(),
      RelicArtifact::Cenotaph(RelicCenotaph {
        flaw: Some(RelicFlaw::InvalidScript),
      }),
    );
  }

  #[test]
  fn all_pushdata_opcodes_are_valid() {
    for i in 0..79 {
      let mut script_pubkey = Vec::new();

      script_pubkey.push(opcodes::all::OP_RETURN.to_u8());
      script_pubkey.push(opcodes::all::OP_PUSHNUM_14.to_u8());
      script_pubkey.push(i);

      match i {
        0..=75 => {
          for j in 0..i {
            script_pubkey.push(if j % 2 == 0 { 1 } else { 0 });
          }

          if i % 2 == 1 {
            script_pubkey.push(1);
            script_pubkey.push(1);
          }
        }
        76 => {
          script_pubkey.push(0);
        }
        77 => {
          script_pubkey.push(0);
          script_pubkey.push(0);
        }
        78 => {
          script_pubkey.push(0);
          script_pubkey.push(0);
          script_pubkey.push(0);
          script_pubkey.push(0);
        }
        _ => unreachable!(),
      }

      assert_eq!(
        decipher_tx(&Transaction {
          version: 2,
          lock_time: PackedLockTime::ZERO,
          input: default(),
          output: vec![TxOut {
            script_pubkey: script_pubkey.into(),
            value: 0,
          },],
        })
        .unwrap(),
        RelicArtifact::Keepsake(Keepsake::default()),
      );
    }
  }

  #[test]
  fn all_non_pushdata_opcodes_are_invalid() {
    for i in 79..=u8::MAX {
      assert_eq!(
        decipher_tx(&Transaction {
          version: 2,
          lock_time: PackedLockTime::ZERO,
          input: default(),
          output: vec![TxOut {
            script_pubkey: vec![
              opcodes::all::OP_RETURN.to_u8(),
              opcodes::all::OP_PUSHNUM_14.to_u8(),
              i
            ]
            .into(),
            value: 0,
          },],
        })
        .unwrap(),
        RelicArtifact::Cenotaph(RelicCenotaph {
          flaw: Some(RelicFlaw::Opcode),
        }),
      );
    }
  }

// ---- pool.rs tests

mod pool {
  use super::super::*;
  use SwapDirection::*;

  fn new(base_supply: u128, quote_supply: u128, fee_percentage: u8) -> Pool {
    Pool {
      base_supply,
      quote_supply,
      fee_percentage,
    }
  }

  #[test]
  fn low_liquidity() {
    let mut pool = new(100, 100, 1);
    let mut step = || {
      let result = pool.calculate(PoolSwap::Input {
        direction: BaseToQuote,
        input: 10,
        min_output: None,
      });
      if let Ok(diff) = result {
        pool.apply(diff);
      }
      result
    };
    assert_eq!(
      step(),
      Ok(BalanceDiff {
        direction: BaseToQuote,
        input: 10,
        output: 8,
        fee: 1,
      })
    );
    assert_eq!(
      step(),
      Ok(BalanceDiff {
        direction: BaseToQuote,
        input: 10,
        output: 7,
        fee: 1,
      })
    );
    assert_eq!(
      step(),
      Ok(BalanceDiff {
        direction: BaseToQuote,
        input: 10,
        output: 6,
        fee: 1,
      })
    );
    assert_eq!(
      step(),
      Ok(BalanceDiff {
        direction: BaseToQuote,
        input: 10,
        output: 5,
        fee: 1,
      })
    );
    assert_eq!(
      step(),
      Ok(BalanceDiff {
        direction: BaseToQuote,
        input: 10,
        output: 4,
        fee: 1,
      })
    );
    assert_eq!(pool, new(145, 70, 1));
  }

  #[test]
  fn high_liquidity() {
    let mut pool = new(100_000, 100_000, 1);
    for _ in 0..10 {
      let diff = pool.calculate(PoolSwap::Input {
        direction: BaseToQuote,
        input: 10,
        min_output: None,
      });
      assert_eq!(
        diff,
        Ok(BalanceDiff {
          direction: BaseToQuote,
          input: 10,
          output: 8,
          fee: 1,
        })
      );
      pool.apply(diff.unwrap());
    }
    assert_eq!(pool, new(100_090, 99_920, 1));
  }

  #[test]
  fn exact_input_base() {
    let pool = new(100_000, 100_000, 1);
    assert_eq!(
      pool.calculate(PoolSwap::Input {
        direction: BaseToQuote,
        input: 1000,
        min_output: None,
      }),
      Ok(BalanceDiff {
        direction: BaseToQuote,
        input: 1000,
        output: 980,
        fee: 10,
      })
    );
  }

  #[test]
  fn exact_input_quote() {
    let pool = new(100_000, 100_000, 1);
    assert_eq!(
      pool.calculate(PoolSwap::Input {
        direction: QuoteToBase,
        input: 1000,
        min_output: None,
      }),
      Ok(BalanceDiff {
        direction: QuoteToBase,
        input: 1000,
        output: 980,
        fee: 10,
      })
    );
  }

  #[test]
  fn exact_output_base() {
    let pool = new(100_000, 100_000, 1);
    assert_eq!(
      pool.calculate(PoolSwap::Output {
        direction: QuoteToBase,
        output: 1000,
        max_input: None,
      }),
      Ok(BalanceDiff {
        direction: QuoteToBase,
        input: 1021,
        output: 1000,
        fee: 10,
      })
    );
  }

  #[test]
  fn exact_output_quote() {
    let pool = new(100_000, 100_000, 1);
    assert_eq!(
      pool.calculate(PoolSwap::Output {
        direction: BaseToQuote,
        output: 1000,
        max_input: None,
      }),
      Ok(BalanceDiff {
        direction: BaseToQuote,
        input: 1022,
        output: 1000,
        fee: 11,
      })
    );
  }

  #[test]
  fn back_and_forth() {
    let mut pool = new(100_000, 100_000, 1);
    for _ in 0..10 {
      let buy = pool.calculate(PoolSwap::Input {
        direction: BaseToQuote,
        input: 100,
        min_output: None,
      });
      assert_eq!(
        buy,
        Ok(BalanceDiff {
          direction: BaseToQuote,
          input: 100,
          output: 98,
          fee: 1,
        })
      );
      pool.apply(buy.unwrap());
      let sell = pool.calculate(PoolSwap::Input {
        direction: QuoteToBase,
        input: 98,
        min_output: None,
      });
      assert_eq!(
        sell,
        Ok(BalanceDiff {
          direction: QuoteToBase,
          input: 98,
          output: 97,
          fee: 1,
        })
      );
      pool.apply(sell.unwrap());
    }
    // rounding errors accumulate
    assert_eq!(pool, new(100_010, 100_000, 1));
  }

  #[test]
  fn impossible_to_fully_drain() {
    let supply = 100_000;
    let pool = new(supply, supply, 1);
    let large_but_not_overflowing = u128::MAX / supply;
    assert!(
      pool
        .calculate(PoolSwap::Input {
          direction: BaseToQuote,
          input: large_but_not_overflowing,
          min_output: None,
        })
        .unwrap()
        .output
        < supply
    );
    assert!(
      pool
        .calculate(PoolSwap::Input {
          direction: QuoteToBase,
          input: large_but_not_overflowing,
          min_output: None,
        })
        .unwrap()
        .output
        < supply
    );
    let pool = new(supply, 1, 1);
    assert_eq!(
      pool
        .calculate(PoolSwap::Input {
          direction: BaseToQuote,
          input: large_but_not_overflowing,
          min_output: None,
        })
        .unwrap()
        .output,
      0
    );
  }

  #[test]
  fn asking_for_too_much() {
    let pool = new(424_242, 123_456, 1);
    assert_eq!(
      pool.calculate(PoolSwap::Output {
        direction: QuoteToBase,
        output: 424_242,
        max_input: None,
      }),
      Err(PoolError::Underflow)
    );
    assert_eq!(
      pool.calculate(PoolSwap::Output {
        direction: BaseToQuote,
        output: 123_456,
        max_input: None,
      }),
      Err(PoolError::Underflow)
    );
  }

  #[test]
  fn adding_too_much() {
    let pool = new(u128::MAX - 10, 100_000, 0);
    // this would raise the base supply in the pool to exactly u128::MAX
    assert_eq!(
      pool.calculate(PoolSwap::Input {
        direction: BaseToQuote,
        input: 10,
        min_output: None,
      }),
      Ok(BalanceDiff {
        direction: BaseToQuote,
        input: 10,
        output: 0,
        fee: 0,
      })
    );
    // adding one more must overflow
    assert_eq!(
      pool.calculate(PoolSwap::Input {
        direction: BaseToQuote,
        input: 11,
        min_output: None,
      }),
      Err(PoolError::Overflow)
    );
  }

  #[test]
  fn too_expensive_overflow() {
    // Buying one of the two remaining quote tokens in the pool
    // means the buyer must double the base token supply.
    // With a base supply of MAX/2 it should work, anything larger than that must overflow.
    let base = u128::MAX / 2;
    let pool = new(base, 2, 0);
    assert_eq!(
      pool
        .calculate(PoolSwap::Output {
          direction: BaseToQuote,
          output: 1,
          max_input: None,
        })
        .unwrap()
        .input,
      base
    );
    let pool = new(base + 1, 2, 0);
    assert_eq!(
      pool.calculate(PoolSwap::Output {
        direction: BaseToQuote,
        output: 1,
        max_input: None,
      }),
      Err(PoolError::Overflow)
    );
  }

  #[test]
  fn rounding_behavior() {
    // adding just 1 base token does not yield any quote token because it rounds down to zero
    let mut pool = new(100_000, 100_000, 0);
    pool.apply(
      pool
        .calculate(PoolSwap::Input {
          direction: BaseToQuote,
          input: 1,
          min_output: Some(0),
        })
        .unwrap(),
    );
    assert_eq!(pool, new(100_001, 100_000, 0));

    // adding 1 quote token is not enough to remove any base tokens because it rounds down to zero
    let mut pool = new(100_000, 100_000, 0);
    pool.apply(
      pool
        .calculate(PoolSwap::Input {
          direction: QuoteToBase,
          input: 1,
          min_output: Some(0),
        })
        .unwrap(),
    );
    assert_eq!(pool, new(100_000, 100_001, 0));

    // taking out 1 base token requires selling 2 quote tokens
    let mut pool = new(100_000, 100_000, 0);
    pool.apply(
      pool
        .calculate(PoolSwap::Output {
          direction: QuoteToBase,
          output: 1,
          max_input: Some(2),
        })
        .unwrap(),
    );
    assert_eq!(pool, new(99_999, 100_002, 0));

    // taking out 1 quote token requires adding 2 base tokens
    let mut pool = new(100_000, 100_000, 0);
    pool.apply(
      pool
        .calculate(PoolSwap::Output {
          direction: BaseToQuote,
          output: 1,
          max_input: Some(2),
        })
        .unwrap(),
    );
    assert_eq!(pool, new(100_002, 99_999, 0));
  }

  #[test]
  fn fee_percentages() {
    let cases = vec![
      (0, 0),
      (1, 37),
      (2, 73),
      (3, 110),
      (4, 146),
      (5, 183),
      (50, 1821),
    ];
    for (fee_percentage, fee) in cases {
      let pool = new(444_555, 123_123, fee_percentage);
      let diff = pool.calculate(PoolSwap::Output {
        direction: BaseToQuote,
        output: 1000,
        max_input: None,
      });
      assert!(diff.is_ok());
      let diff = diff.unwrap();
      assert_eq!(diff.fee, fee);
      // subtracting the fees, the input should remain the same
      assert_eq!(diff.input - diff.fee, 3641);
    }
  }

  #[test]
  fn slippage_too_low_output_swap_zero_fee() {
    let pool = new(100_000, 100_000, 0);
    // base to quote
    assert_eq!(
      pool.calculate(PoolSwap::Output {
        direction: BaseToQuote,
        output: 1000,
        // we would need 1011 for a successful swap
        max_input: Some(1010),
      }),
      Err(PoolError::Slippage)
    );
    // quote to base
    assert_eq!(
      pool.calculate(PoolSwap::Output {
        direction: QuoteToBase,
        output: 1000,
        // we would need 1011 for a successful swap
        max_input: Some(1010),
      }),
      Err(PoolError::Slippage)
    );
  }

  #[test]
  fn slippage_too_low_output_swap_with_fee() {
    let pool = new(100_000, 100_000, 1);
    // base to quote
    assert_eq!(
      pool.calculate(PoolSwap::Output {
        direction: BaseToQuote,
        output: 1000,
        // we would need 1022 for a successful swap
        max_input: Some(1021),
      }),
      Err(PoolError::Slippage)
    );
    // quote to base
    assert_eq!(
      pool.calculate(PoolSwap::Output {
        direction: QuoteToBase,
        output: 1000,
        // due to rounding, we would need "only" 1021 here
        max_input: Some(1020),
      }),
      Err(PoolError::Slippage)
    );
  }

  #[test]
  fn slippage_too_low_input_swap_zero_fee() {
    let pool = new(100_000, 100_000, 0);
    // base to quote
    assert_eq!(
      pool.calculate(PoolSwap::Input {
        direction: BaseToQuote,
        input: 1000,
        // we can max get 991 from a successful swap
        min_output: Some(991),
      }),
      Err(PoolError::Slippage)
    );
    // quote to base
    assert_eq!(
      pool.calculate(PoolSwap::Input {
        direction: QuoteToBase,
        input: 1000,
        // we can max get 991 from a successful swap
        min_output: Some(991),
      }),
      Err(PoolError::Slippage)
    );
  }

  #[test]
  fn slippage_too_low_input_swap_with_fee() {
    let pool = new(100_000, 100_000, 1);
    // base to quote
    assert_eq!(
      pool.calculate(PoolSwap::Input {
        direction: BaseToQuote,
        input: 1000,
        // we can max get 981 after fees
        min_output: Some(981),
      }),
      Err(PoolError::Slippage)
    );
    // quote to base
    assert_eq!(
      pool.calculate(PoolSwap::Input {
        direction: QuoteToBase,
        input: 1000,
        // we can max get 980 from a successful swap
        min_output: Some(981),
      }),
      Err(PoolError::Slippage)
    );
  }

  #[test]
  fn instantaneous_price() {
    #[track_caller]
    fn case(base: u128, quote: u128, expected: u128) {
      let pool = new(base, quote, 1);
      assert_eq!(pool.lossy_price(), expected);
    }

    // 1 to 1: price is 1.00000000
    case(1, 1, 1_00000000);
    case(100_000, 100_000, 1_00000000);
    // 10 to 1: price is 10.00000000
    case(1_000_000, 100_000, 10_00000000);
    // 1000 to 1: price is 1000.00000000
    case(100_000, 100, 1000_00000000);
    case(100_000_000, 100_000, 1000_00000000);
    case(100_000_000_000, 100_000_000, 1000_00000000);
    // 1 to 10: price is 0.10000000
    case(100_000, 1_000_000, 10000000);
    // 1 to 1000: price is 0.00100000
    case(100, 100_000, 100000);
  }
}
