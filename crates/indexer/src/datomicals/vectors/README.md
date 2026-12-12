# vectors/

Every file except `regtest.json`, `ledger.json` and `profile2.json` is written by `reference/gen_vectors.py` and checked by `reference/check_vectors.py`. `ledger.json` is written by `reference/gen_ledger.py` and checked by `reference/check_ledger.py`. `regtest.json` is written by `reference/regtest_check.py` from a real Dogecoin Core 1.14.9 regtest node.

| File | Spec | Contents |
| --- | --- | --- |
| `envelope.json` | §4 | Built envelopes (pushes, redeem, P2SH script and addresses, scriptSig size). The two Doginals committed-envelope vectors reproduced by the same builder. Parse cases, positive and negative |
| `ids.json` | §6 | Atomical ids, compact ids, invalid compact ids |
| `bitwork.json` | §8 | Rule validity, match against one txid, expected tries, perpetual targets |
| `payload.json` | §5 | Valid and invalid CBOR payloads, with at least one case for each strict-profile rule C1–C11. In `decoded`, integers outside the 64-bit range are plain JSON numbers; compare them exactly |
| `transfers.json` | §11 | Inputs, outputs, op, payload, result. `upstream_equal` marks cases that match atomicals-electrumx; the "zero value" cases (§11.3, 1.1.1) are deliberately not equal (Appendix A30, A31). Routing edge cases also carry `payload_cbor`: decode that with your strict decoder (§5.1) and use it instead of `payload`, because JSON cannot tell `1.0` from `1` or hold every integer up to 2^64 − 1 exactly |
| `mod.json` | §12.1 | Update lists and folded state. Each list is folded from the empty state, its first entry playing `init`. Cases whose updates JSON cannot carry exactly (`$a: 1.0`) also carry `updates_cbor`, one strict-CBOR hex string per update: decode those and use them instead of `updates` |
| `names.json` | §10 | Name syntax, rule patterns, name status, subname status |
| `payment-marker.json` | §10.5 | `0xD3` markers and non-markers |
| `dmitems.json` | §10.7 | Container merkle root, leaves and item claims |
| `fingerprint.json` | §13 | Three chained block fingerprints |
| `ledger.json` | §18 | 24 multi-block scenarios: nft-basic, envelope-gates, continuations, bitwork-cbor, realms, dft-dmt, ft-transfers, subrealms, state-ops, dmitems, perpetual, args-rules, continuation-cap, rule-details, payment-markers, name-races, envelope-adversarial, upstream-match, and from 1.1.1 md-null, name-boundary, parent-verified, rule-sets, zero-value, empty-payload. Each step is a block (real transactions with real scriptSigs) or a rewind of the tip, followed by the expected canonical state |
| `regtest.json` | Appendix B | Real commit and reveal txids and hex, accepted and refused cases |
| `profile2.json` | §4.3 rule 6, §21 | The 1.1.0 change: the `nft-basic` reveal scriptSig with five hash-type bytes and whether it passes the input-0 test, and three ways to replay `ledger.json` with the expected effect. Hand-written (not by `gen_vectors.py`); checked by dogex `datomicals::tests::profile2_*` |

Values in `transfers.json`, `names.json` and `dmitems.json` use synthetic ids (`sha256` of a label). Block hashes in `fingerprint.json` are `sha256d` of labels. These are test inputs. Every output value was computed by the reference code.

## Replaying `ledger.json`

Start a fresh indexer per scenario with the scenario's `activation` height. For each step, apply `block`, or undo the tip block when the step has `"rewind": true`. Then, if the step has `expect`, compare your state with it. The state shape is `reference/ledger.py` `Ledger.snapshot`, with the keys `height`, `atomicals`, `utxos`, `names`, `payments`, `dat` and `fingerprint`. Transaction ids in these blocks are real `sha256d` hashes of the serialised transactions, so bitwork in the scenarios was ground for real.
