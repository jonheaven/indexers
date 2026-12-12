# Test vectors

Every vector here comes from the reference indexer's unit tests, or from the vectors in the original draft. None was made up for this repo. Each one names its source in a `source` field. Byte strings were computed from those test values with the LEB128 and push rules in spec §5.

| File | Covers |
| --- | --- |
| [wire.json](wire.json) | Magic bytes, cellpack encoding, `OP_RETURN` scripts, calldata layout |
| [parser.json](parser.json) | Positive/negative strict script and cellpack cases, mirrored in Rust and both explorer test suites |
| [host-abi/](host-abi/) | Small WAT contracts with the outputs the reference runtime is tested to produce (including nested rollback and setup-failure fuel) |
| [block-fuel.json](block-fuel.json) | Per-block fuel budget: grants, `fuel_used`, the per-message floor and the 10,000,000 floor pool across a block |
| [deflate.json](deflate.json) | The accepted gzip/deflate subset (§4.2.1): stored, fixed and dynamic blocks, gzip header flags, and negative cases for each rejection (incomplete and over-subscribed codes, bad distances, `BTYPE` 3, `LEN`/`NLEN`, CRC, `ISIZE`, trailing bytes, the output cap). Written for 0.5.1 and checked against Python's zlib as well as dogex |
| [deploy-reveal.json](deploy-reveal.json) | Deploy reveals (§4.1): input-0 `scriptSig`s of one or more transactions, the outcome (`none`, `partial`, `complete`), content type, body and whether it deploys; the PUSHDATA2/4 length quirks, a wrong countdown, non-UTF-8 content types, a coinbase, a straddling chain. Written for 0.5.1 |
| [parcel.json](parcel.json) | One message per transaction (§5.1: none, call, parcel, ambiguous), version `0x02` push forms and field limits (§16.1), routing (§16.2: clamping, skipped edicts, no split, pointer as deposit), canonical parcel scripts |
| [mainnet-receipts.json](mainnet-receipts.json) | Every mainnet call with a receipt through block 6,475,565: ok, fuel used, return data, the status of failures, burns, senders and the parcels placed. Each case has `rules`: `"0.5"` for the four Proof prints (re-run in dogex under 0.5.1), `"0.4"` for the rest (figures as recorded, pending the replay). Through block 6,475,327 both independent indexers (dogex and thedoginalsexplorer/indexers) record each one. Later cases, including the Proof program's deploy, the four Proof prints (§20.1) and two refused pulls, each say how they were checked |
| [sender.json](sender.json) | Verified sender (§6.5) from a real mainnet transaction whose pubkey hash contains `0xab`, plus signed test transactions: `0x01` with a compressed and an uncompressed key give a sender; `0x81`, `0x41`, `0x21`, a hybrid key, `OP_PUSHDATA1`/`2`/`4` pushes, a trailing push, high S, non-strict DER and a coinbase give none |
| [canonical-builds.json](canonical-builds.json) | The §24 table as JSON: label, SHA-256 of the wasm, length, and mainnet id. Not an execution vector |
| [profile2.json](profile2.json) | What 0.5 changed (§25): WAT cases with the 0.4 outcome (`profile1`) and the 0.5 outcome (`profile2`, the current rules) and the fuel difference (memory and table caps, memory64, multi-memory, floats, recursion, code fee, initial memory fee, locals cap, `return_data` and `log` fuel, log cap, nested call with no fuel, trap on a host charge that does not fit, `sha256` per byte, the storage byte cap, nested-call fee order), the per-message block-fuel floor and its pool, and deploy decoding (no prefix scan, one gzip member, CRC). Checked by dogex `alkanes::profile_vectors`; not from mainnet |

Fuel figures are those of the 0.5.1 rules, produced by dogex, except `mainnet-receipts.json` cases marked `"rules": "0.4"` (recorded under 0.4, pending the replay of both indexers) and the `profile1` side of `profile2.json`. `parcel.json` `messages` has the declared-length cases of §5.1 (`6a4c00d1`, `6a4d0000d1`: not `0xD1` outputs), and `profile2.json` and the four signed `sender.json` cases were written for 0.4.4; the rule above about sources applies to the rest.

The schema is in [../schemas/vectors.schema.json](../schemas/vectors.schema.json).

A conforming implementation MUST:

1. decode every `script_hex` to the listed `cellpack`, and encode the `cellpack` back to the listed bytes;
2. running each `host-abi` case with the listed parameters, produce the listed `ok` and `return_hex`, or the listed decoded fields.

`parser.json` includes bad versions, truncation, oversized ids/counts and u128 overflow from `strict_parser_vectors`. Host cases name their Rust test; WAT is copied from that test. Run the reference wire checker for wire/parser cases, and dogex's `cargo test --lib alkanes` for execution cases. Independent replays, reorg and adversarial cases are still wanted.
