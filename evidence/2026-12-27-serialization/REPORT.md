# postfiatd canonical binary serialization

Scope: `STObject`, field codes (`SField`), the canonical binary format
(field-ID headers, variable-length prefixes, field ordering, object/array
terminators), and signing serialization (omitted signing fields, hash
prefixes, SHA-512-half).

Pinned upstream commit: `0085a1ff885d6a446369cf73a4430f75af22be55`
(read-only checkout; line numbers below are `grep -n` results on that
checkout, and `scripts/verify-upstream-pin.sh` re-checks the file digests).

## Pinned source files

| Path | SHA-256 |
|---|---|
| `include/xrpl/protocol/STObject.h` | `e48ee5b624d38d7eb6dde7bbdf829a016cc014a4d80409b74f322f14dadb190f` |
| `include/xrpl/protocol/SField.h` | `443e774c2d85dbd0da87f08e31c212ca00874d0e4826179d192ed562069c8271` |
| `include/xrpl/protocol/Serializer.h` | `e06fcfbdfd1ec032bf4bd710494c6a8086c8140d510188b6396a90153d29fd9e` |
| `include/xrpl/protocol/STTx.h` | `1aeb29d41d3c8157e1a07c91fbceece5b0592da0db9925e4d8059e754ae1bfff` |
| `include/xrpl/protocol/HashPrefix.h` | `d4871691961216f1801ebf4fce0047b68fdd08796e58151aeffb3d1cdfdae4b3` |
| `include/xrpl/protocol/detail/sfields.macro` | `eaf93c4dcc56d86e58be51d1acab71c90e3f64fc4bc79806882a5458d62c20e3` |
| `src/libxrpl/protocol/STObject.cpp` | `13e609b93680f74ca70ec2516248589a44a1fa91654139c46ae9b31361c07ed6` |
| `src/libxrpl/protocol/Serializer.cpp` | `5e8a56c5153ea929df7bc1eaae591a14e16724b6fe2dfe2382ab47ecabb4e7b1` |
| `src/libxrpl/protocol/STTx.cpp` | `fe99214954f5157a76b8b8b38bee2c61c63a011da5fcc44a12493288ed1458c1` |

## Field identity: type, value, code

- A field is identified by a serialized type ID and a protocol field
  value; `field_code(id, index)` packs them as `(id << 16) | index`
  (`include/xrpl/protocol/SField.h:130`), and `SField` stores that as
  `fieldCode` alongside `fieldType` and `fieldValue`
  (`include/xrpl/protocol/SField.h:168`). Because the type occupies the
  high bits, sorting by `fieldCode` groups fields by type first, then by
  value within the type.
- Type IDs come from the `STYPE` table: `STI_UINT16 = 1`,
  `STI_UINT32 = 2`, `STI_AMOUNT = 6`, `STI_VL = 7`, `STI_ACCOUNT = 8`,
  `STI_OBJECT = 14`, `STI_ARRAY = 15`, `STI_UINT8 = 16`
  (`include/xrpl/protocol/SField.h:62` onwards).
- Concrete fields are declared in
  `include/xrpl/protocol/detail/sfields.macro`, e.g.
  `sfTransactionType` UINT16 value 2 (line 51), `sfFlags` UINT32 value 2
  (line 68), `sfSequence` UINT32 value 4 (line 70), `sfFee` AMOUNT
  value 8 (line 259), `sfSigningPubKey` VL value 3 (line 291),
  `sfTxnSignature` VL value 4 marked `SField::notSigning` (line 292),
  `sfAccount` ACCOUNT value 1 (line 324), `sfSigners` ARRAY value 3
  marked `notSigning` (line 420).
- A field is binary-serializable only when `fieldValue < 256`
  (`isBinary`, `include/xrpl/protocol/SField.h:249`); values above 256
  are discardable JSON-only fields such as `hash` (`isDiscardable`,
  line 259). Inclusion during serialization is
  `SField::shouldInclude` (line 287): value < 256 and, when signing
  fields are being omitted, the field must be a signing field.

## Canonical binary format

- `STObject::add(Serializer&, WhichFields)` serializes fields sorted by
  `fieldCode`, not insertion or pointer order
  (`src/libxrpl/protocol/STObject.cpp:929`; the sort is in
  `getSortedFields`, line 955, which also drops `STI_NOTPRESENT` fields
  and applies `shouldInclude`). The header comment states the same rule
  at `include/xrpl/protocol/STObject.h:447`.
- Each field is written as a field-ID header followed by its payload;
  after an OBJECT or ARRAY field an end marker `addFieldID(sType, 1)` is
  appended (`src/libxrpl/protocol/STObject.cpp:948` region).
- The field-ID header (`Serializer::addFieldID`,
  `src/libxrpl/protocol/Serializer.cpp:126`, declared
  `include/xrpl/protocol/Serializer.h:189`) requires type and name in
  1..255 and packs them in four cases: both < 16 in one byte
  `(type << 4) | name`; common type with uncommon name as
  `type << 4, name`; uncommon type with common name as `name, type`;
  both uncommon as `0, type, name`.
- Variable-length payloads are length-prefixed by
  `Serializer::addEncoded` (`src/libxrpl/protocol/Serializer.cpp:228`
  region): 1 byte up to 192, 2 bytes up to 12480, 3 bytes up to
  `maxVLLength = 918744` (`include/xrpl/protocol/Serializer.h:316`);
  negative or longer lengths throw `std::overflow_error`.
- Deserialization can enforce the same order: with
  `requireCanonicalOrder`, a field whose `fieldCode` is not greater than
  its predecessor throws "Fields in object are not in canonical order"
  (`src/libxrpl/protocol/STObject.cpp:279`).

## Signing serialization

- `STObject::addWithoutSigningFields` serializes with
  `omitSigningFields` (`include/xrpl/protocol/STObject.h:997`), so
  `notSigning` fields (`sfTxnSignature`, `sfSigners`) are excluded while
  signing fields such as `sfSigningPubKey` remain. The `WhichFields`
  enum values are chosen to pass straight into `shouldInclude`
  (`include/xrpl/protocol/STObject.h:437`).
- Transaction signing data is the `txSign` hash prefix followed by the
  omit-signing-fields serialization (`getSigningData`,
  `src/libxrpl/protocol/STTx.cpp:191`), and the signing hash is its
  SHA-512-half (`STTx::getSigningHash`,
  `src/libxrpl/protocol/STTx.cpp:197`, via
  `STObject::getSigningHash`, `src/libxrpl/protocol/STObject.cpp:418`).
  `sign()` signs exactly that data and then stores the signature in
  `sfTxnSignature` (`src/libxrpl/protocol/STTx.cpp:237` region), which
  is why the signature can change without changing the signed bytes.
- The transaction ID instead hashes the prefix `transactionID` plus the
  full serialization including signature (`STObject::getHash`,
  `src/libxrpl/protocol/STObject.cpp:409`; `tid_` assignments in
  `src/libxrpl/protocol/STTx.cpp:94`).
- Hash prefixes are 4-byte values, three ASCII bytes plus a zero byte,
  putting each hash in its own space
  (`include/xrpl/protocol/HashPrefix.h:32`): `transactionID = "TXN"`
  (line 57), `txSign = "STX"` (line 72), `txMultiSign = "SMT"`
  (line 75). `Serializer::getSHA512Half` is the first 32 bytes of
  SHA-512 over the serialized buffer
  (`src/libxrpl/protocol/Serializer.cpp:190` region).

## Model harness

`harness/model.py` is a synthetic, stdlib-only Python model of the rules
above. It does not execute, import, or link postfiatd; payloads (integer
words, an opaque 8-byte amount word, VL blobs, a 20-byte account) are
model inputs chosen to exercise field codes, the four field-ID cases and
their 15/16 boundaries, VL length tiers and boundaries (192/193,
12480/12481, 918744 and above), canonical ordering independent of
insertion order, OBJECT/ARRAY terminators, discardable-field exclusion,
signing omission (signature/signers out, pubkey in, signed bytes stable
under signature change but not sequence change), hash prefixes, and
SHA-512-half.

Result (unedited `logs/harness.log`, machine-readable
`logs/harness.json`): 55/55 checks passed.

- full serialization SHA-256:
  `282d9d79f85d4916fd0783f06d154b4e90fa4c8893fe2089726688c49a5d1314`
- signing serialization SHA-256:
  `6f599a03ed48c3acb5013d06bddb174b8b6470349cd6b0f1cbf5a713007a84ba`
- signing hash (SHA-512-half):
  `f9f6faa0928d1bd7bc1693215bfd360635ea55209f597e24b16cd06f8f9f6445`
- transaction ID (SHA-512-half):
  `4abc310e0f21463c2b0baff7ad3375e96dbb564cfbbe83dfde763765a638f332`

## Reproduce

```sh
python3 harness/model.py logs/harness.json > logs/harness.log
bash scripts/verify-upstream-pin.sh            # recorded pin
bash scripts/verify-upstream-pin.sh "$UPSTREAM_DIR"  # live checkout
sha256sum -c MANIFEST.sha256
```

Limitations: the model covers the serialization rules cited above only.
Amount/account/pathset payload encodings, template validation
(`SOTemplate`), and signature algorithms are out of scope; payload bytes
for those types are opaque model inputs, so the digests validate the
model's internal consistency with the cited rules, not byte equality
with a running postfiatd.
