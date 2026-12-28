#!/usr/bin/env python3
"""Synthetic model of postfiatd canonical binary serialization.

Stdlib-only re-implementation of the rules read at the pinned upstream
commit (see ../REPORT.md for file:line citations). This harness does NOT
execute, import, or link postfiatd; every byte below is produced by this
Python model from synthetic inputs.
"""
import hashlib
import json
import struct
import sys

# SerializedTypeID values (SField.h STYPE table).
STI = {"UINT16": 1, "UINT32": 2, "UINT64": 3, "UINT128": 4, "UINT256": 5,
       "AMOUNT": 6, "VL": 7, "ACCOUNT": 8, "OBJECT": 14, "ARRAY": 15,
       "UINT8": 16, "UINT160": 17, "PATHSET": 18, "VECTOR256": 19}
MAX_VL = 918744  # Serializer.h maxVLLength


def field_code(type_id, value):
    return (type_id << 16) | value


def field_id(type_id, name):
    """Serializer::addFieldID four-case header encoding."""
    assert 0 < type_id < 256 and 0 < name < 256
    if type_id < 16:
        if name < 16:
            return bytes([(type_id << 4) | name])
        return bytes([type_id << 4, name])
    if name < 16:
        return bytes([name, type_id])
    return bytes([0, type_id, name])


def encode_vl_length(length):
    """Serializer::addEncoded length-prefix tiers."""
    if length < 0:
        raise OverflowError("len<0")
    if length <= 192:
        return bytes([length])
    if length <= 12480:
        length -= 193
        return bytes([193 + (length >> 8), length & 0xFF])
    if length <= MAX_VL:
        length -= 12481
        return bytes([241 + (length >> 16), (length >> 8) & 0xFF,
                      length & 0xFF])
    raise OverflowError("lenlen")


def decode_vl_length(data):
    b0 = data[0]
    if b0 <= 192:
        return b0, 1
    if b0 <= 240:
        return 193 + ((b0 - 193) << 8) + data[1], 2
    return 12481 + ((b0 - 241) << 16) + (data[1] << 8) + data[2], 3


def add_vl(payload):
    return encode_vl_length(len(payload)) + payload


class Field:
    def __init__(self, name, type_name, value, payload, signing=True):
        self.name, self.type_id, self.value = name, STI[type_name], value
        self.payload, self.signing = payload, signing

    @property
    def code(self):
        return field_code(self.type_id, self.value)

    def should_include(self, with_signing):
        # SField::shouldInclude
        return self.value < 256 and (with_signing or self.signing)


def serialize(fields, with_signing=True):
    """STObject::add: sort by fieldCode, field-ID header, payload, and an
    (type, 1) terminator after OBJECT/ARRAY fields."""
    chosen = [f for f in fields if f.should_include(with_signing)]
    out = b""
    for f in sorted(chosen, key=lambda f: f.code):
        out += field_id(f.type_id, f.value) + f.payload
        if f.type_id in (STI["ARRAY"], STI["OBJECT"]):
            out += field_id(f.type_id, 1)
    return out


def hash_prefix(a, b, c):
    return (ord(a) << 24) + (ord(b) << 16) + (ord(c) << 8)


def sha512_half(data):
    return hashlib.sha512(data).digest()[:32]


def signing_bytes(fields):
    # STTx::getSigningData: txSign prefix + omitSigningFields serialization.
    return struct.pack(">I", hash_prefix("S", "T", "X")) + \
        serialize(fields, with_signing=False)


def tx_id_bytes(fields):
    return struct.pack(">I", hash_prefix("T", "X", "N")) + \
        serialize(fields, with_signing=True)


CHECKS = []


def check(name, cond):
    CHECKS.append((name, bool(cond)))
    return cond


def main():
    # Synthetic transaction-like field set. Payloads are model inputs:
    # fixed-width big-endian integers, VL payloads length-prefixed,
    # ACCOUNT as VL-encoded 20 bytes, AMOUNT as an opaque 8-byte word.
    acct = bytes(range(20))
    fields = [
        Field("TransactionType", "UINT16", 2, struct.pack(">H", 0)),
        Field("Flags", "UINT32", 2, struct.pack(">I", 0x80000000)),
        Field("Sequence", "UINT32", 4, struct.pack(">I", 42)),
        Field("Fee", "AMOUNT", 8, struct.pack(">Q", 0x400000000000000C)),
        Field("SigningPubKey", "VL", 3, add_vl(b"\xED" + bytes(32))),
        Field("TxnSignature", "VL", 4, add_vl(bytes(64)), signing=False),
        Field("Account", "ACCOUNT", 1, add_vl(acct)),
        Field("Signers", "ARRAY", 3, b"\x71\x00", signing=False),
    ]
    by_name = {f.name: f for f in fields}

    # Field codes: (type << 16) | value.
    check("field_code_transaction_type", by_name["TransactionType"].code == 0x00010002)
    check("field_code_flags", by_name["Flags"].code == 0x00020002)
    check("field_code_sequence", by_name["Sequence"].code == 0x00020004)
    check("field_code_fee", by_name["Fee"].code == 0x00060008)
    check("field_code_signing_pubkey", by_name["SigningPubKey"].code == 0x00070003)
    check("field_code_txn_signature", by_name["TxnSignature"].code == 0x00070004)
    check("field_code_account", by_name["Account"].code == 0x00080001)
    check("field_code_signers", by_name["Signers"].code == 0x000F0003)

    # Field-ID header: four cases.
    check("field_id_common_common", field_id(1, 2) == b"\x12")
    check("field_id_common_uncommon_name", field_id(2, 20) == b"\x20\x14")
    check("field_id_uncommon_type_common_name", field_id(16, 5) == b"\x05\x10")
    check("field_id_uncommon_uncommon", field_id(20, 30) == b"\x00\x14\x1e")
    check("field_id_boundary_15_15", field_id(15, 15) == b"\xff")
    check("field_id_boundary_15_16", field_id(15, 16) == b"\xf0\x10")
    check("field_id_boundary_16_15", field_id(16, 15) == b"\x0f\x10")
    check("field_id_boundary_16_16", field_id(16, 16) == b"\x00\x10\x10")
    for bad in ((0, 1), (1, 256)):
        try:
            field_id(*bad)
            ok = False
        except AssertionError:
            ok = True
        check(f"field_id_rejects_{bad[0]}_{bad[1]}", ok)

    # VL length tiers and boundaries.
    check("vl_len_0", encode_vl_length(0) == b"\x00")
    check("vl_len_192_one_byte", encode_vl_length(192) == b"\xc0")
    check("vl_len_193_two_bytes", encode_vl_length(193) == b"\xc1\x00")
    check("vl_len_12480_two_bytes", encode_vl_length(12480) == b"\xf0\xff")
    check("vl_len_12481_three_bytes", encode_vl_length(12481) == b"\xf1\x00\x00")
    check("vl_len_max_three_bytes", encode_vl_length(MAX_VL) == b"\xfe\xd4\x17")
    for n in (0, 192, 193, 12480, 12481, MAX_VL):
        enc = encode_vl_length(n)
        check(f"vl_len_roundtrip_{n}", decode_vl_length(enc) == (n, len(enc)))
    try:
        encode_vl_length(MAX_VL + 1)
        ok = False
    except OverflowError:
        ok = True
    check("vl_len_above_max_rejected", ok)
    try:
        encode_vl_length(-1)
        ok = False
    except OverflowError:
        ok = True
    check("vl_len_negative_rejected", ok)

    # Canonical ordering: insertion order must not matter.
    full = serialize(fields)
    check("insertion_order_irrelevant",
          serialize(list(reversed(fields))) == full)
    check("sorted_by_field_code",
          [f.name for f in sorted(fields, key=lambda f: f.code)] ==
          ["TransactionType", "Flags", "Sequence", "Fee", "SigningPubKey",
           "TxnSignature", "Account", "Signers"])
    check("full_serialization_prefix", full[:3] == b"\x12\x00\x00")
    check("array_terminator_present", full.endswith(b"\xf3\x71\x00\xf1"))
    obj = [Field("Signer", "OBJECT", 16, b"\x81\x00")]
    check("object_terminator_present",
          serialize(obj) == b"\xe0\x10\x81\x00\xe1")

    # shouldInclude: signing filter and discardable (value >= 256) fields.
    check("signing_field_included_when_omitting",
          by_name["SigningPubKey"].should_include(False))
    check("txn_signature_omitted_when_omitting",
          not by_name["TxnSignature"].should_include(False))
    check("txn_signature_included_in_full",
          by_name["TxnSignature"].should_include(True))
    check("signers_omitted_when_omitting",
          not by_name["Signers"].should_include(False))
    discardable = Field("hash", "UINT256", 257, bytes(32))
    check("discardable_never_included",
          not discardable.should_include(True) and
          not discardable.should_include(False))
    check("discardable_absent_from_bytes",
          serialize(fields + [discardable]) == full)

    # Signing serialization vs full serialization.
    signing = signing_bytes(fields)
    check("signing_prefix_stx", signing[:4] == b"STX\x00")
    check("txid_prefix_txn", tx_id_bytes(fields)[:4] == b"TXN\x00")
    check("signing_omits_signature_bytes",
          add_vl(bytes(64)) not in signing)
    check("signing_keeps_pubkey", add_vl(b"\xED" + bytes(32)) in signing)
    check("signing_shorter_than_full",
          len(signing) - 4 < len(full))
    mutated_sig = [f if f.name != "TxnSignature" else
                   Field("TxnSignature", "VL", 4, add_vl(b"\x01" * 64),
                         signing=False) for f in fields]
    check("signing_bytes_stable_under_signature_change",
          signing_bytes(mutated_sig) == signing)
    check("full_bytes_change_with_signature",
          serialize(mutated_sig) != full)
    mutated_seq = [f if f.name != "Sequence" else
                   Field("Sequence", "UINT32", 4, struct.pack(">I", 43))
                   for f in fields]
    check("signing_bytes_change_with_sequence",
          signing_bytes(mutated_seq) != signing)

    # Hash prefixes and SHA-512-half.
    check("hash_prefix_tx_sign_value", hash_prefix("S", "T", "X") == 0x53545800)
    check("hash_prefix_tx_id_value", hash_prefix("T", "X", "N") == 0x54584E00)
    check("sha512_half_is_32_bytes", len(sha512_half(signing)) == 32)
    check("signing_hash_differs_from_txid",
          sha512_half(signing) != sha512_half(tx_id_bytes(fields)))

    passed = sum(1 for _, ok in CHECKS if ok)
    digest = hashlib.sha256(full).hexdigest()
    signing_digest = hashlib.sha256(signing).hexdigest()
    result = {
        "model": "synthetic stdlib model; does not execute postfiatd",
        "checks_passed": passed,
        "checks_total": len(CHECKS),
        "checks": [{"name": n, "passed": ok} for n, ok in CHECKS],
        "full_serialization_hex": full.hex(),
        "full_serialization_sha256": digest,
        "signing_serialization_hex": signing.hex(),
        "signing_serialization_sha256": signing_digest,
        "signing_hash_sha512_half_hex": sha512_half(signing).hex(),
        "tx_id_sha512_half_hex": sha512_half(tx_id_bytes(fields)).hex(),
    }
    for name, ok in CHECKS:
        print(f"{'PASS' if ok else 'FAIL'} {name}")
    print(f"full_serialization_sha256 {digest}")
    print(f"signing_serialization_sha256 {signing_digest}")
    print(f"signing_hash_sha512_half {sha512_half(signing).hex()}")
    print(f"tx_id_sha512_half {sha512_half(tx_id_bytes(fields)).hex()}")
    print(f"RESULT {passed}/{len(CHECKS)} checks passed")
    if len(sys.argv) > 1:
        with open(sys.argv[1], "w", encoding="utf-8") as fh:
            json.dump(result, fh, indent=2, sort_keys=True)
            fh.write("\n")
    return 0 if passed == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
