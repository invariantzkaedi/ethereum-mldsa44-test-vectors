#!/usr/bin/env python3
"""Standalone zero-dependency verifier for EIP-8557 / ML-DSA-44 test vectors.

Enforces:
- Exact corpus counts (50 valid RSP, 50 valid JSON, 14 negative JSON)
- Exact byte lengths (pk=1312, sig=2420, msg=32, sm=2452, key=32)
- Uniqueness across all 50 valid keys, signatures, messages, and Keccak commitments
- 100% 1-to-1 correspondence between mldsa44_32.rsp and mldsa44_eip8557_vectors.json
- Explicit separation of OpenSSL operational errors (OP_ERROR) from cryptographic rejection
- Cryptographic checks on EIP-8557 Cases 1, 2, 3, and 5 (while clearly noting Cases 4 & 6 require an EL client)

Requires Python 3.10+ and OpenSSL 3.5+ (libcrypto.so.3 on Linux/WSL or libcrypto-3-x64.dll on Windows).
-O -B safe (zero assert statements).
"""
from __future__ import annotations

import ctypes
import json
import os
import sys
from pathlib import Path

EXPECTED_VALID_COUNT = 50
EXPECTED_NEG_COUNT = 14
PK_LEN = 1312
SIG_LEN = 2420
MSG_LEN = 32
SM_LEN = SIG_LEN + MSG_LEN
PROOF_LEN = PK_LEN + SIG_LEN

RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]
ROT = [
    [0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61], [28, 55, 25, 21, 56], [27, 20, 39, 8, 14],
]
MASK64 = 0xFFFFFFFFFFFFFFFF


def keccak256(data: bytes) -> bytes:
    def rotl(x: int, n: int) -> int:
        return x & MASK64 if n == 0 else ((x << n) | (x >> (64 - n))) & MASK64

    padded = bytearray(data) + bytearray([0x01])
    while len(padded) % 136 != 0:
        padded.append(0x00)
    padded[-1] ^= 0x80
    s = [[0] * 5 for _ in range(5)]
    for off in range(0, len(padded), 136):
        block = padded[off : off + 136]
        for idx in range(17):
            s[idx % 5][idx // 5] ^= int.from_bytes(block[8 * idx : 8 * idx + 8], "little")
        for r in range(24):
            c = [s[x][0] ^ s[x][1] ^ s[x][2] ^ s[x][3] ^ s[x][4] for x in range(5)]
            d = [c[(x - 1) % 5] ^ rotl(c[(x + 1) % 5], 1) for x in range(5)]
            for x in range(5):
                for y in range(5):
                    s[x][y] ^= d[x]
            b = [[0] * 5 for _ in range(5)]
            for x in range(5):
                for y in range(5):
                    b[y][(2 * x + 3 * y) % 5] = rotl(s[x][y], ROT[x][y])
            for x in range(5):
                for y in range(5):
                    s[x][y] = b[x][y] ^ ((~b[(x + 1) % 5][y]) & b[(x + 2) % 5][y])
            s[0][0] ^= RC[r]
    out = bytearray()
    for idx in range(4):
        out.extend(s[idx % 5][idx // 5].to_bytes(8, "little"))
    return bytes(out)


class _OSSL_PARAM(ctypes.Structure):
    _fields_ = [
        ("key", ctypes.c_char_p),
        ("data_type", ctypes.c_uint),
        ("data", ctypes.c_void_p),
        ("data_size", ctypes.c_size_t),
        ("return_size", ctypes.c_size_t),
    ]


def load_openssl():
    cands = ["libcrypto-3-x64.dll", "libcrypto-3.dll"] if os.name == "nt" else ["libcrypto.so.3", "libcrypto.so"]
    for cand in cands:
        try:
            lib = ctypes.CDLL(cand)
            lib.OpenSSL_version_num.restype = ctypes.c_ulong
            if int(lib.OpenSSL_version_num()) < 0x30500000:
                continue
            lib.OSSL_PARAM_construct_octet_string.restype = _OSSL_PARAM
            lib.OSSL_PARAM_construct_octet_string.argtypes = [ctypes.c_char_p, ctypes.c_void_p, ctypes.c_size_t]
            lib.OSSL_PARAM_construct_end.restype = _OSSL_PARAM
            lib.EVP_PKEY_new_raw_public_key_ex.restype = ctypes.c_void_p
            lib.EVP_PKEY_new_raw_public_key_ex.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t]
            lib.EVP_PKEY_free.argtypes = [ctypes.c_void_p]
            lib.EVP_MD_CTX_new.restype = ctypes.c_void_p
            lib.EVP_MD_CTX_free.argtypes = [ctypes.c_void_p]
            lib.EVP_DigestVerifyInit_ex.restype = ctypes.c_int
            lib.EVP_DigestVerifyInit_ex.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p), ctypes.c_char_p, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_void_p, ctypes.POINTER(_OSSL_PARAM)]
            lib.EVP_DigestVerify.restype = ctypes.c_int
            lib.EVP_DigestVerify.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t]
            return lib
        except (OSError, AttributeError):
            continue
    raise RuntimeError("OpenSSL 3.5+ (libcrypto) not found on this host")


def ossl_verify_status(lib, pk: bytes, sig: bytes, msg: bytes, ctx: bytes = b"") -> str:
    """Distinguish cryptographic rejection from OpenSSL operational errors."""
    if len(pk) != PK_LEN or len(sig) != SIG_LEN:
        return "REJECTED_LENGTH"
    if len(ctx) > 255:
        return "REJECTED_CTX_LEN"

    opk = lib.EVP_PKEY_new_raw_public_key_ex(None, b"ML-DSA-44", None, pk, len(pk))
    if not opk:
        return "OP_ERROR:EVP_PKEY_new_raw_public_key_ex"
    mctx = lib.EVP_MD_CTX_new()
    if not mctx:
        lib.EVP_PKEY_free(opk)
        return "OP_ERROR:EVP_MD_CTX_new"
    try:
        cbuf = ctypes.create_string_buffer(ctx, len(ctx))
        prm = (_OSSL_PARAM * 2)(
            lib.OSSL_PARAM_construct_octet_string(b"context-string", ctypes.cast(cbuf, ctypes.c_void_p), len(ctx)),
            lib.OSSL_PARAM_construct_end(),
        )
        if lib.EVP_DigestVerifyInit_ex(mctx, None, None, None, None, opk, prm) != 1:
            return "OP_ERROR:EVP_DigestVerifyInit_ex"
        rc = int(lib.EVP_DigestVerify(mctx, sig, len(sig), msg, len(msg)))
        if rc == 1:
            return "VALID"
        if rc == 0:
            return "REJECTED_CRYPTO"
        return f"OP_ERROR:EVP_DigestVerify_rc={rc}"
    finally:
        lib.EVP_MD_CTX_free(mctx)
        lib.EVP_PKEY_free(opk)


def require_valid(lib, pk: bytes, sig: bytes, msg: bytes, label: str, ctx: bytes = b"") -> None:
    st = ossl_verify_status(lib, pk, sig, msg, ctx)
    if st != "VALID":
        raise RuntimeError(f"Expected VALID on {label}, got {st}")


def require_rejected(lib, pk: bytes, sig: bytes, msg: bytes, label: str, ctx: bytes = b"") -> None:
    st = ossl_verify_status(lib, pk, sig, msg, ctx)
    if st.startswith("OP_ERROR"):
        raise RuntimeError(f"Operational OpenSSL failure on {label}: {st}")
    if st == "VALID":
        raise RuntimeError(f"Expected rejection on {label}, but got VALID")


def main() -> int:
    here = Path(__file__).resolve().parent
    if keccak256(b"").hex() != "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470":
        raise RuntimeError("Keccak-256 self-check failed")

    lib = load_openssl()

    # 1. Parse and verify mldsa44_32.rsp with strict length checks
    rsp_records = []
    cur: dict[str, str] = {}
    for raw in (here / "mldsa44_32.rsp").read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = [x.strip() for x in line.split("=", 1)]
        cur[k] = v
        if k == "sm":
            cnt = int(cur["count"])
            mlen = int(cur["mlen"])
            smlen = int(cur["smlen"])
            pk = bytes.fromhex(cur["pk"])
            msg = bytes.fromhex(cur["msg"])
            sm = bytes.fromhex(cur["sm"])
            if mlen != MSG_LEN or len(msg) != MSG_LEN or len(pk) != PK_LEN or smlen != SM_LEN or len(sm) != SM_LEN:
                raise RuntimeError(f"RSP length invariant violated at count={cnt}")
            sig, sm_msg = sm[:SIG_LEN], sm[SIG_LEN:]
            if sm_msg != msg:
                raise RuntimeError(f"RSP sm trailing message mismatch at count={cnt}")
            require_valid(lib, pk, sig, msg, f"rsp:{cnt}")
            rsp_records.append((cnt, pk, sig, msg))
            cur = {}

    if len(rsp_records) != EXPECTED_VALID_COUNT:
        raise RuntimeError(f"Expected {EXPECTED_VALID_COUNT} .rsp records, got {len(rsp_records)}")

    # 2. Verify JSON corpus, enforce exact counts, uniqueness, and 1:1 RSP<->JSON correspondence
    doc = json.loads((here / "mldsa44_eip8557_vectors.json").read_text(encoding="utf-8"))
    valid_json = doc.get("valid_32b_vectors", [])
    neg_json = doc.get("fips204_negative_vectors", [])
    if len(valid_json) != EXPECTED_VALID_COUNT:
        raise RuntimeError(f"Expected {EXPECTED_VALID_COUNT} valid JSON vectors, got {len(valid_json)}")
    if len(neg_json) != EXPECTED_NEG_COUNT:
        raise RuntimeError(f"Expected {EXPECTED_NEG_COUNT} negative JSON vectors, got {len(neg_json)}")

    seen_pks, seen_sigs, seen_msgs, seen_keys = set(), set(), set(), set()
    for idx, (v, (rsp_cnt, rsp_pk, rsp_sig, rsp_msg)) in enumerate(zip(valid_json, rsp_records)):
        if rsp_cnt != idx:
            raise RuntimeError(f"Non-sequential RSP count at index {idx}: {rsp_cnt}")
        pk = bytes.fromhex(v["pk"])
        sig = bytes.fromhex(v["sig"])
        msg = bytes.fromhex(v["msg"])
        key = bytes.fromhex(v["key_keccak256"])
        if len(pk) != PK_LEN or len(sig) != SIG_LEN or len(msg) != MSG_LEN or len(key) != 32:
            raise RuntimeError(f"JSON valid vector length invariant violated on {v['id']}")
        if (pk, sig, msg) != (rsp_pk, rsp_sig, rsp_msg):
            raise RuntimeError(f"RSP-to-JSON correspondence mismatch at index {idx}")
        if keccak256(pk) != key:
            raise RuntimeError(f"Keccak key mismatch on {v['id']}")
        require_valid(lib, pk, sig, msg, v["id"])
        seen_pks.add(pk)
        seen_sigs.add(sig)
        seen_msgs.add(msg)
        seen_keys.add(key)

    if len(seen_pks) != EXPECTED_VALID_COUNT or len(seen_sigs) != EXPECTED_VALID_COUNT or len(seen_msgs) != EXPECTED_VALID_COUNT or len(seen_keys) != EXPECTED_VALID_COUNT:
        raise RuntimeError("Uniqueness invariant violated across 50-vector corpus")

    # 3. Verify all 14 negative vectors (operational errors fail closed)
    neg_by_id = {}
    for nv in neg_json:
        pk = bytes.fromhex(nv["pk"])
        sig = bytes.fromhex(nv["sig"])
        msg = bytes.fromhex(nv["msg"])
        ctx = bytes.fromhex(nv["ctx"]) if nv["ctx"] else b""
        require_rejected(lib, pk, sig, msg, nv["id"], ctx)
        neg_by_id[nv["id"]] = nv

    # 4. Verify standalone cryptographic checks for EIP-8557 Cases 1, 2, 3, and 5
    cases = doc["eip8557_proof_frame_cases"]
    c1 = cases["case_1_zero_msg_resolves_to_sig_hash"]
    c1_pk, c1_sig, c1_sh = bytes.fromhex(c1["pk"]), bytes.fromhex(c1["sig"]), bytes.fromhex(c1["resolved_sig_hash"])
    if keccak256(c1_pk).hex() != c1["key_keccak256"]:
        raise RuntimeError("Case 1 key commitment mismatch")
    require_valid(lib, c1_pk, c1_sig, c1_sh, "eip8557:case_1_sig_hash")
    require_rejected(lib, c1_pk, c1_sig, b"\x00" * 32, "eip8557:case_1_unresolved_zero")

    c2 = cases["case_2_explicit_msg_claim"]
    c2_pk, c2_sig = bytes.fromhex(c2["pk"]), bytes.fromhex(c2["sig"])
    c2_msg, c2_sh = bytes.fromhex(c2["explicit_msg"]), bytes.fromhex(c2["non_matching_sig_hash"])
    if keccak256(c2_pk).hex() != c2["key_keccak256"]:
        raise RuntimeError("Case 2 key commitment mismatch")
    require_valid(lib, c2_pk, c2_sig, c2_msg, "eip8557:case_2_explicit_msg")
    require_rejected(lib, c2_pk, c2_sig, c2_sh, "eip8557:case_2_non_matching_sig_hash")

    c3 = cases["case_3_wrong_key_and_lengths"]
    c3_pk, c3_sig, c3_msg = bytes.fromhex(c3["base_pk"]), bytes.fromhex(c3["base_sig"]), bytes.fromhex(c3["base_msg"])
    require_valid(lib, c3_pk, c3_sig, c3_msg, "eip8557:case_3_base_valid")
    actual_key = keccak256(c3_pk).hex()
    if actual_key != c3["base_key_keccak256"]:
        raise RuntimeError("Case 3 base key mismatch")
    if actual_key == c3["wrong_key_keccak256"] or actual_key == c3["erc8543_key_keccak256"]:
        raise RuntimeError("Case 3 negative key unexpectedly matched keccak256(pk)")
    require_rejected(lib, c3_pk, c3_sig[:-1], c3_msg, "eip8557:case_3_proof_3731")
    require_rejected(lib, c3_pk, c3_sig + b"\x00", c3_msg, "eip8557:case_3_proof_3733")

    c5 = cases["case_5_malformed_hints_and_z_norm_bound"]
    for nid in c5["negative_vector_ids"]:
        if nid not in neg_by_id:
            raise RuntimeError(f"Case 5 references missing negative vector {nid}")

    print(
        f"OK: verified {len(rsp_records)}/50 .rsp vectors, {len(valid_json)}/50 JSON valid vectors "
        f"(100% unique, 1:1 RSP/JSON match), {len(neg_json)}/14 negative vectors, and "
        f"EIP-8557 standalone crypto checks (Cases 1, 2, 3, 5). "
        f"Note: Cases 4 & 6 are EL execution-layer spec assertions requiring an EIP-8141 client."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
