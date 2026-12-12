#!/usr/bin/env python3
"""Reproducible ML-DSA-44 (32-byte, pure, empty-context) fixture generator using OpenSSL 3.5+.

Generates fresh FIPS 204 ML-DSA-44 keypairs and signatures (note: OpenSSL ML-DSA signing
uses hedged randomness by default, so freshly generated keys and signatures differ across
runs; the 32-byte message schedule is deterministic, and each keccak256(pk) commitment is
deterministic for its generated public key).
-O -B safe (zero assert statements).
"""
from __future__ import annotations

import argparse
import ctypes
import json
import os
import sys
from pathlib import Path

from verify_vectors import _OSSL_PARAM, keccak256, load_openssl, ossl_verify_status

PK_LEN = 1312
SIG_LEN = 2420


def load_openssl_sign():
    lib = load_openssl()
    lib.EVP_PKEY_Q_keygen.restype = ctypes.c_void_p
    lib.EVP_PKEY_Q_keygen.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p]
    lib.EVP_PKEY_get_raw_public_key.restype = ctypes.c_int
    lib.EVP_PKEY_get_raw_public_key.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_size_t)]
    lib.EVP_DigestSignInit_ex.restype = ctypes.c_int
    lib.EVP_DigestSignInit_ex.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p), ctypes.c_char_p, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_void_p, ctypes.POINTER(_OSSL_PARAM)]
    lib.EVP_DigestSign.restype = ctypes.c_int
    lib.EVP_DigestSign.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_size_t), ctypes.c_char_p, ctypes.c_size_t]
    return lib


def generate_one(lib, msg: bytes) -> tuple[bytes, bytes]:
    pkey = lib.EVP_PKEY_Q_keygen(None, None, b"ML-DSA-44")
    if not pkey:
        raise RuntimeError("EVP_PKEY_Q_keygen(ML-DSA-44) failed")
    mctx = lib.EVP_MD_CTX_new()
    if not mctx:
        lib.EVP_PKEY_free(pkey)
        raise RuntimeError("EVP_MD_CTX_new failed")
    try:
        pk_len = ctypes.c_size_t(0)
        if lib.EVP_PKEY_get_raw_public_key(pkey, None, ctypes.byref(pk_len)) != 1 or pk_len.value != PK_LEN:
            raise RuntimeError(f"Unexpected ML-DSA-44 pk len: {pk_len.value}")
        pk_buf = ctypes.create_string_buffer(pk_len.value)
        if lib.EVP_PKEY_get_raw_public_key(pkey, pk_buf, ctypes.byref(pk_len)) != 1:
            raise RuntimeError("EVP_PKEY_get_raw_public_key failed")

        cbuf = ctypes.create_string_buffer(0)
        prm = (_OSSL_PARAM * 2)(
            lib.OSSL_PARAM_construct_octet_string(b"context-string", ctypes.cast(cbuf, ctypes.c_void_p), 0),
            lib.OSSL_PARAM_construct_end(),
        )
        if lib.EVP_DigestSignInit_ex(mctx, None, None, None, None, pkey, prm) != 1:
            raise RuntimeError("EVP_DigestSignInit_ex failed")
        sig_len = ctypes.c_size_t(0)
        if lib.EVP_DigestSign(mctx, None, ctypes.byref(sig_len), msg, len(msg)) != 1 or sig_len.value != SIG_LEN:
            raise RuntimeError(f"Unexpected ML-DSA-44 sig len: {sig_len.value}")
        sig_buf = ctypes.create_string_buffer(sig_len.value)
        if lib.EVP_DigestSign(mctx, sig_buf, ctypes.byref(sig_len), msg, len(msg)) != 1:
            raise RuntimeError("EVP_DigestSign failed")
        return pk_buf.raw, sig_buf.raw
    finally:
        lib.EVP_MD_CTX_free(mctx)
        lib.EVP_PKEY_free(pkey)


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate ML-DSA-44 32-byte empty-context fixtures via OpenSSL 3.5+.")
    parser.add_argument("--count", type=int, default=50)
    parser.add_argument("--out-dir", type=Path, default=Path("."))
    args = parser.parse_args()

    args.out_dir.mkdir(parents=True, exist_ok=True)
    lib = load_openssl_sign()

    base_msgs = [
        b"\x00" * 32,
        b"\xff" * 32,
        bytes(range(32)),
        b"\x80" + b"\x00" * 31,
        b"\x00" * 31 + b"\x01",
    ]
    msgs = [base_msgs[i] if i < len(base_msgs) else keccak256(f"eip-8557-mldsa44-vector-{i}".encode("utf-8")) for i in range(args.count)]

    rsp_lines = [
        "# FIPS 204 ML-DSA-44 Known Answer Test Vectors (32-byte messages, pure mode, empty context)",
        "# Generated via OpenSSL 3.5+ (ML-DSA-44) for EIP-8557 / PR #12902 conformance testing.",
        "# Format matches EIP-8051 assets/eip-8051/*.rsp: sm = signature (2420 B) || msg (32 B).",
        "",
    ]
    json_records = []
    for idx, msg in enumerate(msgs):
        pk, sig = generate_one(lib, msg)
        st = ossl_verify_status(lib, pk, sig, msg)
        if st != "VALID":
            raise RuntimeError(f"Self-verify failed on generated index {idx}: {st}")
        sm = sig + msg
        rsp_lines.extend([
            f"count = {idx}",
            "mlen = 32",
            f"msg = {msg.hex()}",
            f"pk = {pk.hex()}",
            f"smlen = {len(sm)}",
            f"sm = {sm.hex()}",
            "",
        ])
        json_records.append({
            "id": f"mldsa44_32:{idx}",
            "key_keccak256": keccak256(pk).hex(),
            "msg": msg.hex(),
            "pk": pk.hex(),
            "sig": sig.hex(),
            "expected": True,
        })

    (args.out_dir / "mldsa44_32.rsp").write_text("\n".join(rsp_lines), encoding="utf-8")
    (args.out_dir / "mldsa44_32_generated.json").write_bytes((json.dumps({"count": len(json_records), "valid_32b_vectors": json_records}, indent=2) + "\n").encode("utf-8"))
    print(f"OK: generated and verified {len(json_records)} ML-DSA-44 32-byte empty-context fixtures in {args.out_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
