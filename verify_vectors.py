#!/usr/bin/env python3
"""Standalone zero-dependency verifier for EIP-8557 / ML-DSA-44 test vectors.

Enforces:
- Exact corpus counts (50 valid RSP, 50 valid JSON, 14 tagged FIPS 204 negative JSON,
  5 valid EIP-8141 compute_sig_hash FrameTx vectors, 7 tagged negative EIP-8141 FrameTx vectors)
- Official EIP-8141 `compute_sig_hash` / `compute_tx_hash` oracle self-check (5/5 reference vectors
  from ethereum/EIPs assets/eip-8141/transaction-hash-vectors.json)
- Exact byte lengths (pk=1312, sig=2420, msg=32, sm=2452, key=32) and uniqueness across 50-corpus
- 100% 1-to-1 correspondence between mldsa44_32.rsp and mldsa44_eip8557_vectors.json
- Explicit separation of OpenSSL operational errors (OP_ERROR) from cryptographic rejection
- Exact EIP-8141 static limits (MAX_FRAMES = 64, max(intrinsic_gas + exec_gas, calldata_floor_gas)
  <= TX_MAX_GAS_LIMIT) plus frame-count and gas-cap boundary self-tests
- Strict negative metadata validation distinguishing diagnostic tags (expected_result, failure_stage)
  from consensus protocol outcomes (expected_protocol_outcome, spec_ref) plus negative controls
- Full EIP-8141 RLP round-trip, static frame constraint validation, `compute_sig_hash` /
  `compute_tx_hash` recomputation, `resolve_claim`, conditional EL scope checks, and OpenSSL
  ML-DSA-44 verification for every EIP-8141 valid and negative transaction vector.

Requires Python 3.10+ and OpenSSL 3.5+ (libcrypto.so.3 on Linux/WSL or libcrypto-3-x64.dll on Windows).
-O -B safe (zero assert statements).
"""
from __future__ import annotations

import copy
import ctypes
import json
import os
import sys
from pathlib import Path

EXPECTED_VALID_COUNT = 50
EXPECTED_NEG_COUNT = 14
EXPECTED_EIP8141_VALID_TX_COUNT = 5
EXPECTED_EIP8141_NEG_TX_COUNT = 7
PK_LEN = 1312
SIG_LEN = 2420
MSG_LEN = 32
SM_LEN = SIG_LEN + MSG_LEN
PROOF_LEN = PK_LEN + SIG_LEN

FRAME_TX_TYPE = 0x06
MODE_DEFAULT = 0
MODE_VERIFY = 1
MODE_SENDER = 2
MODE_PROOF = 3
APPROVE_EXECUTION = 0x01
APPROVE_PAYMENT = 0x02
APPROVE_SCOPE_MASK = 0x03
ATOMIC_BATCH_FLAG = 0x04
VERSIONED_HASH_VERSION_KZG = 0x01
MLDSA44_VERIFIER_ADDR = bytes.fromhex("00000000000000000000000000000000000081a4")
MAX_FRAMES = 64
TX_MAX_GAS_LIMIT = 16_777_216
FRAME_TX_INTRINSIC_COST = 12_000
FRAME_TX_PER_FRAME_COST = 475
TX_VALUE_COST = 6_000
STANDARD_TOKEN_COST = 4
TOTAL_COST_FLOOR_PER_TOKEN = 16
FLOOR_GAS_PER_BYTE = TOTAL_COST_FLOOR_PER_TOKEN * 4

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

# Pinned reference expectations from ethereum/EIPs assets/eip-8141/transaction-hash-vectors.json (commit 745181a)
EIP8141_OFFICIAL_HASH_VECTORS = [
    {
        "name": "no-proofs",
        "rawTransaction": "0x06f85b01c007941111111111111111111111111111111111111111f2cf010380c58301388080808412345678e10280943333333333333333333333333333333333333333c48275308080830080ffce880de0b6b3a7640000843b9aca00c0",
        "sigHash": "0xafa279cff409f933fc1c7551c08bf7ec5f7cc35124f6d8ac62ccb7aa8578aa8d",
        "proofDigests": [],
        "witnessHash": "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
        "txHash": "0x4a9d8f6d79d68cce3718e08df2317e39e5422098d54fbd4faa4fa37102d415a0",
    },
    {
        "name": "empty-proof",
        "rawTransaction": "0x06f8bd01c007941111111111111111111111111111111111111111f893f85f0380942222222222222222222222222222222222222222c4821f408080b84000000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000000cf010380c58301388080808412345678e10280943333333333333333333333333333333333333333c48275308080830080ffce880de0b6b3a7640000843b9aca00c0",
        "sigHash": "0x4204634a76c3462cbf6e5f52c6dc7136f0ee942c0df47a21d669eb4827a1bca4",
        "proofDigests": ["0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"],
        "witnessHash": "0x10ca3eff73ebec87d2394fc58560afeab86dac7a21f5e402ea0a55e5c8a6758f",
        "txHash": "0x0a120eec750116dcba2c8c001d20ea388199c761339319ae48f17847923ed974",
    },
    {
        "name": "mixed",
        "rawTransaction": "0x06f9014301c007941111111111111111111111111111111111111111f8f8f8610380942222222222222222222222222222222222222222c4821f408080b842000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000000001f8610380942222222222222222222222222222222222222222c4821f408080b842000000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000030002cf010380c58301388080808412345678e10280943333333333333333333333333333333333333333c48275308080830080ffce880de0b6b3a7640000843b9aca00e1a0010657f37554c781402a22917dee2f75def7ab966d7b770905398eba3c444014",
        "signingPreimage": "0x06f9014501c007941111111111111111111111111111111111111111f8faf8620380942222222222222222222222222222222222222222c4821f408080f843b8400000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000000000000002f8620380942222222222222222222222222222222222222222c4821f408080f843b8400000000000000000000000000000000000000000000000000000000000000002000000000000000000000000000000000000000000000000000000000000000302cf010380c58301388080808412345678e10280943333333333333333333333333333333333333333c48275308080830080ffce880de0b6b3a7640000843b9aca00e1a0010657f37554c781402a22917dee2f75def7ab966d7b770905398eba3c444014",
        "sigHash": "0x0359a55e5b1a9adf3d23ce51ddbcb28730d019f2baf784adc420c0f634871cd6",
        "proofDigests": [
            "0x49d03a195e239b52779866b33024210fc7dc66e9c2998975c0aa45c1702549d5",
            "0x3f36a6d26b0e24b34ebff24e48cf83e846d3c7e6f8fc24b4c3536e4be3fe6e5b",
        ],
        "witnessHash": "0xef7e3d8196c47f96bce16b7384851b2f72df40e2ef39c1e3f778bc1e4e3dc9b2",
        "txHash": "0x917901eaab808f576364c038681fc7b3ce5e222611c6e93ba8156b2dafb89095",
    },
    {
        "name": "replace-sighash-proof",
        "rawTransaction": "0x06f9014301c007941111111111111111111111111111111111111111f8f8f8610380942222222222222222222222222222222222222222c4821f408080b842000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000000002f8610380942222222222222222222222222222222222222222c4821f408080b842000000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000030002cf010380c58301388080808412345678e10280943333333333333333333333333333333333333333c48275308080830080ffce880de0b6b3a7640000843b9aca00e1a0010657f37554c781402a22917dee2f75def7ab966d7b770905398eba3c444014",
        "sigHash": "0x0359a55e5b1a9adf3d23ce51ddbcb28730d019f2baf784adc420c0f634871cd6",
        "proofDigests": [
            "0x3f36a6d26b0e24b34ebff24e48cf83e846d3c7e6f8fc24b4c3536e4be3fe6e5b",
            "0x3f36a6d26b0e24b34ebff24e48cf83e846d3c7e6f8fc24b4c3536e4be3fe6e5b",
        ],
        "witnessHash": "0x529e2c9a8c1a79af4f9a0896205a1504eecab91a5702bfe38a49c75495658272",
        "txHash": "0x827665a287b0f8b41bd0627f4900f6fa63d77fecc6b450773d9208221001aef6",
    },
    {
        "name": "replace-explicit-proof",
        "rawTransaction": "0x06f9014301c007941111111111111111111111111111111111111111f8f8f8610380942222222222222222222222222222222222222222c4821f408080b842000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000000001f8610380942222222222222222222222222222222222222222c4821f408080b842000000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000030001cf010380c58301388080808412345678e10280943333333333333333333333333333333333333333c48275308080830080ffce880de0b6b3a7640000843b9aca00e1a0010657f37554c781402a22917dee2f75def7ab966d7b770905398eba3c444014",
        "sigHash": "0x0359a55e5b1a9adf3d23ce51ddbcb28730d019f2baf784adc420c0f634871cd6",
        "proofDigests": [
            "0x49d03a195e239b52779866b33024210fc7dc66e9c2998975c0aa45c1702549d5",
            "0x49d03a195e239b52779866b33024210fc7dc66e9c2998975c0aa45c1702549d5",
        ],
        "witnessHash": "0xbaffc1e6f31bbe4c1f834a7777eaecaa1b8006fd6618056a95b7b9f2cab43773",
        "txHash": "0xf757c8496517b98f9f179b953c0294f0ac24655095317a5c5c7a7728eb9372f0",
    },
]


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


def rlp_int(n: int) -> bytes:
    if n < 0:
        raise ValueError(f"Negative integer in RLP: {n}")
    if n == 0:
        return b""
    return n.to_bytes((n.bit_length() + 7) // 8, "big")


def rlp_to_int(b: bytes) -> int:
    if len(b) > 0 and b[0] == 0:
        raise ValueError(f"Non-canonical RLP integer leading zero: {b.hex()}")
    return int.from_bytes(b, "big")


def rlp_encode(item: object) -> bytes:
    if isinstance(item, int):
        item = rlp_int(item)
    if isinstance(item, (bytes, bytearray)):
        b = bytes(item)
        if len(b) == 1 and b[0] < 0x80:
            return b
        if len(b) <= 55:
            return bytes([0x80 + len(b)]) + b
        lb = rlp_int(len(b))
        return bytes([0xB7 + len(lb)]) + lb + b
    if isinstance(item, (list, tuple)):
        body = b"".join(rlp_encode(x) for x in item)
        if len(body) <= 55:
            return bytes([0xC0 + len(body)]) + body
        lb = rlp_int(len(body))
        return bytes([0xF7 + len(lb)]) + lb + body
    raise TypeError(f"Unsupported RLP type: {type(item)}")


def _rlp_decode_at(buf: bytes, off: int):
    b0 = buf[off]
    if b0 < 0x80:
        return buf[off : off + 1], off + 1
    if b0 <= 0xB7:
        ln = b0 - 0x80
        start = off + 1
        val = buf[start : start + ln]
        if len(val) != ln or (ln == 1 and val[0] < 0x80):
            raise ValueError("Non-canonical short RLP bytes")
        return val, start + ln
    if b0 <= 0xBF:
        ll = b0 - 0xB7
        ln = rlp_to_int(buf[off + 1 : off + 1 + ll])
        if ln <= 55:
            raise ValueError("Non-canonical long RLP bytes length")
        start = off + 1 + ll
        val = buf[start : start + ln]
        if len(val) != ln:
            raise ValueError("Truncated long RLP bytes")
        return val, start + ln
    if b0 <= 0xF7:
        ln = b0 - 0xC0
        start = off + 1
        end = start + ln
        if end > len(buf):
            raise ValueError("Truncated short RLP list")
        items = []
        p = start
        while p < end:
            it, p = _rlp_decode_at(buf, p)
            items.append(it)
        if p != end:
            raise ValueError("Short RLP list boundary mismatch")
        return items, end
    ll = b0 - 0xF7
    ln = rlp_to_int(buf[off + 1 : off + 1 + ll])
    if ln <= 55:
        raise ValueError("Non-canonical long RLP list length")
    start = off + 1 + ll
    end = start + ln
    if end > len(buf):
        raise ValueError("Truncated long RLP list")
    items = []
    p = start
    while p < end:
        it, p = _rlp_decode_at(buf, p)
        items.append(it)
    if p != end:
        raise ValueError("Long RLP list boundary mismatch")
    return items, end


def rlp_decode(buf: bytes):
    val, end = _rlp_decode_at(buf, 0)
    if end != len(buf):
        raise ValueError("Trailing bytes in RLP payload")
    return val


def eip8141_build_raw_tx(tx_dict: dict) -> bytes:
    """Encode a canonical EIP-8141 FrameTx into 0x06 || RLP(payload)."""
    sender = bytes.fromhex(tx_dict["sender"].removeprefix("0x"))
    frames_rlp = []
    for f in tx_dict["frames"]:
        target_hex = f["target"]
        target_b = b"" if target_hex is None else bytes.fromhex(target_hex.removeprefix("0x"))
        data_b = bytes.fromhex(f["data"].removeprefix("0x"))
        frames_rlp.append([
            rlp_int(int(f["mode"])),
            rlp_int(int(f["flags"])),
            target_b,
            [rlp_int(int(f["limits"]["execution"])), rlp_int(int(f["limits"]["state"]))],
            rlp_int(int(f["value"])),
            data_b,
        ])
    fees_rlp = [rlp_int(int(tx_dict["fees"]["max_fee"])), rlp_int(int(tx_dict["fees"]["max_priority_fee_per_gas"]))]
    blobs_rlp = [bytes.fromhex(h.removeprefix("0x")) for h in tx_dict.get("blob_versioned_hashes", [])]
    payload = [
        rlp_int(int(tx_dict["chain_id"])),
        [],
        rlp_int(int(tx_dict["nonce"])),
        sender,
        frames_rlp,
        fees_rlp,
        blobs_rlp,
    ]
    return bytes([FRAME_TX_TYPE]) + rlp_encode(payload)


def eip8141_compute_hashes(raw_tx: bytes) -> dict:
    """Decode raw FrameTx, check outer structure, and compute signingPreimage, sigHash, proofDigests, witnessHash, txHash."""
    if not raw_tx or raw_tx[0] != FRAME_TX_TYPE:
        raise ValueError("Invalid tx type (expected 0x06 FRAME_TX_TYPE)")
    payload = rlp_decode(raw_tx[1:])
    if not isinstance(payload, list) or len(payload) != 7:
        raise ValueError("Expected 7-field EIP-8141 FrameTx RLP list")
    elided = copy.deepcopy(payload)
    proof_digests = []
    for f in elided[4]:
        mode = rlp_to_int(f[0])
        if mode == MODE_PROOF:
            data = f[5]
            if len(data) < 64:
                raise ValueError(f"PROOF frame data shorter than 64 bytes: {len(data)}")
            claim, proof = data[:64], data[64:]
            proof_digests.append(keccak256(proof))
            f[5] = [claim, rlp_int(len(proof))]
    signing_preimage = bytes([FRAME_TX_TYPE]) + rlp_encode(elided)
    sig_hash = keccak256(signing_preimage)
    witness_hash = keccak256(b"".join(proof_digests))
    tx_hash = keccak256(bytes([FRAME_TX_TYPE]) + rlp_encode([sig_hash, witness_hash]))
    return {
        "payload": payload,
        "signing_preimage": signing_preimage,
        "sig_hash": sig_hash,
        "proof_digests": proof_digests,
        "witness_hash": witness_hash,
        "tx_hash": tx_hash,
    }


def eip8141_tokens_in(data: bytes) -> int:
    zero_bytes = data.count(b"\x00")
    nonzero_bytes = len(data) - zero_bytes
    return zero_bytes + nonzero_bytes * 4


def eip8141_floor_tokens_in(data: bytes) -> int:
    return len(data) * 4


def eip8141_frame_data_tokens(mode: int, data: bytes) -> int:
    if mode == MODE_PROOF:
        return eip8141_tokens_in(data[:64]) + eip8141_floor_tokens_in(data[64:])
    return eip8141_tokens_in(data)


def eip8141_calc_gas_bounds(payload: list) -> dict[str, int]:
    """Compute pinned EIP-8141 intrinsic gas, calldata floor gas, execution gas, and static cap bound."""
    sender = payload[3]
    frames = payload[4]
    frame_data_cost = 0
    value_transfer_cost = 0
    content_bytes = 0
    total_frame_execution_gas = 0
    for f in frames:
        mode = rlp_to_int(f[0])
        target = f[2]
        exec_lim = rlp_to_int(f[3][0])
        value = rlp_to_int(f[4])
        data = f[5]
        frame_data_cost += STANDARD_TOKEN_COST * eip8141_frame_data_tokens(mode, data)
        if value > 0 and target != b"" and target != sender:
            value_transfer_cost += TX_VALUE_COST
        content_bytes += len(rlp_encode(f))
        total_frame_execution_gas += exec_lim
    intrinsic_gas = (
        FRAME_TX_INTRINSIC_COST
        + len(frames) * FRAME_TX_PER_FRAME_COST
        + frame_data_cost
        + value_transfer_cost
    )
    calldata_floor_gas = FRAME_TX_INTRINSIC_COST + FLOOR_GAS_PER_BYTE * content_bytes
    tx_gas_bound = max(intrinsic_gas + total_frame_execution_gas, calldata_floor_gas)
    return {
        "intrinsic_gas": intrinsic_gas,
        "total_frame_execution_gas": total_frame_execution_gas,
        "calldata_floor_gas": calldata_floor_gas,
        "tx_gas_bound": tx_gas_bound,
    }


def eip8141_validate_static_constraints(raw_tx: bytes) -> dict[str, int]:
    """Validate EIP-8141 static transaction, proof-frame, and complete static gas bounds."""
    if not raw_tx or raw_tx[0] != FRAME_TX_TYPE:
        raise ValueError("Invalid tx type")
    p = rlp_decode(raw_tx[1:])
    chain_id = rlp_to_int(p[0])
    nonce_keys = p[1]
    nonce = rlp_to_int(p[2])
    sender = p[3]
    frames = p[4]
    fees = p[5]
    blobs = p[6]
    if chain_id >= (1 << 256):
        raise ValueError("chain_id >= 2^256")
    if nonce_keys != []:
        raise ValueError("nonce_keys must be empty")
    if nonce >= (1 << 64) - 1:
        raise ValueError("nonce >= 2^64 - 1")
    max_fee = rlp_to_int(fees[0])
    max_prio = rlp_to_int(fees[1])
    if max_fee >= (1 << 256) or max_prio >= (1 << 256):
        raise ValueError("fee >= 2^256")
    if max_prio > max_fee:
        raise ValueError("max_priority_fee_per_gas > max_fee")
    if not (0 < len(frames) <= MAX_FRAMES):
        raise ValueError("invalid frame count")
    if len(sender) != 20:
        raise ValueError("sender must be 20 bytes")
    for h in blobs:
        if len(h) != 32 or h[0] != VERSIONED_HASH_VERSION_KZG:
            raise ValueError("invalid KZG blob versioned hash")
    total_gas = 0
    for i, f in enumerate(frames):
        mode = rlp_to_int(f[0])
        flags = rlp_to_int(f[1])
        target = f[2]
        exec_lim = rlp_to_int(f[3][0])
        state_lim = rlp_to_int(f[3][1])
        value = rlp_to_int(f[4])
        data = f[5]
        if mode not in (MODE_DEFAULT, MODE_VERIFY, MODE_SENDER, MODE_PROOF):
            raise ValueError(f"invalid frame mode {mode}")
        if not (len(target) == 0 or len(target) == 20):
            raise ValueError(f"invalid frame target len {len(target)}")
        if value >= (1 << 256):
            raise ValueError("value >= 2^256")
        if mode != MODE_SENDER and value != 0:
            raise ValueError("non-zero value outside SENDER frame")
        total_gas += exec_lim + state_lim
        if total_gas >= (1 << 64):
            raise ValueError("total_frame_gas >= 2^64")
        if mode == MODE_PROOF:
            if i > 0 and rlp_to_int(frames[i - 1][0]) != MODE_PROOF:
                raise ValueError("PROOF frames must lead frame list")
            if flags != 0 or state_lim != 0:
                raise ValueError("PROOF frame must have flags=0 and limits.state=0")
            if len(data) < 64 or data[:32] == b"\x00" * 32:
                raise ValueError("PROOF frame data < 64B or zero key")
        else:
            if (flags & ~(APPROVE_SCOPE_MASK | ATOMIC_BATCH_FLAG)) != 0:
                raise ValueError("reserved frame flag set")
        if flags & APPROVE_EXECUTION:
            if not (len(target) == 0 or target == sender):
                raise ValueError("APPROVE_EXECUTION requires target None or tx.sender")
        if flags & ATOMIC_BATCH_FLAG:
            if mode == MODE_VERIFY or i + 1 >= len(frames) or rlp_to_int(frames[i + 1][0]) == MODE_VERIFY:
                raise ValueError("invalid ATOMIC_BATCH_FLAG usage")
        if (flags & ATOMIC_BATCH_FLAG) or (i > 0 and (rlp_to_int(frames[i - 1][1]) & ATOMIC_BATCH_FLAG)):
            if (flags & APPROVE_SCOPE_MASK) != 0:
                raise ValueError("atomic batch frame cannot carry approve scope")
    bounds = eip8141_calc_gas_bounds(p)
    if bounds["tx_gas_bound"] > TX_MAX_GAS_LIMIT:
        raise ValueError(f"tx gas bound {bounds['tx_gas_bound']} exceeds TX_MAX_GAS_LIMIT {TX_MAX_GAS_LIMIT}")
    return bounds


def _make_synthetic_frame_tx(frames: list[dict]) -> bytes:
    return eip8141_build_raw_tx({
        "chain_id": 1,
        "nonce_keys": [],
        "nonce": 0,
        "sender": "0x1111111111111111111111111111111111111111",
        "frames": frames,
        "fees": {"max_fee": 1000000000, "max_priority_fee_per_gas": 1000000},
        "blob_versioned_hashes": [],
    })


def verify_eip8141_static_constraint_boundaries() -> dict[str, str]:
    """Self-test EKK-01 frame count (0, 1, 64, 65) and EKK-02 gas-cap boundaries."""
    base_frame = {
        "mode": MODE_DEFAULT,
        "flags": 0,
        "target": "0x2222222222222222222222222222222222222222",
        "limits": {"execution": 21000, "state": 0},
        "value": 0,
        "data": "0x",
    }

    # EKK-01: 0 frames -> reject; 1 frame -> accept; 64 frames -> accept; 65 frames -> reject
    try:
        eip8141_validate_static_constraints(_make_synthetic_frame_tx([]))
    except ValueError:
        pass
    else:
        raise RuntimeError("EKK-01 boundary failure: 0 frames unexpectedly accepted")

    eip8141_validate_static_constraints(_make_synthetic_frame_tx([dict(base_frame)]))
    eip8141_validate_static_constraints(_make_synthetic_frame_tx([dict(base_frame) for _ in range(MAX_FRAMES)]))

    try:
        eip8141_validate_static_constraints(_make_synthetic_frame_tx([dict(base_frame) for _ in range(MAX_FRAMES + 1)]))
    except ValueError:
        pass
    else:
        raise RuntimeError("EKK-01 boundary failure: 65 frames unexpectedly accepted")

    # EKK-02: exact intrinsic + exec cap (TX_MAX_GAS_LIMIT accepted, TX_MAX_GAS_LIMIT + 1 rejected)
    probe = _make_synthetic_frame_tx([{
        "mode": MODE_DEFAULT,
        "flags": 0,
        "target": "0x2222222222222222222222222222222222222222",
        "limits": {"execution": 0, "state": 0},
        "value": 0,
        "data": "0x",
    }])
    probe_bounds = eip8141_validate_static_constraints(probe)
    exact_exec = TX_MAX_GAS_LIMIT - probe_bounds["intrinsic_gas"]
    at_cap = _make_synthetic_frame_tx([{
        "mode": MODE_DEFAULT,
        "flags": 0,
        "target": "0x2222222222222222222222222222222222222222",
        "limits": {"execution": exact_exec, "state": 0},
        "value": 0,
        "data": "0x",
    }])
    at_cap_bounds = eip8141_validate_static_constraints(at_cap)
    if at_cap_bounds["tx_gas_bound"] != TX_MAX_GAS_LIMIT:
        raise RuntimeError(f"EKK-02 exact cap mismatch: {at_cap_bounds}")

    over_cap = _make_synthetic_frame_tx([{
        "mode": MODE_DEFAULT,
        "flags": 0,
        "target": "0x2222222222222222222222222222222222222222",
        "limits": {"execution": exact_exec + 1, "state": 0},
        "value": 0,
        "data": "0x",
    }])
    try:
        eip8141_validate_static_constraints(over_cap)
    except ValueError:
        pass
    else:
        raise RuntimeError("EKK-02 boundary failure: intrinsic+exec > TX_MAX_GAS_LIMIT unexpectedly accepted")

    # EKK-02: calldata_floor_gas > TX_MAX_GAS_LIMIT even when intrinsic + exec < TX_MAX_GAS_LIMIT
    floor_over_tx = _make_synthetic_frame_tx([{
        "mode": MODE_DEFAULT,
        "flags": 0,
        "target": "0x2222222222222222222222222222222222222222",
        "limits": {"execution": 0, "state": 0},
        "value": 0,
        "data": "0x" + ("00" * 262_500),
    }])
    try:
        eip8141_validate_static_constraints(floor_over_tx)
    except ValueError:
        pass
    else:
        raise RuntimeError("EKK-02 boundary failure: calldata_floor_gas > TX_MAX_GAS_LIMIT unexpectedly accepted")

    return {
        "max_frames": str(MAX_FRAMES),
        "frames_tested": "0(reject),1(pass),64(pass),65(reject)",
        "gas_cap_tested": "intrinsic+exec==cap(pass),cap+1(reject),calldata_floor>cap(reject)",
    }


def eip8141_resolve_claim(frame_data: bytes, sig_hash: bytes) -> tuple[bytes, bytes, bytes]:
    key, msg, proof = frame_data[:32], frame_data[32:64], frame_data[64:]
    if msg == b"\x00" * 32:
        msg = sig_hash
    return key, msg, proof


def verify_eip8141_official_hash_vectors() -> None:
    """Self-test compute_sig_hash & compute_tx_hash against all 5 upstream EIP-8141 vectors."""
    for v in EIP8141_OFFICIAL_HASH_VECTORS:
        raw = bytes.fromhex(v["rawTransaction"].removeprefix("0x"))
        rt = bytes([FRAME_TX_TYPE]) + rlp_encode(rlp_decode(raw[1:]))
        if rt != raw:
            raise RuntimeError(f"EIP-8141 oracle round-trip failed on {v['name']}")
        comp = eip8141_compute_hashes(raw)
        if "signingPreimage" in v and "0x" + comp["signing_preimage"].hex() != v["signingPreimage"]:
            raise RuntimeError(f"EIP-8141 oracle signingPreimage mismatch on {v['name']}")
        if "0x" + comp["sig_hash"].hex() != v["sigHash"]:
            raise RuntimeError(f"EIP-8141 oracle sigHash mismatch on {v['name']}")
        if ["0x" + d.hex() for d in comp["proof_digests"]] != v["proofDigests"]:
            raise RuntimeError(f"EIP-8141 oracle proofDigests mismatch on {v['name']}")
        if "0x" + comp["witness_hash"].hex() != v["witnessHash"]:
            raise RuntimeError(f"EIP-8141 oracle witnessHash mismatch on {v['name']}")
        if "0x" + comp["tx_hash"].hex() != v["txHash"]:
            raise RuntimeError(f"EIP-8141 oracle txHash mismatch on {v['name']}")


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
    if len(pk) != PK_LEN:
        return "REJECTED_PK_LENGTH"
    if len(sig) != SIG_LEN:
        return "REJECTED_SIG_LENGTH"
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


def require_rejected(lib, pk: bytes, sig: bytes, msg: bytes, label: str, ctx: bytes = b"") -> str:
    st = ossl_verify_status(lib, pk, sig, msg, ctx)
    if st.startswith("OP_ERROR"):
        raise RuntimeError(f"Operational OpenSSL failure on {label}: {st}")
    if st == "VALID":
        raise RuntimeError(f"Expected rejection on {label}, but got VALID")
    return st


STAGE_ALLOWED_RESULTS = {
    "fips204_hint_unpack": {
        "INVALID_HINT_DUPLICATE_INDEX",
        "INVALID_HINT_DECREASING_INDEX",
        "INVALID_HINT_DECREASING_CUMULATIVE_COUNT",
        "INVALID_HINT_EXCEEDS_OMEGA",
        "INVALID_HINT_NONZERO_TRAILING_PADDING",
    },
    "fips204_z_norm_bound": {
        "INVALID_Z_NORM_OUT_OF_RANGE",
    },
    "fips204_commitment_check": {
        "INVALID_COMMITMENT_MISMATCH",
        "INVALID_MSG_UNRESOLVED_ZERO",
    },
    "verifier_input_length": {
        "INVALID_PK_LENGTH",
        "INVALID_SIG_LENGTH",
        "INVALID_PROOF_LENGTH",
    },
    "verifier_key_binding": {
        "INVALID_KEY_MISMATCH",
        "INVALID_KEY_ERC8543_CONFUSION",
    },
    "frame_execution_gas_check": {
        "INSUFFICIENT_VERIFIER_GAS",
    },
    "evm_non_proof_call_dispatch": {
        "EXCEPTIONAL_HALT_CLAIM_ONLY_CALL",
    },
}

_CRYPTO_VERIFIER_STAGES = {
    "fips204_hint_unpack",
    "fips204_z_norm_bound",
    "fips204_commitment_check",
    "verifier_input_length",
    "verifier_key_binding",
}


def validate_negative_metadata(obj: dict, label: str) -> None:
    """Enforce strict enumerations, field types, stage consistency, and diagnostic vs consensus separation."""
    if type(obj) is not dict:
        raise RuntimeError(f"Expected dict metadata on {label}")
    for req in ("expected_result", "failure_stage", "expected_protocol_outcome", "spec_ref"):
        if req not in obj or obj[req] is None:
            raise RuntimeError(f"Missing negative outcome tag {req!r} on {label}")

    exp_res = obj["expected_result"]
    stage = obj["failure_stage"]
    spec_ref = obj["spec_ref"]
    out = obj["expected_protocol_outcome"]

    if type(exp_res) is not str or not exp_res.strip():
        raise RuntimeError(f"Invalid expected_result type/empty on {label}")
    if type(stage) is not str or stage not in STAGE_ALLOWED_RESULTS:
        raise RuntimeError(f"Unknown failure_stage {stage!r} on {label}")
    if exp_res not in STAGE_ALLOWED_RESULTS[stage]:
        raise RuntimeError(f"Stage/result mismatch on {label}: {stage!r} cannot emit {exp_res!r}")
    if type(spec_ref) is not str or not spec_ref.strip():
        raise RuntimeError(f"Invalid spec_ref type/empty on {label}")
    if type(out) is not dict:
        raise RuntimeError(f"expected_protocol_outcome must be a dict on {label}")

    if stage in _CRYPTO_VERIFIER_STAGES:
        exp_keys = {"verifier_return", "claim_holds", "tx_valid", "call_halted_exceptionally"}
        if set(out.keys()) != exp_keys:
            raise RuntimeError(f"Unexpected outcome keys on {label}: {sorted(out.keys())}")
        if (
            out["verifier_return"] is not False
            or out["claim_holds"] is not False
            or out["tx_valid"] is not False
            or out["call_halted_exceptionally"] is not False
        ):
            raise RuntimeError(f"Inconsistent crypto/verifier protocol outcome on {label}: {out}")
    elif stage == "frame_execution_gas_check":
        exp_keys = {"verifier_return", "claim_holds", "tx_valid", "call_halted_exceptionally"}
        if set(out.keys()) != exp_keys:
            raise RuntimeError(f"Unexpected gas outcome keys on {label}: {sorted(out.keys())}")
        if (
            out["verifier_return"] is not None
            or out["claim_holds"] is not False
            or out["tx_valid"] is not False
            or out["call_halted_exceptionally"] is not True
        ):
            raise RuntimeError(f"Inconsistent frame gas protocol outcome on {label}: {out}")
    elif stage == "evm_non_proof_call_dispatch":
        exp_keys = {
            "verifier_return",
            "claim_holds",
            "enclosing_tx_valid_if_otherwise_valid",
            "call_halted_exceptionally",
            "caller_push_value",
        }
        if set(out.keys()) != exp_keys:
            raise RuntimeError(f"Unexpected Case 6 outcome keys on {label}: {sorted(out.keys())}")
        if (
            out["verifier_return"] is not None
            or out["claim_holds"] is not False
            or out["enclosing_tx_valid_if_otherwise_valid"] is not True
            or out["call_halted_exceptionally"] is not True
            or type(out["caller_push_value"]) is not int
            or out["caller_push_value"] != 0
        ):
            raise RuntimeError(f"Inconsistent Case 6 protocol outcome on {label}: {out}")

    raw_txt = json.dumps(obj)
    if "wasm_rc" in raw_txt:
        raise RuntimeError(f"Non-neutral implementation detail found on {label}")


def verify_negative_metadata_controls() -> int:
    """Negative controls proving validate_negative_metadata rejects bad enums/types/outcomes fail-closed."""
    valid_base = {
        "expected_result": "INVALID_KEY_MISMATCH",
        "failure_stage": "verifier_key_binding",
        "expected_protocol_outcome": {
            "verifier_return": False,
            "claim_holds": False,
            "tx_valid": False,
            "call_halted_exceptionally": False,
        },
        "spec_ref": "EIP-8557#Specification",
    }
    bad_controls = [
        ("unknown_result", {**valid_base, "expected_result": "NOT_A_REAL_CODE"}),
        ("unknown_stage", {**valid_base, "failure_stage": "invented_stage"}),
        ("stage_result_mismatch", {**valid_base, "failure_stage": "fips204_hint_unpack"}),
        (
            "verifier_return_true_on_neg",
            {
                **valid_base,
                "expected_protocol_outcome": {**valid_base["expected_protocol_outcome"], "verifier_return": True},
            },
        ),
        (
            "tx_valid_true_on_proof_fail",
            {
                **valid_base,
                "expected_protocol_outcome": {**valid_base["expected_protocol_outcome"], "tx_valid": True},
            },
        ),
        (
            "unconditional_tx_valid_on_case6",
            {
                "expected_result": "EXCEPTIONAL_HALT_CLAIM_ONLY_CALL",
                "failure_stage": "evm_non_proof_call_dispatch",
                "expected_protocol_outcome": {
                    "verifier_return": None,
                    "claim_holds": False,
                    "tx_valid": True,
                    "call_halted_exceptionally": True,
                    "caller_push_value": 0,
                },
                "spec_ref": "EIP-8557#Specification",
            },
        ),
        ("wasm_rc_leak", {**valid_base, "wasm_rc": -2}),
    ]
    for name, sample in bad_controls:
        try:
            validate_negative_metadata(sample, f"neg_control:{name}")
        except RuntimeError:
            pass
        else:
            raise RuntimeError(f"EKK-03 negative control {name!r} failed to reject invalid metadata")
    return len(bad_controls)


def main() -> int:
    here = Path(__file__).resolve().parent
    if keccak256(b"").hex() != "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470":
        raise RuntimeError("Keccak-256 self-check failed")

    verify_eip8141_official_hash_vectors()
    boundary_info = verify_eip8141_static_constraint_boundaries()
    neg_ctrl_count = verify_negative_metadata_controls()
    lib = load_openssl()

    # 1. Parse and verify mldsa44_32.rsp with strict length checks (byte-identical to commit 1fb5321a)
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

    # 2. Verify JSON corpus, enforce exact counts, uniqueness, metadata semantics, and 1:1 RSP<->JSON correspondence
    doc = json.loads((here / "mldsa44_eip8557_vectors.json").read_text(encoding="utf-8"))
    meta_sem = doc.get("metadata_semantics")
    if (
        type(meta_sem) is not dict
        or meta_sem.get("diagnostic_fields") != ["expected_result", "failure_stage"]
        or meta_sem.get("consensus_fields") != ["expected_protocol_outcome", "spec_ref"]
        or type(meta_sem.get("note")) is not str
        or not meta_sem["note"].strip()
    ):
        raise RuntimeError("Missing or malformed metadata_semantics block (diagnostic vs consensus separation)")
    valid_json = doc.get("valid_32b_vectors", [])
    neg_json = doc.get("fips204_negative_vectors", [])
    eip8141_valid = doc.get("eip8141_sig_hash_vectors", [])
    eip8141_neg = doc.get("eip8141_negative_tx_vectors", [])
    if len(valid_json) != EXPECTED_VALID_COUNT:
        raise RuntimeError(f"Expected {EXPECTED_VALID_COUNT} valid JSON vectors, got {len(valid_json)}")
    if len(neg_json) != EXPECTED_NEG_COUNT:
        raise RuntimeError(f"Expected {EXPECTED_NEG_COUNT} negative JSON vectors, got {len(neg_json)}")
    if len(eip8141_valid) != EXPECTED_EIP8141_VALID_TX_COUNT:
        raise RuntimeError(f"Expected {EXPECTED_EIP8141_VALID_TX_COUNT} EIP-8141 valid txs, got {len(eip8141_valid)}")
    if len(eip8141_neg) != EXPECTED_EIP8141_NEG_TX_COUNT:
        raise RuntimeError(f"Expected {EXPECTED_EIP8141_NEG_TX_COUNT} EIP-8141 negative txs, got {len(eip8141_neg)}")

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

    # 3. Verify all 14 tagged negative vectors (operational errors fail closed)
    neg_by_id = {}
    for nv in neg_json:
        validate_negative_metadata(nv, nv["id"])
        if nv.get("expected") is not False:
            raise RuntimeError(f"Expected False on negative vector {nv['id']}")
        pk = bytes.fromhex(nv["pk"])
        sig = bytes.fromhex(nv["sig"])
        msg = bytes.fromhex(nv["msg"])
        ctx = bytes.fromhex(nv["ctx"]) if nv["ctx"] else b""
        st = require_rejected(lib, pk, sig, msg, nv["id"], ctx)
        if nv["expected_result"] == "INVALID_PK_LENGTH" and st != "REJECTED_PK_LENGTH":
            raise RuntimeError(f"Expected REJECTED_PK_LENGTH on {nv['id']}, got {st}")
        if nv["expected_result"] == "INVALID_SIG_LENGTH" and st != "REJECTED_SIG_LENGTH":
            raise RuntimeError(f"Expected REJECTED_SIG_LENGTH on {nv['id']}, got {st}")
        neg_by_id[nv["id"]] = nv

    # 4. Verify all 5 canonical EIP-8141 compute_sig_hash(tx) valid FrameTx vectors
    proof_frame_count = 0
    for txv in eip8141_valid:
        if "expected_tx_valid" in txv:
            raise RuntimeError(f"Unconditional expected_tx_valid still present on {txv['id']}")
        if txv.get("expected_claim_valid") is not True or txv.get("expected_tx_valid_conditional") is not True:
            raise RuntimeError(f"Missing conditional validity flags on {txv['id']}")
        precond = txv.get("tx_validity_preconditions")
        if type(precond) is not str or not precond.strip():
            raise RuntimeError(f"Missing tx_validity_preconditions on {txv['id']}")
        raw = bytes.fromhex(txv["rawTransaction"].removeprefix("0x"))
        built = eip8141_build_raw_tx(txv["tx"])
        if raw != built:
            raise RuntimeError(f"rawTransaction encoding mismatch on {txv['id']}")
        eip8141_validate_static_constraints(raw)
        comp = eip8141_compute_hashes(raw)
        if "0x" + comp["signing_preimage"].hex() != txv["signingPreimage"]:
            raise RuntimeError(f"signingPreimage mismatch on {txv['id']}")
        if "0x" + comp["sig_hash"].hex() != txv["sigHash"]:
            raise RuntimeError(f"sigHash mismatch on {txv['id']}")
        if ["0x" + d.hex() for d in comp["proof_digests"]] != txv["proofDigests"]:
            raise RuntimeError(f"proofDigests mismatch on {txv['id']}")
        if "0x" + comp["witness_hash"].hex() != txv["witnessHash"]:
            raise RuntimeError(f"witnessHash mismatch on {txv['id']}")
        if "0x" + comp["tx_hash"].hex() != txv["txHash"]:
            raise RuntimeError(f"txHash mismatch on {txv['id']}")

        frames_rlp = comp["payload"][4]
        for pf in txv["proof_frames"]:
            fi = pf["frame_index"]
            f_rlp = frames_rlp[fi]
            if rlp_to_int(f_rlp[0]) != MODE_PROOF or f_rlp[2] != MLDSA44_VERIFIER_ADDR:
                raise RuntimeError(f"Frame {fi} on {txv['id']} is not a PROOF frame targeting 0x81a4")
            key, resolved_msg, proof = eip8141_resolve_claim(f_rlp[5], comp["sig_hash"])
            if len(proof) != PROOF_LEN:
                raise RuntimeError(f"Bad proof length on {txv['id']} frame {fi}: {len(proof)}")
            pk, sig = proof[:PK_LEN], proof[PK_LEN:]
            if key != keccak256(pk):
                raise RuntimeError(f"Claim key != keccak256(pk) on {txv['id']} frame {fi}")
            if pk.hex() != pf["pk"] or sig.hex() != pf["sig"] or key.hex() != pf["key_keccak256"]:
                raise RuntimeError(f"Proof frame payload mismatch vs decoded FrameTx on {txv['id']} frame {fi}")
            if resolved_msg.hex() != pf["resolved_msg"]:
                raise RuntimeError(f"resolve_claim mismatch on {txv['id']} frame {fi}")
            require_valid(lib, pk, sig, resolved_msg, f"{txv['id']}:frame{fi}")
            if pf["msg_resolution"] == "zero_msg_resolved_to_sig_hash":
                require_rejected(lib, pk, sig, b"\x00" * 32, f"{txv['id']}:frame{fi}:unresolved_zero")
            elif pf["msg_resolution"] == "explicit_msg_literal":
                require_rejected(lib, pk, sig, comp["sig_hash"], f"{txv['id']}:frame{fi}:wrong_sighash")
            proof_frame_count += 1

    # 5. Verify all 7 tagged EIP-8141 negative FrameTx vectors
    for ntx in eip8141_neg:
        validate_negative_metadata(ntx, ntx["id"])
        raw = bytes.fromhex(ntx["rawTransaction"].removeprefix("0x"))
        eip8141_validate_static_constraints(raw)
        comp = eip8141_compute_hashes(raw)
        if "0x" + comp["sig_hash"].hex() != ntx["sigHash"] or "0x" + comp["tx_hash"].hex() != ntx["txHash"]:
            raise RuntimeError(f"Negative tx hash mismatch on {ntx['id']}")
        f_rlp = comp["payload"][4][ntx["proof_frame_index"]]
        key, resolved_msg, proof = eip8141_resolve_claim(f_rlp[5], comp["sig_hash"])
        if ntx["failure_stage"] == "verifier_input_length":
            if len(proof) == PROOF_LEN:
                raise RuntimeError(f"Expected non-3732 proof length on {ntx['id']}")
        elif ntx["failure_stage"] == "verifier_key_binding":
            if len(proof) != PROOF_LEN or key == keccak256(proof[:PK_LEN]):
                raise RuntimeError(f"Expected key binding mismatch on {ntx['id']}")
            require_valid(lib, proof[:PK_LEN], proof[PK_LEN:], resolved_msg, f"{ntx['id']}:underlying_sig_valid")
        else:
            if len(proof) != PROOF_LEN or key != keccak256(proof[:PK_LEN]):
                raise RuntimeError(f"Expected valid framing/key on {ntx['id']}")
            require_rejected(lib, proof[:PK_LEN], proof[PK_LEN:], resolved_msg, ntx["id"])

    # 6. Verify standalone cryptographic checks & client-neutral negative metadata for EIP-8557 Cases 1-6
    cases = doc["eip8557_proof_frame_cases"]
    c1 = cases["case_1_zero_msg_resolves_to_sig_hash"]
    c1_note = c1.get("note", "")
    if "sig_hash derivation itself requires an EIP-8141 EL client" in c1_note or "compute_sig_hash" not in c1_note:
        raise RuntimeError(f"Stale or incomplete Case 1 note (EKK-05): {c1_note!r}")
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
    for subk, subv in c3["subcases"].items():
        validate_negative_metadata(subv, f"case3:{subk}")

    for subk, subv in cases["case_4_insufficient_verifier_gas"].get("subcases", {}).items():
        if subv.get("expected_result") != "VALID":
            validate_negative_metadata(subv, f"case4:{subk}")
        else:
            out = subv.get("expected_protocol_outcome")
            if (
                type(out) is not dict
                or "tx_valid" in out
                or out
                != {
                    "verifier_return": True,
                    "claim_holds": True,
                    "enclosing_tx_valid_if_otherwise_valid": True,
                    "call_halted_exceptionally": False,
                }
            ):
                raise RuntimeError(f"Expected conditional Case 4 valid outcome on {subk}, got {out}")

    c5 = cases["case_5_malformed_hints_and_z_norm_bound"]
    for nid in c5["negative_vector_ids"]:
        if nid not in neg_by_id:
            raise RuntimeError(f"Case 5 references missing negative vector {nid}")
    for subk, subv in c5["subcases"].items():
        validate_negative_metadata(subv, f"case5:{subk}")

    for subk, subv in cases["case_6_claim_only_direct_call_halts"]["subcases"].items():
        validate_negative_metadata(subv, f"case6:{subk}")

    print(
        f"OK: verified {len(EIP8141_OFFICIAL_HASH_VECTORS)}/5 official EIP-8141 hash oracle vectors, "
        f"EIP-8141 static bounds ({boundary_info['frames_tested']}; {boundary_info['gas_cap_tested']}), "
        f"{neg_ctrl_count}/{neg_ctrl_count} negative metadata controls, "
        f"{len(rsp_records)}/50 .rsp vectors, {len(valid_json)}/50 JSON valid vectors "
        f"(100% unique, 1:1 RSP/JSON match), {len(neg_json)}/14 tagged negative vectors, "
        f"{len(eip8141_valid)}/5 EIP-8141 compute_sig_hash FrameTx vectors ({proof_frame_count} proofs), "
        f"{len(eip8141_neg)}/7 tagged negative EIP-8141 FrameTx vectors, and EIP-8557 Cases 1-6 metadata."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
