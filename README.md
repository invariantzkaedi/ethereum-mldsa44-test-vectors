# EIP-8557 (`MLDSA44_VERIFIER`) — 32-Byte & EIP-8141 FrameTx Test Vectors

Target PR: `ethereum/EIPs#12902` (head `181e74322e6cbe48960293d61c096bbc95161fb1`)
EIP-8141 Reference: `ethereum/EIPs` commit `745181a246d369f417fdf1f5bc07ca01a494bd68`

## ACVP Coverage Gap (Verified)

In `usnistgov/ACVP-Server` (`ML-DSA-sigVer-FIPS204/internalProjection.json`), there are:
- `60` total ML-DSA-44 verification test cases
- `15` cases with `signatureInterface: external`, `preHash: pure`
- `2` cases with empty `context` (`tcId=2`, 8192 B; `tcId=6`, 6142 B — both `testPassed: false`)
- **`0`** cases with empty `context` and a 32-byte message

## Contents

- `mldsa44_32.rsp`: 50 valid FIPS 204 ML-DSA-44 (pure, empty context, 32-byte message) vectors formatted like `assets/eip-8051/mldsa65_32.rsp`. Byte-identical to initial published commit `1fb5321a6a4e1f5c9e87163f0fd0e3f9d55cc23b`.
- `mldsa44_eip8557_vectors.json` (`eip-8557-mldsa44-vectors-v3`):
  - `metadata_semantics`: Explicitly separates non-consensus client diagnostic tags (`expected_result`, `failure_stage`) from consensus-required protocol behavior (`expected_protocol_outcome`, `spec_ref`), while keeping `MLDSA44_VERIFIER_GAS` TBD/symbolic. Boolean-returning cryptographic verifiers confirm rejection (`false`) without independently reporting every internal diagnostic classification tag.
  - `valid_32b_vectors` (`50`): Preserved unchanged from `1fb5321a`, matching `mldsa44_32.rsp` 1-to-1 with `keccak256(pk)` keys.
  - `fips204_negative_vectors` (`14`): Tagged with client-neutral `expected_result`, `failure_stage`, `expected_protocol_outcome`, and `spec_ref` covering `HintBitUnpack`, `||z||_inf >= 2^17 - 78`, wrong lengths (`2419`/`1311`), context mismatch, and commitment mismatch.
  - `eip8141_sig_hash_vectors` (`5` canonical EIP-8141 `0x06` FrameTx transactions, `7` valid proof frames): End-to-end signed RLP `rawTransaction` fixtures covering real `compute_sig_hash(tx)` derivation (`zero_msg -> sigHash`), explicit 32-byte `msg` claims, Sepolia `chain_id=11155111` + KZG blob commitments + `ATOMIC_BATCH_FLAG`, and multi-`PROOF`-frame elision. Records `expected_claim_valid` and `expected_tx_valid_conditional` (distinguishing claim validity from full EL transaction validity, which also requires account state, `VERIFY` `APPROVE`, payer balance, and execution gas).
  - `eip8141_negative_tx_vectors` (`7`): Tagged malformed/invalid canonical EIP-8141 `0x06` FrameTx vectors covering literal-zero signature (`INVALID_MSG_UNRESOLVED_ZERO` vs `compute_sig_hash`), wrong `key` binding, ERC-8543 `keccak256(0x01 || pk)` confusion, truncated/extended proof (`3731`/`3733` B), non-canonical hint padding, and `||z||_inf` norm violation.
  - `eip8557_proof_frame_cases` (`Cases 1–6`): Separates standalone verifiable claims from EL spec assertions (`INSUFFICIENT_VERIFIER_GAS` with symbolic `MLDSA44_VERIFIER_GAS`, `EXCEPTIONAL_HALT_CLAIM_ONLY_CALL` with conditional `enclosing_tx_valid_if_otherwise_valid`).
- `verify_vectors.py`: Zero-dependency Python verifier using pure-Python Keccak-256, canonical EIP-8141 RLP + `compute_sig_hash`/`compute_tx_hash` + complete static validation (`MAX_FRAMES = 64` and `max(intrinsic_gas + total_frame_execution_gas, calldata_floor_gas) <= TX_MAX_GAS_LIMIT`, self-checked against `assets/eip-8141/transaction-hash-vectors.json` plus frame-count and gas-cap boundary self-tests), strict negative metadata schema/consistency enforcement + negative controls, and OpenSSL 3.5+ (`libcrypto`).
- `generate_vectors.py`: Zero-dependency Python generator using OpenSSL 3.5+ (`libcrypto`) for fresh `.rsp` and canonical EIP-8141 `compute_sig_hash` fixtures.
- `BENCHMARKS.md`: Provisional cross-implementation ML-DSA-44 vs ML-DSA-65 verification timings.

## Independent Reproduction

```bash
# Verify official EIP-8141 hash oracle (5/5), EIP-8141 static bounds & negative metadata controls,
# 50 .rsp/JSON valid, 14 tagged negative, 5 real EIP-8141 compute_sig_hash FrameTx vectors (7 proofs),
# and 7 tagged negative FrameTx vectors
python3 -O -B verify_vectors.py

# Optionally generate fresh fixtures into a temporary directory
python3 -O -B generate_vectors.py --count 50 --out-dir /tmp/mldsa44_fresh
```
