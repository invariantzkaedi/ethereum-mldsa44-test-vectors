# EIP-8557 (`MLDSA44_VERIFIER`) — 32-Byte Test Vectors & Edge-Case Corpus

Target PR: `ethereum/EIPs#12902` (pinned head `181e74322e6cbe48960293d61c096bbc95161fb1`)

## ACVP Coverage Gap (Verified)

In `usnistgov/ACVP-Server` (`ML-DSA-sigVer-FIPS204/internalProjection.json`), there are:
- `60` total ML-DSA-44 verification test cases
- `15` cases with `signatureInterface: external`, `preHash: pure`
- `2` cases with empty `context` (`tcId=2`, 8192 B; `tcId=6`, 6142 B — both `testPassed: false`)
- **`0`** cases with empty `context` and a 32-byte message

## Contents

- `mldsa44_32.rsp`: 50 valid FIPS 204 ML-DSA-44 (pure, empty context, 32-byte message) vectors formatted like `assets/eip-8051/mldsa65_32.rsp`. Independently generated with OpenSSL 3.5.5.
- `mldsa44_eip8557_vectors.json`: Structured JSON containing the 50 valid 32-byte vectors (with `keccak256(pk)` keys), 14 FIPS 204 negative vectors (`HintBitUnpack` non-increasing indices, decreasing cumulative counts, count `> 80`, non-zero trailing hint bytes, `||z||_inf >= 2^17 - 78`, wrong lengths, context/key mismatches), and reference cases for the 6 EIP-8557 test categories (with Cases 1, 2, 3, 5 carrying standalone cryptographic checks and Cases 4, 6 clearly marked as EL execution-layer spec assertions).
- `verify_vectors.py`: Zero-dependency Python verifier using OpenSSL 3.5+ (`libcrypto`) and pure-Python Keccak-256. Enforces exact counts (`50`/`50`/`14`), byte lengths, uniqueness, 1:1 RSP/JSON correspondence, and operational-vs-crypto OpenSSL status separation.
- `generate_vectors.py`: Zero-dependency Python generator using OpenSSL 3.5+ (`libcrypto`) to synthesize fresh valid 32-byte empty-context ML-DSA-44 corpora in the same `.rsp` + JSON format.
- `BENCHMARKS.md`: Cross-implementation ML-DSA-44 vs ML-DSA-65 verification timings with full environment/compiler metadata (provisional empirical data only).

## Independent Reproduction

```bash
# Verify the published fixtures
python3 -O -B verify_vectors.py

# Optionally generate fresh fixtures into a temporary directory
python3 -O -B generate_vectors.py --count 50 --out-dir /tmp/mldsa44_fresh
```
