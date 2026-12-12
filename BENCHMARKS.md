# Provisional ML-DSA-44 vs ML-DSA-65 Verification Benchmarks

- **Host OS:** `Windows-11-10.0.26300-SP0`
- **WSL Kernel:** `Linux zkaedi 6.18.58.1-microsoft-standard-WSL2 #1 SMP PREEMPT_DYNAMIC Tue Oct 27 00:24:11 UTC 2026 x86_64 GNU/Linux`
- **CPU:** `AMD Ryzen AI 7 350 w/ Radeon 860M`
- **Node.js (WASM32 host):** `v26.13.1`
- **Toolchains:** `gcc`: `gcc (Ubuntu 15.2.0-16ubuntu1) 15.2.0` | `clang`: `Ubuntu clang version 21.1.8 (6ubuntu1)` | `openssl`: `OpenSSL 3.5.5 27 Jan 2026 (Library: OpenSSL 3.5.5 27 Jan 2026)` | `rust`: `OK rustc=rustc 1.100.1 (20ddd0171 2026-11-25) ml-dsa=0.1.3` | `zcc`: `zcc (ZKAEDI Sovereign C99/Rust/WASM32/Win64-PE32+ Compiler) v4.0.0-WIN64-NATIVE`
- **Workload:** 32-byte message, pure FIPS 204, empty context, 50 warmup + 500 timed iterations per lane.

> **Note:** Measurements below are provisional empirical timings of standalone implementations for `MLDSA44_VERIFIER_GAS` calibration discussion; they are not authoritative protocol gas constants.

## ML-DSA-44 (`pk=1312 B, sig=2420 B`)

| Implementation / Lane | Runtime Env | Build Flags | p50 (µs) | Mean (µs) | p95 (µs) | Ops/sec |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| `openssl_3_5_5` | `wsl_linux_x64_libcrypto` | `system libcrypto.so.3 (OpenSSL 3.5.5) + gcc -O2` | 75.35 | 78.4 | 94.29 | 12755.4 |
| `rust_ml_dsa_0_1_3` | `wsl_linux_x64` | `cargo --release (rustc 1.100.1, ml-dsa 0.1.3)` | 54.79 | 57.95 | 72.53 | 17255.6 |
| `gcc_native` | `wsl_linux_x64` | `gcc -O2 -Wall -Wextra -Werror` | 132.0 | 140.34 | 177.9 | 7125.5 |
| `clang_native` | `wsl_linux_x64` | `clang -O2 -Wall -Wextra -Werror` | 86.74 | 88.77 | 99.19 | 11265.6 |
| `zcc_elf64` | `wsl_linux_x64` | `zcc -c (ELF64) + gcc -O2 -no-pie harness` | 746.31 | 751.84 | 791.94 | 1330.1 |
| `zcc_wasm32_node` | `windows_node_v26.13.1_wasm32` | `zcc --target=wasm32` | 242.1 | 243.36 | 247.12 | 4109.1 |
| `clang_wasm32_node` | `windows_node_v26.13.1_wasm32` | `clang --target=wasm32 -O2 -nostdlib -Wl,--no-entry -Wl,-z,stack-size=65536` | 104.9 | 105.86 | 110.11 | 9446.5 |

## ML-DSA-65 (`pk=1952 B, sig=3309 B`) Comparison

| Implementation / Lane | Runtime Env | Build Flags | p50 (µs) | Mean (µs) | p95 (µs) | Ops/sec |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| `openssl_3_5_5` | `wsl_linux_x64_libcrypto` | `system libcrypto.so.3 (OpenSSL 3.5.5) + gcc -O2` | 114.41 | 119.75 | 142.69 | 8350.6 |
| `rust_ml_dsa_0_1_3` | `wsl_linux_x64` | `cargo --release (rustc 1.100.1, ml-dsa 0.1.3)` | 84.33 | 90.14 | 102.15 | 11094.5 |
| `gcc_standalone` | `wsl_linux_x64` | `gcc -O2 -Wall -Wextra` | 223.32 | 228.3 | 249.64 | 4380.2 |
| `clang_standalone` | `wsl_linux_x64` | `clang -O2 -Wall -Wextra` | 150.48 | 153.34 | 165.14 | 6521.6 |
| `zcc_wasm32_node` | `windows_node_v26.13.1_wasm32` | `zcc --target=wasm32` | 419.15 | 423.18 | 430.01 | 2363.0 |
| `clang_wasm32_node` | `windows_node_v26.13.1_wasm32` | `clang --target=wasm32 -O2 -nostdlib -Wl,--no-entry -Wl,-z,stack-size=65536` | 177.7 | 178.68 | 182.71 | 5596.6 |
