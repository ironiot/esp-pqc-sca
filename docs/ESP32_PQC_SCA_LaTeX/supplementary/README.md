# Supplementary material: toolchain-level constant-time audit

This folder holds the scripts, the positive control and the raw results behind
Section VI and Fig. 3 of *Quantum-Safe but Leaky? Side-Channel Attacks on
Post-Quantum Cryptography for ESP32 Microcontrollers*.

## Contents

| Path | Purpose |
|------|---------|
| `scripts/static_scan.py` | Compiles every implementation for RV32IMC (ILP32) with GCC 13.2 at `-O0 -Og -O1 -O2 -O3 -Os` and Clang 18.1 at `-O0 -O1 -O2 -O3 -Os -Oz`, disassembles the objects and lists each function that contains `div`, `divu`, `rem`, `remu` or a call to a libgcc division helper. |
| `scripts/ct_emulate.py` | Links each ML-KEM-768 and ML-DSA-65 build into a bare-metal RV32 image, runs it in the Unicorn emulator and records three traces per run: basic-block addresses, data addresses and the operands of every executed division. |
| `scripts/support.c` | `memcpy`, `memmove`, `memset`, `memcmp`, `abort`, and a deterministic `randombytes` that reads a pool written by the harness. |
| `scripts/posctrl.py`, `positive_control.diff` | Positive control: the December 2023 Kyber snapshot with an explicit `if` on each message bit in `poly_frommsg`. |
| `scripts/mtune_check.py` | Checks that GCC keeps the divisions under six RISC-V tuning models. |
| `scripts/matrix.py`, `scripts/summarize.py` | Turn the emulation logs into `kem_matrix.json` and a one-line-per-build summary. |
| `inc/` | Minimal freestanding headers used instead of a C library. |
| `make_snapshots.sh` | Recreates the audited source trees from the public repositories. |
| `results/` | The logs and JSON files from which the numbers in the paper are taken. |

## Audited code

| Name in the scripts | Repository | Commit |
|---------------------|------------|--------|
| `kyber-ref@4ecce06 (Jul 2023)` | github.com/pq-crystals/kyber, `ref/` | `4ecce06d584a4e7cecc42f141aadae39b8431b06` |
| `kyber-ref@b628ba7 (Dec 2023)` | github.com/pq-crystals/kyber, `ref/` | `b628ba78711bc28327dc7d2d5c074a00f061884e` |
| `kyber-ref@4768bd3 (Feb 2025)` | github.com/pq-crystals/kyber, `ref/` | `4768bd37c02f9c40a46cb49d4d1f4d5e612bb882` |
| `kyber-ref@3edd5af (Aug 2026)` | github.com/pq-crystals/kyber, `ref/` | `3edd5af5991927164edd4aacebfcbee00b8064e7` |
| `kybesp32@e638fd9` (static scan only) | github.com/fsegatz/kybesp32 | `e638fd9254caff885c439161a67a65644b1529df` |
| `mlkem-native@4455f8d` | github.com/pq-code-package/mlkem-native | `4455f8d4f6a128afd1d19e2e9e66993f450bde03` |
| `dilithium-ref@d35ba3f` | github.com/pq-crystals/dilithium, `ref/` | `d35ba3fe5449bee3e6d43e1f296c3ca818bd36be` |

All Kyber builds use `-DKYBER_K=3` (ML-KEM-768), mlkem-native uses
`-DMLK_CONFIG_PARAMETER_SET=768`, and Dilithium uses `-DDILITHIUM_MODE=3`
(ML-DSA-65).

## Requirements

The shipped results were produced on Ubuntu with:

- `gcc-riscv64-unknown-elf` 13.2.0 (Ubuntu package 13.2.0-11ubuntu1+12)
- `clang` and `llvm-objdump` 18.1.3
- Python 3.13 with `unicorn` 2.1.4 and `pyelftools` 0.33
- `git`, `tar` and `patch` for `make_snapshots.sh`

## Reproducing the results

```sh
SUPP=$PWD                                   # this folder
export REPOS_DIR=$HOME/esp32-pqc/repos      # clones of the four repositories
export AUDIT_DIR=$HOME/esp32-pqc/audit      # snapshots, scratch builds, results
export AUDIT_INC=$SUPP/inc
sh make_snapshots.sh "$REPOS_DIR" "$AUDIT_DIR"

cd "$AUDIT_DIR"
python3 -I $SUPP/scripts/static_scan.py results_static.json > static.log
python3 -I $SUPP/scripts/ct_emulate.py results_emu_gcc.json "" gcc > emu_gcc.log
python3 -I $SUPP/scripts/ct_emulate.py results_emu_clang.json "" clang > emu_clang.log
python3 -I $SUPP/scripts/matrix.py          # reads emu_*.log, writes kem_matrix.json
python3 -I $SUPP/scripts/summarize.py emu_gcc.log emu_clang.log
python3 -I $SUPP/scripts/posctrl.py > posctrl.log
python3 -I $SUPP/scripts/mtune_check.py > mtune.log
```

If the compilers' own header directories are elsewhere on your system, set
`GCC_INC` (output of `riscv64-unknown-elf-gcc -print-file-name=include`) and
`CLANG_INC` (`$(clang -print-resource-dir)/include`). The optional second and
third arguments of `ct_emulate.py` filter implementations and compilers by
substring. Scratch build directories (`scan_*`, `emu_*`, `mtune_*`) are created
under `AUDIT_DIR`. No build tool is run inside the cloned repositories: the
sources are passed to the compilers by absolute path. The static scan and the
positive control were re-run from this folder against freshly generated
snapshots and gave identical output; the two emulation runs take a few minutes
each.

## Reading the results

`results/kem_matrix.json` lists, for each ML-KEM implementation and compiler
setting: `sec_dec` and `sec_enc`, the divisions executed per decapsulation and
per encapsulation whose operands change with the secret vector or the message;
`pub_dec`, the divisions per decapsulation whose operands do not; `const`, true
when the block and address traces were identical across the five
decapsulations (valid, second valid, one flipped bit, random, secret vector
swapped with the public key kept) and the two encapsulations and the shared
secret was correct; and `blocks`, the basic blocks of one decapsulation. The
expected values are 1280 and 1024 for `kyber-ref@4ecce06` under every GCC level
and Clang `-Oz`, zero everywhere else, and `const` true for all 60 builds.

The `dsa` entries of `results/results_emu_*.json` cover `poly_decompose`,
`poly_power2round`, `poly_ntt`, `polyeta_unpack` and `poly_make_hint` with six
random inputs each. `poly_make_hint` branches on its inputs under every GCC
level and Clang `-O0`. The file also contains a `poly_chknorm` entry that the
paper does not use: with random inputs the function returns at the first
coefficient, so that test is uninformative.

`results/posctrl.log` shows a control-flow divergence inside `poly_frommsg` in
both decapsulation and encapsulation for GCC `-O0`, while GCC `-O2` and Clang
`-O2` turn the branch into branch-free code. `results/mtune.log` shows the three
divisions (`poly_tomsg`, `poly_compress`, `polyvec_compress`) under every tuning
model.

## Limitations

The audit uses upstream GCC and Clang rather than Espressif's toolchains, and
Unicorn models instruction semantics, not timing or power, so trace
equivalence rules out control-flow and address leaks but not data-dependent
latency. The Xtensa cores (ESP32, ESP32-S3) are not covered. The static scan
can be extended to them by adding a `COMPILERS` entry for the ESP-IDF
`xtensa-esp32-elf-gcc` or `xtensa-esp32s3-elf-gcc`, matching the `quou`, `quos`,
`remu` and `rems` instructions, and disassembling with that toolchain's
`objdump`. The dynamic harness would need an Xtensa-capable emulator, which
Unicorn does not provide.
