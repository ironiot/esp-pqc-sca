#!/usr/bin/env python3
"""Robustness of GCC's division lowering across RISC-V tuning models.

Compiles poly.c and polyvec.c of the July 2023 Kyber reference snapshot
(4ecce06, before the KyberSlash patches) for RV32IMC with each -mtune model
at -Og, -O2 and -Os, and counts the hardware division instructions per
function in the resulting object files.

Usage: mtune_check.py
"""
import os, re, subprocess, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import static_scan as S

TUNES = ["rocket", "sifive-3-series", "sifive-5-series", "sifive-7-series", "size", "thead-c906"]
OPTS = ["-Og", "-O2", "-Os"]
IMPL = "kyber-ref@4ecce06 (Jul 2023)"


def main():
    imp, comp = S.IMPLS[IMPL], S.COMPILERS["gcc-13.2"]
    tmp = tempfile.mkdtemp(prefix="mtune_", dir=S.AUDIT)
    for tune in TUNES:
        for opt in OPTS:
            counts = {}
            for f in ["poly.c", "polyvec.c"]:
                src = os.path.join(imp["src"], f)
                obj = os.path.join(tmp, re.sub(r"[^A-Za-z0-9]", "_", f"{tune}_{opt}_{f}") + ".o")
                cmd = (comp["cc"] + [f"-mtune={tune}"] + S.COMMON + [opt] + imp["defs"]
                       + ["-I", imp["src"], src, "-o", obj])
                subprocess.run(cmd, check=True, capture_output=True, text=True)
                for fn, d in S.disasm(obj).items():
                    if d["div"]:
                        counts[fn] = d["div"]
            print(f"gcc-13.2 -mtune={tune:16s} {opt:3s} divs={sum(counts.values())} "
                  f"{sorted(counts.items())}", flush=True)


if __name__ == "__main__":
    main()
