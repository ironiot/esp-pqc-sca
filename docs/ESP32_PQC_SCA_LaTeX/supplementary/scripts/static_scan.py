#!/usr/bin/env python3
"""Static scan of RV32 code generated for ML-KEM / ML-DSA sources.

For every (implementation, compiler, optimisation level) the sources are
compiled to object files (no linking) for the RV32IMC ISA used by the
ESP32-C3 (and, with the A extension, the ESP32-C6/H2/C5).  The resulting
objects are disassembled and every function that contains a hardware
division/remainder instruction (div, divu, rem, remu) or a call to a libgcc
software-division helper is recorded.

Usage: static_scan.py OUT.json
All paths are absolute; no build tool is executed inside the audited trees.
"""
import json, os, re, subprocess, sys, tempfile, glob, collections

# Paths can be overridden through the environment (see README.md); the
# defaults are the locations used for the results shipped with the paper.
AUDIT = os.environ.get("AUDIT_DIR", "/home/claude/audit")
REPOS = os.environ.get("REPOS_DIR", "/home/claude")
SNAP = os.environ.get("SNAP_DIR", f"{AUDIT}/snap")
INC = os.environ.get("AUDIT_INC", f"{AUDIT}/inc")
GCC_INC = os.environ.get("GCC_INC", "/usr/lib/gcc/riscv64-unknown-elf/13.2.0/include")
CLANG_INC = os.environ.get("CLANG_INC", "/usr/lib/llvm-18/lib/clang/18/include")

KY_FILES = ["poly.c", "polyvec.c", "ntt.c", "reduce.c", "cbd.c", "indcpa.c",
            "kem.c", "verify.c", "fips202.c", "symmetric-shake.c"]

IMPLS = {
    "kyber-ref@4ecce06 (Jul 2023)": dict(
        src=f"{SNAP}/kyber-4ecce06/ref", files=KY_FILES, defs=["-DKYBER_K=3"], incs=[]),
    "kyber-ref@b628ba7 (Dec 2023)": dict(
        src=f"{SNAP}/kyber-b628ba7/ref", files=KY_FILES, defs=["-DKYBER_K=3"], incs=[]),
    "kyber-ref@4768bd3 (Feb 2025)": dict(
        src=f"{SNAP}/kyber-4768bd3/ref", files=KY_FILES, defs=["-DKYBER_K=3"], incs=[]),
    "kyber-ref@3edd5af (Aug 2026)": dict(
        src=f"{SNAP}/kyber-3edd5af/ref", files=KY_FILES, defs=["-DKYBER_K=3"], incs=[]),
    "kybesp32@e638fd9": dict(
        src=f"{SNAP}/kybesp32/components",
        files=["poly/poly.c", "polyvec/polyvec.c", "verify/verify.c",
               "cbd/cbd.c", "ntt/ntt.c", "reduce/reduce.c"],
        defs=["-DKYBER_K=3"],
        incs=sorted(glob.glob(f"{SNAP}/kybesp32/components/*"))),
    "mlkem-native@4455f8d": dict(
        src=f"{REPOS}/pq-code-package/mlkem-native/mlkem",
        files=["mlkem_native.c"],
        defs=["-DMLK_CONFIG_PARAMETER_SET=768"],
        incs=[f"{REPOS}/pq-code-package/mlkem-native/mlkem"]),
    "dilithium-ref@d35ba3f": dict(
        src=f"{REPOS}/pq-crystals/dilithium/ref",
        files=["sign.c", "packing.c", "polyvec.c", "poly.c", "ntt.c", "reduce.c",
               "rounding.c", "symmetric-shake.c", "fips202.c"],
        defs=["-DDILITHIUM_MODE=3"], incs=[]),
}

COMMON = ["-std=gnu17", "-ffunction-sections", "-fdata-sections", "-nostdinc",
          "-w", "-c"]
COMPILERS = {
    "gcc-13.2": dict(
        cc=["riscv64-unknown-elf-gcc", "-march=rv32imc", "-mabi=ilp32",
            "-isystem", INC, "-isystem", GCC_INC],
        opts=["-O0", "-Og", "-O1", "-O2", "-O3", "-Os"]),
    "clang-18.1": dict(
        cc=["clang", "--target=riscv32-unknown-elf", "-march=rv32imc", "-mabi=ilp32",
            "-isystem", INC, "-isystem", CLANG_INC],
        opts=["-O0", "-O1", "-O2", "-O3", "-Os", "-Oz"]),
}

DIV_MNEMS = {"div", "divu", "rem", "remu"}
HELPER_RE = re.compile(r"__(u?div|u?mod)(si|di)3")
FUNC_RE = re.compile(r"^[0-9a-f]+ <([^>]+)>:\s*$")
SEC_RE = re.compile(r"^Disassembly of section \.text\.?([^:]*):\s*$")


def disasm(obj):
    out = subprocess.run(["llvm-objdump", "-d", "-r", "--no-show-raw-insn",
                          "--mattr=+m,+c", obj], capture_output=True, text=True,
                         check=True).stdout
    res = collections.defaultdict(lambda: {"div": 0, "helpers": set(), "ninsn": 0})
    cur = None
    for line in out.splitlines():
        m = SEC_RE.match(line)
        if m:
            cur = m.group(1) or ".text"
            res[cur]
            continue
        m = FUNC_RE.match(line)
        if m:
            if not m.group(1).startswith(".L") and cur == ".text":
                cur = m.group(1)
                res[cur]
            continue
        if cur is None:
            continue
        s = line.strip()
        if not s:
            continue
        if "R_RISCV" in s:
            h = HELPER_RE.search(s)
            if h:
                res[cur]["helpers"].add(h.group(0))
            continue
        parts = s.split(":", 1)
        if len(parts) != 2:
            continue
        toks = parts[1].split()
        if not toks:
            continue
        res[cur]["ninsn"] += 1
        if toks[0] in DIV_MNEMS:
            res[cur]["div"] += 1
    return res


def main(outpath):
    results = []
    tmp = tempfile.mkdtemp(prefix="scan_", dir=AUDIT)
    for iname, imp in IMPLS.items():
        for cname, comp in COMPILERS.items():
            for opt in comp["opts"]:
                funcs = {}
                ok = True
                for f in imp["files"]:
                    src = os.path.join(imp["src"], f)
                    obj = os.path.join(tmp, re.sub(r"[^A-Za-z0-9]", "_", f"{iname}_{cname}_{opt}_{f}") + ".o")
                    incs = sum((["-I", d] for d in [os.path.dirname(src)] + imp["incs"]), [])
                    cmd = comp["cc"] + COMMON + [opt] + imp["defs"] + incs + [src, "-o", obj]
                    r = subprocess.run(cmd, capture_output=True, text=True)
                    if r.returncode != 0:
                        print("COMPILE FAIL", iname, cname, opt, f, r.stderr[:800], file=sys.stderr)
                        ok = False
                        continue
                    for fn, d in disasm(obj).items():
                        if d["div"] or d["helpers"]:
                            funcs[f"{fn}"] = {"div": d["div"], "helpers": sorted(d["helpers"])}
                results.append({"impl": iname, "compiler": cname, "opt": opt, "ok": ok,
                                "div_functions": funcs})
                tot = sum(v["div"] for v in funcs.values())
                print(f"{iname:32s} {cname:10s} {opt:4s} divs={tot:3d} funcs={sorted(funcs)}")
    with open(outpath, "w") as fh:
        json.dump(results, fh, indent=1)


if __name__ == "__main__":
    main(sys.argv[1])
