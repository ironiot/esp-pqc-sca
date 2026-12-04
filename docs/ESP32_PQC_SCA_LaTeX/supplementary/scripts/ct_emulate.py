#!/usr/bin/env python3
"""Trace-based constant-time check of RV32IMC builds of ML-KEM / ML-DSA.

Each (implementation, compiler, optimisation level) is compiled and linked
into a bare-metal RV32 image, which is executed under the Unicorn emulator.
For every run three traces are recorded:
  * the sequence of executed basic-block start addresses (control flow),
  * the sequence of data-memory addresses accessed (cache/bus pattern),
  * the operands of every executed div/divu/rem/remu instruction.
A build is control-flow (memory) constant for an operation if the trace is
identical across inputs that differ only in secret data or in the outcome of
the FO re-encryption check.  Division operands that change when only the
secret key changes are reported as secret-dependent.

Usage: ct_emulate.py OUT.json [impl-filter]
"""
import array, hashlib, json, os, random, re, subprocess, sys, tempfile
from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_RISCV, UC_MODE_RISCV32, UC_HOOK_BLOCK, \
    UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_PROT_ALL
from unicorn import riscv_const as RC

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import static_scan as S  # reuse implementation and compiler tables

AUDIT = S.AUDIT
SUPPORT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "support.c")
ABI = ["zero", "ra", "sp", "gp", "tp", "t0", "t1", "t2", "s0", "s1"] + \
      [f"a{i}" for i in range(8)] + [f"s{i}" for i in range(2, 12)] + \
      [f"t{i}" for i in range(3, 7)]
REG = {n: getattr(RC, f"UC_RISCV_REG_X{i}") for i, n in enumerate(ABI)}
REG["fp"] = REG["s0"]
SCRATCH, SCRATCH_SZ = 0x40000000, 1 << 20
STACK_TOP, STACK_SZ = 0x7FFF0000, 1 << 19
STOP = 0x50000000

KY_IMPLS = ["kyber-ref@4ecce06 (Jul 2023)", "kyber-ref@b628ba7 (Dec 2023)",
            "kyber-ref@4768bd3 (Feb 2025)", "kyber-ref@3edd5af (Aug 2026)",
            "mlkem-native@4455f8d"]
DL_IMPLS = ["dilithium-ref@d35ba3f"]


def build(iname, cname, opt, tmp):
    imp, comp = S.IMPLS[iname], S.COMPILERS[cname]
    objs = []
    for f in imp["files"]:
        src = os.path.join(imp["src"], f)
        obj = os.path.join(tmp, re.sub(r"[^A-Za-z0-9]", "_", f) + ".o")
        incs = sum((["-I", d] for d in [os.path.dirname(src)] + imp["incs"]), [])
        subprocess.run(comp["cc"] + S.COMMON + [opt] + imp["defs"] + incs + [src, "-o", obj],
                       check=True, capture_output=True)
        objs.append(obj)
    sup = os.path.join(tmp, "support.o")
    subprocess.run(["riscv64-unknown-elf-gcc", "-march=rv32imc", "-mabi=ilp32", "-O1",
                    "-fno-builtin", "-fno-tree-loop-distribute-patterns", "-nostdinc",
                    "-isystem", S.INC, "-isystem", S.GCC_INC, "-c", SUPPORT, "-o", sup],
                   check=True, capture_output=True)
    elf = os.path.join(tmp, "image.elf")
    subprocess.run(["riscv64-unknown-elf-gcc", "-march=rv32imac", "-mabi=ilp32", "-nostdlib",
                    "-nostartfiles", "-Wl,-Ttext=0x10000", "-Wl,-e,0x10000", "-o", elf]
                   + objs + [sup, "-lgcc"], check=True, capture_output=True)
    return elf


class Image:
    def __init__(self, path):
        self.segs, self.syms = [], {}
        with open(path, "rb") as fh:
            e = ELFFile(fh)
            for seg in e.iter_segments():
                if seg["p_type"] == "PT_LOAD":
                    data = seg.data() + b"\0" * (seg["p_memsz"] - seg["p_filesz"])
                    self.segs.append((seg["p_vaddr"], data))
            for s in e.get_section_by_name(".symtab").iter_symbols():
                if s["st_info"]["type"] in ("STT_FUNC", "STT_OBJECT") and s["st_value"]:
                    self.syms[s.name] = (s["st_value"], s["st_size"])
        self.funcs = sorted((a, a + max(sz, 2), n) for n, (a, sz) in self.syms.items())
        dis = subprocess.run(["llvm-objdump", "-d", "--no-show-raw-insn", "--mattr=+m,+c,+a",
                              path], capture_output=True, text=True, check=True).stdout
        self.divs = {}
        for line in dis.splitlines():
            m = re.match(r"^\s*([0-9a-f]+):\s+(div|divu|rem|remu)\s+(\w+),\s*(\w+),\s*(\w+)", line)
            if m:
                self.divs[int(m.group(1), 16)] = (m.group(2), m.group(4), m.group(5))

    def sym(self, suffix):
        c = [n for n in self.syms if (n == suffix or n.endswith("_" + suffix)) and "indcpa" not in n]
        if len(c) != 1:
            raise KeyError(f"{suffix}: {c}")
        return self.syms[c[0]][0]

    def where(self, addr):
        best = "?"
        for a, b, n in self.funcs:
            if a <= addr < b:
                best = n
        return best

    def run(self, fname, args, pool=b"", trace=False):
        uc = Uc(UC_ARCH_RISCV, UC_MODE_RISCV32)
        for vaddr, data in self.segs:
            lo, hi = vaddr & ~0xFFF, (vaddr + len(data) + 0xFFF) & ~0xFFF
            try:
                uc.mem_map(lo, hi - lo, UC_PROT_ALL)
            except Exception:
                pass
            uc.mem_write(vaddr, data)
        uc.mem_map(SCRATCH, SCRATCH_SZ, UC_PROT_ALL)
        uc.mem_map(STACK_TOP - STACK_SZ, STACK_SZ, UC_PROT_ALL)
        uc.mem_map(STOP, 0x1000, UC_PROT_ALL)
        if pool:
            uc.mem_write(self.sym("audit_pool"), pool)
            uc.mem_write(self.sym("audit_pool_idx"), b"\0\0\0\0")
        ptr, regs, bufs = SCRATCH, [], []
        for a in args:
            if isinstance(a, int):
                regs.append(a)
            else:
                uc.mem_write(ptr, bytes(a))
                regs.append(ptr)
                bufs.append((ptr, len(a)))
                ptr = (ptr + len(a) + 63) & ~63
        for i, v in enumerate(regs):
            uc.reg_write(REG[f"a{i}"], v & 0xFFFFFFFF)
        uc.reg_write(REG["sp"], STACK_TOP - 64)
        uc.reg_write(REG["ra"], STOP)
        tr = None
        if trace:
            blocks, mem, divs = array.array("I"), array.array("I"), []
            uc.hook_add(UC_HOOK_BLOCK, lambda u, ad, sz, d: blocks.append(ad))
            uc.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE,
                        lambda u, acc, ad, sz, val, d: mem.append(ad))

            def hdiv(u, ad, sz, d):
                _, r1, r2 = self.divs[ad]
                divs.append((ad, u.reg_read(REG[r1]), u.reg_read(REG[r2])))
            for ad in self.divs:
                uc.hook_add(UC_HOOK_CODE, hdiv, begin=ad, end=ad)
            tr = dict(blocks=blocks, mem=mem, divs=divs)
        uc.emu_start(self.sym(fname), STOP)
        out = [bytes(uc.mem_read(p, n)) for p, n in bufs]
        return uc.reg_read(REG["a0"]), out, tr


def h(arr):
    return hashlib.sha256(arr.tobytes()).hexdigest()[:16]


def first_div(img, t1, t2):
    a, b = t1["blocks"], t2["blocks"]
    for i in range(min(len(a), len(b))):
        if a[i] != b[i]:
            return f"{img.where(a[i])} (block #{i})"
    return f"length {len(a)} vs {len(b)}"


def compare(img, traces):
    t0 = traces[0]
    cf = all(h(t["blocks"]) == h(t0["blocks"]) for t in traces)
    mm = all(h(t["mem"]) == h(t0["mem"]) for t in traces)
    where = None
    if not cf:
        for t in traces[1:]:
            if h(t["blocks"]) != h(t0["blocks"]):
                where = first_div(img, t0, t)
                break
    return cf, mm, where


def div_summary(img, traces):
    """Per function: executions per run and whether operands vary across runs."""
    per = {}
    for t in traces:
        seq = {}
        for ad, v1, v2 in t["divs"]:
            seq.setdefault(img.where(ad), []).append((v1, v2))
        for f, ops in seq.items():
            per.setdefault(f, []).append(tuple(ops))
    return {f: {"per_run": len(v[0]), "operands_vary": len(set(v)) > 1}
            for f, v in per.items()}


def kem_sizes(img):
    k = 3
    return dict(pk=384 * k + 32, sk=768 * k + 96, ct=320 * k + 128, ss=32)


def test_kem(img, native):
    sz = kem_sizes(img)
    rnd = random.Random(2026)
    pool = lambda: bytes(rnd.getrandbits(8) for _ in range(512))
    kp, en, de = ("keypair", "enc", "dec")
    keys = []
    for _ in range(2):
        r, (pk, sk), _ = img.run(kp, [bytearray(sz["pk"]), bytearray(sz["sk"])], pool())
        keys.append((pk, sk))
    (pk1, sk1), (pk2, sk2) = keys
    _, (ctA, ssA, _p), tA = img.run(en, [bytearray(sz["ct"]), bytearray(sz["ss"]), pk1], pool(), True)
    _, (ctB, ssB, _p), tB = img.run(en, [bytearray(sz["ct"]), bytearray(sz["ss"]), pk1], pool(), True)
    ctA_flip = bytearray(ctA); ctA_flip[5] ^= 1
    ct_rand = bytes(rnd.getrandbits(8) for _ in range(sz["ct"]))
    # Same public key, different secret vector s: splice key 2's encoded s
    # into key 1's decapsulation key (dk = dk_PKE || ek || H(ek) || z).
    sk_mix = sk2[:384 * 3] + sk1[384 * 3:]
    runs = [("valid ct, key1", ctA, sk1), ("valid ct', key1", ctB, sk1),
            ("tampered ct, key1", ctA_flip, sk1), ("random ct, key1", ct_rand, sk1),
            ("ct for key1, s from key2", ctA, sk_mix)]
    dtr, ss_ok = [], None
    for label, ct, sk in runs:
        _, (ss, _c, _k), t = img.run(de, [bytearray(sz["ss"]), ct, sk], b"", True)
        if label == "valid ct, key1":
            ss_ok = (ss == ssA)
        dtr.append(t)
    cf, mm, where = compare(img, dtr)
    ecf, emm, ewhere = compare(img, [tA, tB])
    # key-dependence of division operands: same ciphertext, different key
    dk = div_summary(img, [dtr[0], dtr[4]])
    de_ = div_summary(img, [tA, tB])
    nblocks = len(dtr[0]["blocks"])
    return dict(ss_ok=ss_ok, dec_cf_const=cf, dec_mem_const=mm, dec_divergence=where,
                enc_cf_const=ecf, enc_mem_const=emm, enc_divergence=ewhere,
                dec_divs=dk, enc_divs=de_, dec_blocks=nblocks)


def test_dsa(img):
    rnd = random.Random(7)
    Q = 8380417
    res = {}
    poly = lambda lo, hi: b"".join(int.to_bytes(rnd.randrange(lo, hi), 4, "little", signed=True)
                                   for _ in range(256))
    cases = {
        "poly_decompose": lambda: [bytearray(1024), bytearray(1024), poly(0, Q)],
        "poly_power2round": lambda: [bytearray(1024), bytearray(1024), poly(0, Q)],
        "poly_ntt": lambda: [bytearray(poly(-Q // 2, Q // 2))],
        "polyeta_unpack": lambda: [bytearray(1024), bytes(rnd.getrandbits(8) for _ in range(128))],
        "poly_make_hint": lambda: [bytearray(1024), poly(-Q // 2, Q // 2), poly(0, 44)],
        "poly_chknorm": lambda: [poly(-Q // 2, Q // 2), 523776 - 196],
    }
    for fn, mk in cases.items():
        trs = [img.run(fn, mk(), b"", True)[2] for _ in range(6)]
        cf, mm, where = compare(img, trs)
        res[fn] = dict(cf_const=cf, mem_const=mm, divergence=where,
                       divs=div_summary(img, trs))
    return res


def main(out, filt=None, cfilt=None):
    results = []
    impls = KY_IMPLS + DL_IMPLS
    if filt:
        impls = [i for i in impls if filt in i]
    for iname in impls:
        for cname, comp in S.COMPILERS.items():
            if cfilt and cfilt not in cname:
                continue
            for opt in comp["opts"]:
                tmp = tempfile.mkdtemp(prefix="emu_", dir=AUDIT)
                rec = dict(impl=iname, compiler=cname, opt=opt)
                try:
                    img = Image(build(iname, cname, opt, tmp))
                    if iname in DL_IMPLS:
                        rec["dsa"] = test_dsa(img)
                    else:
                        rec["kem"] = test_kem(img, iname.startswith("mlkem-native"))
                except Exception as ex:  # record and continue
                    rec["error"] = repr(ex)[:500]
                results.append(rec)
                print(json.dumps(rec)[:900], flush=True)
                with open(out, "w") as fh:
                    json.dump(results, fh, indent=1)


if __name__ == "__main__":
    main(sys.argv[1], (sys.argv[2] or None) if len(sys.argv) > 2 else None,
         sys.argv[3] if len(sys.argv) > 3 else None)
