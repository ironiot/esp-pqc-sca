#!/usr/bin/env python3
"""Positive control for the trace-equivalence harness.

Uses a copy of the December 2023 Kyber reference snapshot (b628ba7) in which
the branch-free masking loop of poly_frommsg has been replaced by an explicit
`if` on each message bit (see positive_control.diff).  The harness is expected
to report a control-flow divergence inside poly_frommsg wherever the compiler
keeps that branch, and none where it if-converts it.

Usage: posctrl.py
"""
import os, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import static_scan as S, ct_emulate as C

S.IMPLS["kyber-posctrl"] = dict(src=f"{S.SNAP}/kyber-posctrl/ref", files=S.KY_FILES,
                                defs=["-DKYBER_K=3"], incs=[])

for cname, opt in [("gcc-13.2", "-O0"), ("gcc-13.2", "-O2"), ("clang-18.1", "-O2")]:
    tmp = tempfile.mkdtemp(prefix="emu_", dir=C.AUDIT)
    img = C.Image(C.build("kyber-posctrl", cname, opt, tmp))
    r = C.test_kem(img, False)
    print(cname, opt, {k: r[k] for k in ("ss_ok", "dec_cf_const", "dec_mem_const", "dec_divergence",
                                          "enc_cf_const", "enc_divergence")}, flush=True)
