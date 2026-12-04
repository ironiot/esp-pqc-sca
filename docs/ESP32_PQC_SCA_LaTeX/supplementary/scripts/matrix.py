import json, sys, collections
rows = collections.OrderedDict()
for path in ['emu_gcc.log', 'emu_clang.log']:
    for line in open(path):
        if not line.startswith('{'): continue
        r = json.loads(line)
        if 'kem' not in r: continue
        k = r['kem']
        sd = sum(v['per_run'] for v in k['dec_divs'].values() if v['operands_vary'])
        pd = sum(v['per_run'] for v in k['dec_divs'].values() if not v['operands_vary'])
        se = sum(v['per_run'] for v in k['enc_divs'].values() if v['operands_vary'])
        ok = k['dec_cf_const'] and k['dec_mem_const'] and k['enc_cf_const'] and k['enc_mem_const'] and k['ss_ok']
        rows.setdefault(r['impl'], {})[(r['compiler'], r['opt'])] = (sd, se, pd, ok, k['dec_blocks'])
out = {}
for impl, cols in rows.items():
    print(impl)
    for (c, o), (sd, se, pd, ok, nb) in cols.items():
        print(f"   {c:10s} {o:4s} secret-div dec={sd:5d} enc={se:5d} public-div dec={pd:3d} CF&MEM-const={ok} blocks={nb}")
    out[impl] = {f"{c} {o}": dict(sec_dec=sd, sec_enc=se, pub_dec=pd, const=ok, blocks=nb) for (c, o), (sd, se, pd, ok, nb) in cols.items()}
json.dump(out, open('kem_matrix.json', 'w'), indent=1)
n = sum(len(v) for v in rows.values())
print('total KEM builds:', n, ' all constant:', all(v[3] for cols in rows.values() for v in cols.values()))
