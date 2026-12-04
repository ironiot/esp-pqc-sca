import json, sys
for path in sys.argv[1:]:
    for line in open(path):
        if not line.startswith('{'): continue
        try: r=json.loads(line)
        except Exception: continue
        if 'kem' in r:
            k=r['kem']
            dd={f.split('_ref_')[-1].split('MLKEM768_')[-1]:(v['per_run'],'S' if v['operands_vary'] else 'P') for f,v in k['dec_divs'].items()}
            print(f"{r['impl'][:28]:28s} {r['compiler']:10s} {r['opt']:4s} ok={int(k['ss_ok'])} dCF={int(k['dec_cf_const'])} dM={int(k['dec_mem_const'])} eCF={int(k['enc_cf_const'])} eM={int(k['enc_mem_const'])} div={dd} at={k['dec_divergence'] or k['enc_divergence']}")
        elif 'dsa' in r:
            for fn,v in r['dsa'].items():
                print(f"{r['impl'][:28]:28s} {r['compiler']:10s} {r['opt']:4s} {fn:18s} CF={int(v['cf_const'])} M={int(v['mem_const'])} divs={v['divs']} at={v['divergence']}")
        else:
            print(r.get('impl'), r.get('compiler'), r.get('opt'), 'ERROR', r.get('error','')[:300])
