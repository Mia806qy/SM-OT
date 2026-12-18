"""运行 python3 experiments/summary.py 汇总本地原始数据，保留预热和原始测量文件。"""
import csv, statistics as st
from pathlib import Path
for folder in sorted(Path(__file__).parent.glob('run-*')):
    groups = {}
    for r in csv.DictReader((folder/'raw.csv').open()):
        n,k,b = (int(r[x]) for x in ('n','k','bytes_per_file'))
        a = n*(b+52)+k*((n-1)*65+n*113)
        z = 65*k
        assert r['check']=='OK' and a==int(r['alice_tx'])==int(r['bob_rx'])
        assert z==int(r['bob_tx'])==int(r['alice_rx'])
        assert [int(r[t]) for t in ['wraps','unwraps','encryptions','decryptions']]==[n*k,k,n,k]
        if r['phase']=='measure':
            groups.setdefault((r['group'],n,k,b),[]).append(r)
    with (folder/'summary.csv').open('w',newline='') as f:
        w=csv.writer(f)
        w.writerow('group n k bytes_per_file trials mean_ms median_ms std_ms min_ms max_ms sm2_ms sm4_ms sm2_pct sm4_pct theory_bytes measured_bytes overhead_bytes'.split())
        for (group,n,k,b), rows in sorted(groups.items()):
            assert sorted(int(r['trial']) for r in rows)==list(range(1,21))
            t=[float(r['elapsed_ms']) for r in rows]
            sm2=st.mean(float(r['wrap_ms'])+float(r['unwrap_ms']) for r in rows)
            sm4=st.mean(float(r['ctr_enc_ms'])+float(r['ctr_dec_ms']) for r in rows)
            pct=100*sm2/(sm2+sm4)
            measured=int(rows[0]['alice_tx'])+int(rows[0]['bob_tx'])
            stats=st.mean(t),st.median(t),st.stdev(t),min(t),max(t),sm2,sm4,pct,100-pct
            w.writerow([group,n,k,b,len(t),*[round(v,6) for v in stats],n*(b+52+178*k),measured,measured-n*b])
