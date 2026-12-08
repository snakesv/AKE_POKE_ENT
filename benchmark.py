"""Measure actual primitives, split endpoint costs and measured wire payloads."""
import argparse,csv,json,os,platform,resource,statistics,time,hashlib
from pathlib import Path
from ake.kem import backend
from ake.protocol import Client,Server,Cookies
from ake.codec import pack

def sample(k):
    # Static provisioning is excluded from timed per-session work.
    pkc,skc=k.keygen();pks,sks=k.keygen()
    c=Client(k,b'employee-device1',b'enterprise-auth1',skc,pks)
    s=Server(k,b'enterprise-auth1',sks,{b'employee-device1':pkc})
    t=time.perf_counter_ns();cpu=time.process_time_ns();m1=c.start();c1=(time.perf_counter_ns()-t)/1e6;cc1=(time.process_time_ns()-cpu)/1e6
    t=time.perf_counter_ns();cpu=time.process_time_ns();m2,state=s.respond(m1);s1=(time.perf_counter_ns()-t)/1e6;sc1=(time.process_time_ns()-cpu)/1e6
    t=time.perf_counter_ns();cpu=time.process_time_ns();m3,kc=c.finish(m2);c2=(time.perf_counter_ns()-t)/1e6;cc2=(time.process_time_ns()-cpu)/1e6
    t=time.perf_counter_ns();cpu=time.process_time_ns();ks=s.finish(state,m3);s2=(time.perf_counter_ns()-t)/1e6;sc2=(time.process_time_ns()-cpu)/1e6
    assert kc==ks
    cookies=Cookies();t=time.perf_counter_ns();cookie=cookies.issue('127.0.0.1',m1);mc=m1[:4]+(cookie,);assert cookies.valid('127.0.0.1',mc);cook=(time.perf_counter_ns()-t)/1e6
    core=k.pk_size+3*k.ct_size+128
    wire=sum(len(pack(n,f)) for n,f in [(1,m1),(2,m2),(3,m3)])
    cookie_wire=wire+len(pack(4,(cookie,)))+len(pack(1,mc))
    return dict(client_ms=c1+c2,server_ms=s1+s2,total_ms=c1+c2+s1+s2,client_cpu_ms=cc1+cc2,server_cpu_ms=sc1+sc2,cookie_issue_and_verify_ms=cook,core_bytes=core,wire_bytes=wire,wire_with_cookie_bytes=cookie_wire,process_peak_rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
def main():
    p=argparse.ArgumentParser();p.add_argument('--backend',choices=['poke','mlkem512'],default='poke');p.add_argument('--iterations',type=int,default=30);p.add_argument('--warmup',type=int,default=3);p.add_argument('--out',default='results');a=p.parse_args()
    if a.iterations<1 or a.warmup<0:raise SystemExit('invalid iteration count')
    d=Path(a.out);d.mkdir(parents=True,exist_ok=True)
    k=backend(a.backend)
    for _ in range(a.warmup):sample(k)
    rows=[dict(iteration=i,**sample(k)) for i in range(a.iterations)]
    with (d/'sessions.csv').open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
    summary={}
    for n in rows[0]:
        if n=='iteration':continue
        v=sorted(r[n] for r in rows);summary[n]=dict(mean=statistics.mean(v),median=statistics.median(v),stdev=statistics.stdev(v) if len(v)>1 else 0,p95=v[max(0,__import__('math').ceil(.95*len(v))-1)])
    meta=dict(backend=k.name,public_key_bytes=k.pk_size,ciphertext_bytes=k.ct_size,iterations=a.iterations,warmup=a.warmup,python=platform.python_version(),platform=platform.platform(),cpu=platform.processor(),logical_cpus=os.cpu_count(),context_hex=k.context.hex(),scope='single-process sequential handshake; no network or provisioning; RSS is whole-process high-water mark',summary=summary)
    try:meta['cpuinfo']=Path('/proc/cpuinfo').read_text().split('model name')[1].splitlines()[0].strip(' :\t')
    except (OSError,IndexError):pass
    (d/'summary.json').write_text(json.dumps(meta,indent=2)+'\n')
    # Independently measure KG, Enc, Dec; each row is one timed operation.
    primitive=[];pk,sk=k.keygen();ct,secret=k.encaps(pk)
    for i in range(a.iterations):
        for name,fn in [('keygen',k.keygen),('encaps',lambda:k.encaps(pk)),('decaps',lambda:k.decaps(sk,ct))]:
            t=time.perf_counter_ns();result=fn();elapsed=(time.perf_counter_ns()-t)/1e6
            if name=='decaps':assert result==secret
            primitive.append(dict(iteration=i,operation=name,wall_ms=elapsed))
    with (d/'primitives.csv').open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=['iteration','operation','wall_ms']);w.writeheader();w.writerows(primitive)
    print(json.dumps(meta,indent=2))
if __name__=='__main__':main()
