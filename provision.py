"""Generate offline, pinned identities. Transfer only the matching config."""
import argparse, os
from pathlib import Path
from ake.kem import backend
from ake.config import B,write

def main():
    p=argparse.ArgumentParser();p.add_argument('--backend',choices=['poke','mlkem512'],default='poke');p.add_argument('--out',default='credentials');a=p.parse_args()
    d=Path(a.out)
    if d.exists():raise SystemExit('Output directory exists; select a fresh --out path')
    d.mkdir(parents=True,mode=0o700)
    k=backend(a.backend);pkc,skc=k.keygen();pks,sks=k.keygen()
    ids=b'enterprise-auth1';idc=b'employee-device1'
    common=dict(backend=a.backend,context=B(k.context),server_id=B(ids))
    write(d/'server.json',dict(common,secret=B(sks),clients={B(idc):B(pkc)}))
    write(d/'client.json',dict(common,client_id=B(idc),secret=B(skc),server_public=B(pks)))
    print(f'Created {d}/client.json and {d}/server.json; distribute each to its owner through a trusted channel.')
if __name__=='__main__':main()
