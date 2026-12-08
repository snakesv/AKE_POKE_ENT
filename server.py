"""Bounded, single-worker research server with stateless cookie challenges."""
import argparse,json,socket,time,resource,hashlib
from ake.config import read,unb
from ake.protocol import Server,Cookies
from ake.codec import pack,unpack,MAX_PACKET,ProtocolError

def main():
    p=argparse.ArgumentParser();p.add_argument('--config',default='credentials/server.json');p.add_argument('--bind',default='127.0.0.1');p.add_argument('--port',type=int,default=9444);p.add_argument('--cookie',choices=['always','auto','off'],default='always');p.add_argument('--threshold',type=int,default=8);p.add_argument('--max-pending',type=int,default=64);p.add_argument('--ttl',type=float,default=10);p.add_argument('--max-sessions',type=int,default=0);p.add_argument('--metrics',default='server_metrics.jsonl');a=p.parse_args()
    if a.max_pending<1 or a.threshold<0 or a.ttl<=0:raise SystemExit('invalid bounds')
    c,k=read(a.config);server=Server(k,unb(c['server_id']),unb(c['secret']),{unb(i):unb(pk) for i,pk in c['clients'].items()})
    cookies=Cookies();pending={};completed={};accepted=0
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock, open(a.metrics,'a',buffering=1) as log:
        sock.bind((a.bind,a.port));sock.settimeout(0.25)
        print(json.dumps(dict(status='ready',address=sock.getsockname(),backend=k.name)),flush=True)
        while not a.max_sessions or accepted<a.max_sessions:
            now=time.monotonic()
            for addr,item in list(pending.items()):
                if now-item['state'].created>a.ttl:
                    item['state'].key=b'';item['state'].kmc=b'';del pending[addr]
            completed={x:t for x,t in completed.items() if now-t<2*a.ttl}
            try:data,addr=sock.recvfrom(MAX_PACKET+1)
            except socket.timeout:continue
            started=time.perf_counter_ns();cpu=time.process_time_ns()
            try:
                kind,f=unpack(data)
                if kind==1:
                    server.validate(f)
                    # Basic lengths/identity first, then cheap reachability check.
                    active=a.cookie=='always' or (a.cookie=='auto' and len(pending)>=a.threshold)
                    if active and not cookies.valid(addr[0],f):
                        sock.sendto(pack(4,(cookies.issue(addr[0],f),)),addr);continue
                    sid=hashlib.sha3_256(f[0]+f[1]).digest()
                    if sid in completed:raise ProtocolError('replayed completed request')
                    # Exact M1 retransmissions reuse the same pending response.
                    core=pack(1,f[:4]+(b'',))
                    if addr in pending:
                        item=pending[addr]
                        if item['core']!=core:raise ProtocolError('address has a pending session')
                        sock.sendto(item['reply'],addr);continue
                    if len(pending)>=a.max_pending:raise ProtocolError('pending capacity reached')
                    m2,state=server.respond(f);reply=pack(2,m2)
                    pending[addr]=dict(state=state,reply=reply,core=core,sid=sid,wall_ms=(time.perf_counter_ns()-started)/1e6,cpu_ms=(time.process_time_ns()-cpu)/1e6,bytes_rx=len(data),bytes_tx=len(reply))
                    sock.sendto(reply,addr)
                elif kind==3:
                    item=pending.pop(addr,None)
                    if item is None:raise ProtocolError('no pending session')
                    key=server.finish(item['state'],f);key=None
                    completed[item['sid']]=time.monotonic()
                    # Bound replay-cache size independently of request volume.
                    if len(completed)>4096:del completed[next(iter(completed))]
                    accepted+=1
                    record=dict(status='server_accepted',backend=k.name,wall_ms=item['wall_ms']+(time.perf_counter_ns()-started)/1e6,process_cpu_ms=item['cpu_ms']+(time.process_time_ns()-cpu)/1e6,udp_payload_received=item['bytes_rx']+len(data),udp_payload_sent=item['bytes_tx'],process_peak_rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
                    log.write(json.dumps(record)+'\n');print(json.dumps(record),flush=True)
                else:raise ProtocolError('unexpected message')
            except (ProtocolError,ValueError):
                # Generic rejection; no decryption status is returned to the peer.
                continue
if __name__=='__main__':main()
