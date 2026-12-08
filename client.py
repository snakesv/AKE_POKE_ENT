"""One three-message UDP handshake. No fourth handshake message is added."""
import argparse,json,socket,time,resource
from ake.config import read,unb
from ake.protocol import Client
from ake.codec import pack,unpack,MAX_PACKET,ProtocolError

def main():
    p=argparse.ArgumentParser();p.add_argument('--config',default='credentials/client.json');p.add_argument('--host',default='127.0.0.1');p.add_argument('--port',type=int,default=9444);p.add_argument('--timeout',type=float,default=10);a=p.parse_args()
    c,k=read(a.config);client=Client(k,unb(c['client_id']),unb(c['server_id']),unb(c['secret']),unb(c['server_public']))
    start=time.perf_counter_ns(); cpu=time.process_time_ns(); sent=recv=0; retries=0
    try:
        m1=client.start()
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
            s.settimeout(a.timeout);s.connect((a.host,a.port));data=pack(1,m1);sent+=s.send(data)
            while True:
                data=s.recv(MAX_PACKET+1);recv+=len(data);kind,fields=unpack(data)
                if kind==4:
                    if retries>=2:raise ProtocolError('too many cookie challenges')
                    retries+=1;data=pack(1,client.cookie(fields[0]));sent+=s.send(data);continue
                if kind!=2:raise ProtocolError('expected M2')
                m3,key=client.finish(fields);sent+=s.send(pack(3,m3));key=None;break
        print(json.dumps(dict(status='client_accepted',backend=k.name,cookie_challenges=retries,wall_ms=(time.perf_counter_ns()-start)/1e6,process_cpu_ms=(time.process_time_ns()-cpu)/1e6,udp_payload_sent=sent,udp_payload_received=recv,process_peak_rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)))
    finally:client.abort()
if __name__=='__main__':
    try:main()
    except (ValueError,OSError) as e:raise SystemExit(str(e))
