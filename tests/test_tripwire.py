import asyncio, json, os, socket, subprocess, sys, threading, time, http.server
import paho.mqtt.client as m
from amqtt.broker import Broker
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(s):
        assert s.headers['Authorization']=='Bearer tok' and s.path=='/services/mqtt'
        b=json.dumps({"result":"ok","data":{"host":"127.0.0.1","port":18830,"ssl":False,"username":"addons","password":"x"}}).encode()
        s.send_response(200);s.end_headers();s.wfile.write(b)
    def log_message(*a):pass
srv=http.server.HTTPServer(('127.0.0.1',18081),H);threading.Thread(target=srv.serve_forever,daemon=True).start()
got=[]
async def go():
    b=Broker({"listeners":{"default":{"type":"tcp","bind":"127.0.0.1:18830"}},"plugins":{"amqtt.plugins.authentication.AnonymousAuthPlugin":{"allow_anonymous":True}}})
    await b.start()
    c=m.Client(m.CallbackAPIVersion.VERSION2); c.on_message=lambda *a:got.append((a[2].topic,a[2].payload.decode())); c.connect("127.0.0.1",18830);c.subscribe("#");c.loop_start()
    o={"doors":[{"port":p,"name":n} for p,n in [(21,"FTP"),(22,"SSH"),(23,"Telnet"),(3389,"Remote Desktop"),(5555,"Android debugging"),(5900,"VNC")]],"quiet_minutes":60,"ignore":["127.0.0.9"]}
    json.dump(o,open('/tmp/o.json','w'))
    p=subprocess.Popen([sys.executable,'-u',''+os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),"tripwire","tripwire.py")+''],env={**os.environ,"SUPERVISOR_TOKEN":"tok","TRIPWIRE_SUPERVISOR":"http://127.0.0.1:18081","TRIPWIRE_OPTIONS":"/tmp/o.json"})
    await asyncio.sleep(3)
    print("uid",[l for l in open(f'/proc/{p.pid}/status') if l.startswith('Uid')])
    def k(src,port,dst="127.0.0.1"):
        s=socket.create_connection((dst,port),source_address=(src,0),timeout=3);s.sendall(b"root\n"*5);
        try: r=s.recv(10)
        except ConnectionResetError: r=b'reset'
        s.close();return r
    L=asyncio.get_running_loop()
    print("answer",await asyncio.gather(*[L.run_in_executor(None,k,"127.0.0.5",x) for x in (22,23,3389)]))
    await L.run_in_executor(None,k,"127.0.0.9",22)   # ignored
    await L.run_in_executor(None,k,"127.0.0.1",22)   # itself
    await asyncio.sleep(6)
    await L.run_in_executor(None,k,"127.0.0.5",5900) # quiet hour
    await L.run_in_executor(None,k,"127.0.0.6",21)
    n=[socket.create_connection(("127.0.0.1",22),source_address=("127.0.0.7",0)) for _ in range(400)]
    await asyncio.sleep(7)
    c.publish("homeassistant/status","online"); await asyncio.sleep(1)
    p.terminate(); print("exit",p.wait(5))
    for g in got: print(g)
    c.loop_stop()
asyncio.run(asyncio.wait_for(go(),60)); os._exit(0)
