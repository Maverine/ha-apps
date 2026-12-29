"""Runs the port check against fake devices on 127.0.0.x, with a small MQTT broker."""
import asyncio, http.server, json, os, shutil, socket, subprocess, sys, tempfile, threading, time
import paho.mqtt.client as m
from amqtt.broker import Broker

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
A, B, W = "aa:aa:aa:aa:aa:01", "aa:aa:aa:aa:aa:02", "aa:aa:aa:aa:aa:09"


class H(http.server.BaseHTTPRequestHandler):
    def do_GET(s):
        if s.path.startswith("/control/"):  # Pretends to be AdGuard Home
            b = json.dumps({"top_clients": [{"127.0.0.2": 700}, {"127.0.0.9": 900}, {"172.30.32.3": 5}, {"127.0.0.7": 1}]}
                           if "stats" in s.path else {"data": []}).encode()
            s.send_response(200); s.end_headers(); s.wfile.write(b); return
        b = json.dumps({"data": {"host": "127.0.0.1", "port": 18831, "ssl": False, "username": "x", "password": "x"}}).encode()
        s.send_response(200); s.end_headers(); s.wfile.write(b)
    def log_message(*a): pass


srv = http.server.HTTPServer(("127.0.0.1", 18082), H)
threading.Thread(target=srv.serve_forever, daemon=True).start()
got, touched = {}, []


def door(ip, port):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind((ip, port)); s.listen(50)
    def run():
        while True:
            try: c, _ = s.accept()
            except OSError: return
            c.settimeout(2)
            try: data = c.recv(10)
            except OSError: data = b""
            touched.append((ip, port, data)); c.close()
    threading.Thread(target=run, daemon=True).start()
    return s


def arp(rows):
    head = "IP address HW type Flags HW address Mask Device\n"
    with open(d + "/arp", "w") as f:
        f.write(head + "".join(f"{ip} 0x1 {fl} {mac} * eth0\n" for ip, fl, mac in rows))


d = tempfile.mkdtemp(); os.chmod(d, 0o755)


async def go():
    b = Broker({"listeners": {"default": {"type": "tcp", "bind": "127.0.0.1:18831"}}, "plugins": {"amqtt.plugins.authentication.AnonymousAuthPlugin": {"allow_anonymous": True}}})
    await b.start()
    c = m.Client(m.CallbackAPIVersion.VERSION2)
    c.on_message = lambda *a: got.setdefault(a[2].topic, []).append(a[2].payload.decode())
    c.connect("127.0.0.1", 18831); c.subscribe("#"); c.loop_start()
    import yaml
    o = yaml.safe_load(open(HERE + "/portcheck/config.yaml"))["options"]
    o.update(networks=["127.0.0.0/28"], skip=[W.upper()], time="23:59")
    o["ports"] = [{**p, "port": p["port"] + 20000} for p in o["ports"]]
    json.dump(o, open(d + "/options.json", "w"))
    env = {**os.environ, "SUPERVISOR_TOKEN": "t", "PORTCHECK_SUPERVISOR": "http://127.0.0.1:18082", "PORTCHECK_DATA": d, "PORTCHECK_ARP": d + "/arp",
           "PORTCHECK_ADGUARD": "http://127.0.0.1:18082", "PORTCHECK_START": "3"}
    start = lambda: subprocess.Popen([sys.executable, "-u", HERE + "/portcheck/portcheck.py"], env=env)

    async def check():
        n = len(got.get("portcheck/new", [])); c.publish("portcheck/run", "PRESS", qos=1)
        for _ in range(200):
            await asyncio.sleep(0.1)
            if len(got.get("portcheck/new", [])) > n: break
        else: raise SystemExit("no result")
        await asyncio.sleep(0.3)
        return json.loads(got["portcheck/new"][-1])["doors"], json.loads(got["portcheck/result"][-1])

    arp([("127.0.0.2", "0x2", A), ("127.0.0.3", "0x2", B), ("127.0.0.9", "0x2", W), ("127.0.0.4", "0x0", "00:00:00:00:00:00")])
    door("127.0.0.2", 20080); door("127.0.0.3", 20443); door("127.0.0.9", 20080)
    p = start(); await asyncio.sleep(2)
    assert any(l.split()[1] == "65534" for l in open(f"/proc/{p.pid}/status") if l.startswith("Uid")), "still root"
    c.publish("portcheck/names", json.dumps({A.upper(): "Office PC", B: "Kitchen"}), qos=1)
    new, res = await check()
    assert new == [] and res["open"] == 2 and res["devices_checked"] == 2, (new, res)
    assert res["devices"][0]["name"] == "Office PC" and res["devices"][1]["name"] == "Kitchen", res
    print("ok  first check is the starting point, names work")

    dns = json.loads(got["portcheck/dns"][-1])
    assert dns["busiest"] == [{"name": "Office PC", "count": 700, "normal": None}] and dns["unidentified"] == 1, dns
    print("ok  AdGuard numbers per device, without the skipped one")

    late = door("127.0.0.2", 23389); door("127.0.0.3", 20080)
    new, res = await check()
    assert [(x["level"], x["new"]) for x in new] == [("red", True), ("yellow", True)], new
    assert new[0]["text"] == f"Office PC: Remote Desktop (23389) [{A} 23389]", new
    assert res["waiting_red"] == 1 and res["waiting_yellow"] == 1
    assert {"text": "Office PC: Remote Desktop (23389)", "level": "red"} in res["waiting"], res
    print("ok  new doors are found, red and yellow")
    new, _ = await check()
    assert [x["new"] for x in new] == [False, False], new
    print("ok  the second time they are not new")

    both = [("127.0.0.2", "0x2", A), ("127.0.0.3", "0x2", B), ("127.0.0.9", "0x2", W)]
    arp(both[2:] + [("127.0.0.5", "0x2", "aa:aa:aa:aa:aa:05")])  # A and B are off
    new, res = await check()
    assert new == [] and res["waiting_red"] == res["waiting_yellow"] == 0, (new, res)
    assert res["devices"][0]["off"] and res["devices_checked"] == 1, res
    arp(both)  # ... and on again
    new, res = await check()
    assert [(x["level"], x["new"]) for x in new] == [("red", True), ("yellow", False)], new
    print("ok  off: nothing waits. On again: red is new, yellow is not")

    c.publish("portcheck/approve", f"{B} 20080", qos=1); c.publish("portcheck/approve", "nonsense", qos=1); await asyncio.sleep(0.5)
    assert json.loads(got["portcheck/result"][-1])["waiting_yellow"] == 0
    n = len(got["portcheck/new"])
    c.publish("portcheck/forget", f"{A} 20080", qos=1); await asyncio.sleep(0.5)
    assert json.loads(got["portcheck/result"][-1])["waiting_yellow"] == 1
    c.publish("portcheck/approve", f"{A} 20080", qos=1); await asyncio.sleep(0.5)
    assert json.loads(got["portcheck/result"][-1])["waiting_yellow"] == 0
    print("ok  an approval can be taken back and given again")
    p.terminate(); assert p.wait(5) == 0
    arp([("127.0.0.3", "0x2", A), ("127.0.0.9", "0x2", W)])  # A moved to another address
    p = start(); await asyncio.sleep(2)
    new, res = await check()
    assert [x["text"] for x in new] == [f"Office PC: Secure web page (20443) [{A} 20443]"], new
    print("ok  memory survives a restart, devices are followed by hardware address")

    arp([]); n = len(got["portcheck/new"]); c.publish("portcheck/run", "PRESS"); await asyncio.sleep(9)
    assert len(got["portcheck/new"]) == n
    print("ok  no network: nothing changed")
    assert not [t for t in touched if t[0] == "127.0.0.9"], "a skipped device was touched"
    assert not [t for t in touched if t[2]], "something was sent"
    print("ok  skipped device never touched, nothing ever sent;", len(touched), "touches")
    c.publish("homeassistant/status", "online"); n = len(got["portcheck/state"]); await asyncio.sleep(1)
    assert len(got["portcheck/state"]) > n
    for t in got:
        if t.startswith("homeassistant/") and t.endswith("config"): json.loads(got[t][0])
    p.terminate(); assert p.wait(5) == 0
    print("ALL OK")
    c.loop_stop()


try: asyncio.run(asyncio.wait_for(go(), 180))
finally: shutil.rmtree(d, ignore_errors=True)
os._exit(0)
