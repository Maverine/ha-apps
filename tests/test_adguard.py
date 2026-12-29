"""Tests the AdGuard Home part against a fake AdGuard Home."""
import asyncio, datetime, http.server, ipaddress, json, os, sys, threading, urllib.parse

os.environ["PORTCHECK_ADGUARD"] = "http://127.0.0.1:18083"
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "portcheck"))
import adguard

A, B, W = "aa:aa:aa:aa:aa:01", "aa:aa:aa:aa:aa:02", "aa:aa:aa:aa:aa:09"
stats, log, asked = {}, [], []


class H(http.server.BaseHTTPRequestHandler):
    def do_GET(s):
        u = urllib.parse.urlparse(s.path); q = urllib.parse.parse_qs(u.query); asked.append((u.path, q))
        b = json.dumps({"top_clients": [{k: v} for k, v in stats.items()]} if u.path == "/control/stats" else {"data": log[::-1]}).encode()
        s.send_response(200); s.end_headers(); s.wfile.write(b)
    def log_message(*a): pass


class Client:
    def __init__(s): s.sent = []
    def publish(s, topic, payload, **_): s.sent.append((topic, json.loads(payload)))
    def last(s, topic): return next((p for t, p in s.sent[::-1] if t == topic), None)


class Checker:
    networks = [ipaddress.ip_network("10.0.0.0/24")]
    skip = {W}
    def __init__(s): s.memory, s.client, s.saved = {}, Client(), 0
    def name(s, mac): return {A: "Office PC", B: "Lamp"}.get(mac, "Unnamed device")
    def save(s): json.dumps(s.memory); s.saved += 1


def hit(ip, site, minutes):
    t = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=minutes)
    log.append({"time": t.strftime("%Y-%m-%dT%H:%M:%S.123456789Z"), "client": ip, "question": {"name": site}, "reason": "FilteredSafeBrowsing"})


async def go():
    c = Checker()
    table = {"10.0.0.1": A, "10.0.0.2": B, "10.0.0.9": W}
    l = adguard.Lookups(c, lambda n: table, lambda t: None)
    alerts = lambda: [p for t, p in c.client.sent if t == adguard.ALERT]

    hit("10.0.0.2", "old.example", -600); hit("10.0.0.126", "unknown.example", -500); hit("10.0.0.9", "work.example", -400)
    stats.update({"10.0.0.1": 9000, "10.0.0.2": 100, "10.0.0.9": 50000, "10.0.0.77": 3})
    await l.update()
    r = c.client.last(adguard.RESULT)
    assert [d["site"] for d in r["dangerous"]] == ["old[.]example"] and not alerts(), r
    assert [b["name"] for b in r["busiest"]] == ["Office PC", "Lamp"] and r["unidentified"] == 1
    print("ok  the first time: shown, no alert; skipped and unknown devices left out")

    hit("10.0.0.2", "bad.example", -2); hit("10.0.0.2", "bad.example", -1); hit("10.0.0.9", "bad.example", -1); hit("10.0.0.50", "bad.example", -1)
    await l.update()
    assert alerts()[-1]["dangerous"] == [{"name": "Lamp", "site": "bad[.]example"}, {"name": "Unidentified device (10.0.0.50)", "site": "bad[.]example"}], alerts()
    await l.update(); assert len(alerts()) == 1
    hit("10.0.0.2", "bad.example", 1); await l.update(); assert len(alerts()) == 1
    print("ok  one alert per device and site per day, site cannot be tapped")

    real = datetime.date
    class Fake(real):
        day = real(2027, 1, 1)
        @classmethod
        def today(cls): return cls.day
    adguard.datetime.date = Fake
    for n in range(14):
        Fake.day = real(2027, 1, 1) + datetime.timedelta(days=n)
        if n == 5: stats["10.0.0.2"] = 90000  # Too early: still learning
        else: stats["10.0.0.2"] = 100 + n
        await l.update(nightly=True)
    assert len(alerts()) == 1
    print("ok  silent while learning")
    Fake.day = real(2027, 1, 20)
    stats.update({"10.0.0.1": 30000, "10.0.0.2": 4000, "10.0.0.9": 9000000}); await l.update(nightly=True)
    assert len(alerts()) == 1, "9000 -> 30000 is not 4 times; 4000 is not 5000 more"
    Fake.day = real(2027, 1, 21); stats.update({"10.0.0.2": 6000}); await l.update(nightly=True); await l.update()
    assert alerts()[-1]["unusual"] == [{"name": "Lamp", "count": 6000, "normal": 108}] and len(alerts()) == 2, alerts()[-1]
    print("ok  unusual: more than 4 times and at least 5000 more, once")
    for n in range(40):
        Fake.day = real(2027, 2, 1) + datetime.timedelta(days=n); await l.update(nightly=True)
    assert len(c.memory["dns"]["days"]) == 28
    assert all(q.get("reason") == ["FilteredSafeBrowsing"] for p, q in asked if "querylog" in p), "read more than it should"
    assert "work" not in json.dumps(c.client.sent)
    srv.shutdown(); srv.server_close(); await l.update()
    assert c.client.last(adguard.RESULT)["answering"] is False
    print("ok  keeps 28 days, only asks for dangerous sites, notices when AdGuard Home is gone")
    print("ALL OK")


srv = http.server.ThreadingHTTPServer(("127.0.0.1", 18083), H)
threading.Thread(target=srv.serve_forever, daemon=True).start()
asyncio.run(go())
