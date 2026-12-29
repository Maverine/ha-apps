"""What AdGuard Home knows about each device: how much it asks, and dangerous sites it tried.

Reads only, over the door AdGuard Home keeps open for programs on this machine.
Never reads which other sites a device visits.
"""

import asyncio
import datetime
import ipaddress
import json
import os
import re
import statistics
import urllib.error
import urllib.parse
import urllib.request

ADDRESS = os.environ.get("PORTCHECK_ADGUARD", "http://127.0.0.1:45158")
DAY = 24 * 3600
KEEP_DAYS = 28
LEARN_DAYS = 14  # No alerts about unusual numbers before this
LEARN_DEVICE_DAYS = 7  # ... and a device needs this many days of its own
TIMES = 4
AT_LEAST = 5000

RESULT = "portcheck/dns"
ALERT = "portcheck/dns_alert"


def ask(path, **query):
    url = f"{ADDRESS}/control/{path}?{urllib.parse.urlencode(query)}"
    with urllib.request.urlopen(url, timeout=60) as answer:
        return json.load(answer)


def moment(text):
    """AdGuard gives nanoseconds, more than Python understands."""
    return datetime.datetime.fromisoformat(re.sub(r"(\.\d{6})\d+", r"\1", text).replace("Z", "+00:00"))


def harmless(site):
    """Written so that nobody can tap it by accident."""
    return site.replace(".", "[.]")


class Lookups:
    def __init__(self, checker, neighbours, log):
        self.checker = checker
        self.neighbours = neighbours
        self.log = log
        self.memory = checker.memory.setdefault("dns", {})
        for key, empty in (("addresses", {}), ("days", {}), ("told", {}), ("dangers", []), ("last", None)):
            self.memory.setdefault(key, empty)
        self.counts = {}
        self.unidentified = 0
        self.answering = True

    def device(self, address):
        """Hardware address, or None when it is not known."""
        return self.memory["addresses"].get(address)

    def normal(self, mac):
        days = [day[mac] for day in self.memory["days"].values() if mac in day]
        return round(statistics.median(days)) if len(days) >= 3 else None

    async def update(self, nightly=False):
        self.memory["addresses"].update(self.neighbours(self.checker.networks))
        try:
            stats = await asyncio.to_thread(ask, "stats", recent=DAY * 1000)
            blocked = await asyncio.to_thread(ask, "querylog", reason="FilteredSafeBrowsing", limit=200)
        except (OSError, ValueError, urllib.error.URLError) as error:
            if self.answering:
                self.log(f"AdGuard Home does not answer: {error}")
            self.answering = False
            self.show()
            return
        if not self.answering:
            self.log("AdGuard Home answers again")
        self.answering = True
        self.count(stats.get("top_clients") or [])
        dangerous = self.dangers(blocked.get("data") or [])
        unusual = self.compare() if nightly else []
        self.checker.save()
        self.show()
        if dangerous or unusual:
            self.checker.client.publish(
                ALERT, json.dumps({"dangerous": dangerous, "unusual": unusual}, ensure_ascii=False), qos=1
            )

    def count(self, clients):
        counts, unidentified = {}, 0
        for entry in clients:
            for address, number in entry.items():
                try:
                    if not any(ipaddress.ip_address(address) in n for n in self.checker.networks):
                        continue  # Home Assistant itself
                except ValueError:
                    continue
                mac = self.device(address)
                if mac is None:
                    unidentified += 1
                elif mac not in self.checker.skip:
                    counts[mac] = counts.get(mac, 0) + int(number)
        self.counts, self.unidentified = counts, unidentified

    def dangers(self, entries):
        """Sites on AdGuard's list of dangerous ones. One alert per device and site per day."""
        first, last = self.memory["last"] is None, self.memory["last"]
        now = datetime.datetime.now().astimezone()
        told = {k: t for k, t in self.memory["told"].items() if now - moment(t) < datetime.timedelta(days=1)}
        alerts = []
        for entry in sorted(entries, key=lambda e: moment(e["time"])):
            when = moment(entry["time"])
            if last and when <= moment(last):
                continue
            self.memory["last"] = entry["time"]
            address = entry["client"]
            mac = self.device(address)
            if mac in self.checker.skip or (mac is None and first):
                continue
            site = harmless(entry["question"]["name"].rstrip("."))
            key = f"{mac or address} {site}"
            if key in told:
                continue
            told[key] = entry["time"]
            row = {"mac": mac, "ip": address, "site": site, "time": when.isoformat(timespec="seconds")}
            self.memory["dangers"] = [*self.memory["dangers"], row][-10:]
            if not first:
                alerts.append({"name": self.name(row), "site": site})
        if first and self.memory["last"] is None:
            self.memory["last"] = now.isoformat()
        self.memory["told"] = told
        return alerts

    def compare(self):
        """Once a night: is a device much busier than it usually is?"""
        days = self.memory["days"]
        today = datetime.date.today().isoformat()
        unusual = []
        if today not in days and len(days) >= LEARN_DAYS:
            for mac, number in self.counts.items():
                own = sum(mac in day for day in days.values())
                normal = self.normal(mac)
                if own >= LEARN_DEVICE_DAYS and number > TIMES * normal and number - normal >= AT_LEAST:
                    unusual.append({"name": self.checker.name(mac), "count": number, "normal": normal})
        if self.counts:
            days[today] = dict(self.counts)
        for day in sorted(days)[:-KEEP_DAYS]:
            del days[day]
        self.log(f"AdGuard Home: day {len(days)}, {len(self.counts)} devices, {len(unusual)} unusual")
        return unusual

    def name(self, row):
        return self.checker.name(row["mac"]) if row["mac"] else f"Unidentified device ({row['ip']})"

    def show(self):
        busiest = sorted(self.counts.items(), key=lambda item: -item[1])[:10]
        result = {
            "lookups": sum(self.counts.values()),
            "answering": self.answering,
            "devices": len(self.counts),
            "unidentified": self.unidentified,
            "days_learned": len(self.memory["days"]),
            "days_needed": LEARN_DAYS,
            "busiest": [
                {"name": self.checker.name(mac), "count": number, "normal": self.normal(mac)}
                for mac, number in busiest
            ],
            "dangerous": [
                {"name": self.name(row), "site": row["site"], "time": row["time"]}
                for row in reversed(self.memory["dangers"])
                if row["mac"] not in self.checker.skip
            ],
        }
        self.checker.client.publish(RESULT, json.dumps(result, ensure_ascii=False), qos=1, retain=True)
