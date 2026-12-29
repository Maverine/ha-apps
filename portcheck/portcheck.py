"""Port check: which doors (network ports) are open on the devices at home?

Also keeps an eye on what AdGuard Home says about each device, see adguard.py.
"""

import asyncio
import datetime
import ipaddress
import json
import os
import signal
import socket
import time
import urllib.request

import paho.mqtt.client as mqtt

import adguard

DATA = os.environ.get("PORTCHECK_DATA", "/data")
ARP = os.environ.get("PORTCHECK_ARP", "/proc/net/arp")
SUPERVISOR = os.environ.get("PORTCHECK_SUPERVISOR", "http://supervisor")
NOBODY = 65534
TIMEOUT = 1.5  # Seconds to wait for an answer at a door
AT_ONCE = 100  # Doors tried at the same time, all devices together
PER_DEVICE = 4  # ... and per device: some gadgets are easily overwhelmed
HEARTBEAT_SECONDS = 300
EXPIRE_SECONDS = 900
LOOKUPS_SECONDS = 3600
LOOKUPS_START_SECONDS = int(os.environ.get("PORTCHECK_START", "60"))

STATE = "portcheck/state"  # ON while the app runs
RESULT = "portcheck/result"  # Everything the page shows
NEW = "portcheck/new"  # Doors that wait for approval, after each check
NAMES = "portcheck/names"  # From Home Assistant: hardware address -> name
APPROVE = "portcheck/approve"  # From Home Assistant: "<hardware address> <port>"
FORGET = "portcheck/forget"  # The same, to take an approval back
RUN = "portcheck/run"  # From Home Assistant: check now

DEVICE = {"identifiers": ["portcheck"], "name": "Port check", "model": "Checks for open doors"}
DISCOVERY = {
    "homeassistant/binary_sensor/portcheck/running/config": {
        "name": "Running",
        "unique_id": "portcheck_running",
        "device_class": "running",
        "entity_category": "diagnostic",
        "state_topic": STATE,
        "expire_after": EXPIRE_SECONDS,
        "device": DEVICE,
    },
    "homeassistant/sensor/portcheck/open_doors/config": {
        "name": "Open doors",
        "unique_id": "portcheck_open_doors",
        "icon": "mdi:door-open",
        "state_class": "measurement",
        "state_topic": RESULT,
        "value_template": "{{ value_json.open }}",
        "json_attributes_topic": RESULT,
        "device": DEVICE,
    },
    "homeassistant/sensor/portcheck/waiting/config": {
        "name": "Waiting for approval",
        "unique_id": "portcheck_waiting",
        "icon": "mdi:door-sliding-open",
        "state_class": "measurement",
        "state_topic": RESULT,
        "value_template": "{{ value_json.waiting_red + value_json.waiting_yellow }}",
        "device": DEVICE,
    },
    "homeassistant/sensor/portcheck/last_check/config": {
        "name": "Last check",
        "unique_id": "portcheck_last_check",
        "device_class": "timestamp",
        "state_topic": RESULT,
        "value_template": "{{ value_json.last_check }}",
        "device": DEVICE,
    },
    "homeassistant/sensor/portcheck/lookups/config": {
        "name": "Lookups in 24 hours",
        "unique_id": "portcheck_lookups",
        "icon": "mdi:dns",
        "state_class": "measurement",
        "state_topic": adguard.RESULT,
        "value_template": "{{ value_json.lookups }}",
        "json_attributes_topic": adguard.RESULT,
        "device": DEVICE,
    },
    "homeassistant/button/portcheck/check_now/config": {
        "name": "Check now",
        "unique_id": "portcheck_check_now",
        "icon": "mdi:magnify-scan",
        "command_topic": RUN,
        "device": DEVICE,
    },
}


def log(text):
    print(time.strftime("%Y-%m-%d %H:%M:%S"), text, flush=True)


def mqtt_login():
    """Ask Home Assistant's Supervisor for the MQTT login made for apps."""
    request = urllib.request.Request(
        f"{SUPERVISOR}/services/mqtt",
        headers={"Authorization": f"Bearer {os.environ['SUPERVISOR_TOKEN']}"},
    )
    with urllib.request.urlopen(request, timeout=20) as answer:
        return json.load(answer)["data"]


def wait_for_login():
    """The MQTT broker can start later than this app: keep asking."""
    while True:
        try:
            login = mqtt_login()
            break
        except (OSError, KeyError, ValueError) as error:
            log(f"No MQTT login yet ({error}), trying again in 30 seconds")
            time.sleep(30)
    try:
        socket.getaddrinfo(login["host"], login["port"])
    except OSError:
        log(f"Cannot find {login['host']}, using this Pi's own address")
        login["host"] = "127.0.0.1"
    return login


def neighbours(networks):
    """The devices this Pi has been in touch with: address -> hardware address."""
    found = {}
    with open(ARP, encoding="ascii") as table:
        for line in table.readlines()[1:]:
            address, _kind, flags, mac = line.split()[:4]
            if int(flags, 16) & 2 and mac != "00:00:00:00:00:00":
                if any(ipaddress.ip_address(address) in network for network in networks):
                    found[address] = mac.lower()
    return found


async def find_devices(networks):
    """Send every address a tiny packet, so that each device present shows itself."""
    found = {}
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as knocker:
        knocker.setblocking(False)
        for network in networks:
            for _ in range(3):  # Sleepy Wi-Fi gadgets miss the first one
                for number, address in enumerate(network.hosts()):
                    try:
                        knocker.sendto(b"", (str(address), 9))
                    except OSError:
                        pass  # Busy, or the Pi is not on this network
                    if number % 32 == 31:
                        await asyncio.sleep(0.05)
                await asyncio.sleep(2)
                found.update(neighbours([network]))
    return found


async def is_open(address, port):
    """Connect and hang up again. Nothing is sent and nobody logs in."""
    try:
        _reader, writer = await asyncio.wait_for(asyncio.open_connection(address, port), TIMEOUT)
    except (OSError, asyncio.TimeoutError):
        return False
    writer.transport.abort()
    return True


class Portcheck:
    def __init__(self, options, client):
        self.networks = [ipaddress.ip_network(n) for n in options["networks"]]
        self.ports = {p["port"]: p for p in options["ports"]}
        self.skip = {mac.lower() for mac in options["skip"]}
        hour, minute = options["time"].split(":")
        self.at = datetime.time(int(hour), int(minute))
        self.client = client
        self.path = os.path.join(DATA, "doors.json")
        self.checking = asyncio.Lock()
        self.looking = asyncio.Lock()
        self.wake = asyncio.Event()
        # devices: hardware address -> {"ip", "seen", "open": [ports], "approved": [ports],
        # "told": [ports already reported]}
        self.memory = {"last_check": None, "devices": {}, "names": {}}
        try:
            with open(self.path, encoding="utf-8") as file:
                self.memory = json.load(file)
        except FileNotFoundError:
            log("Nothing remembered yet: the first check is the starting point")
        self.lookups = adguard.Lookups(self, neighbours, log) if options["adguard"] else None

    def save(self):
        with open(self.path + ".new", "w", encoding="utf-8") as file:
            json.dump(self.memory, file)
        os.replace(self.path + ".new", self.path)

    def name(self, mac):
        return self.memory["names"].get(mac, "Unnamed device")

    def door(self, port):
        known = self.ports.get(port)
        return f"{known['name']} ({port})" if known else str(port)

    def present(self, mac):
        """Was the device on during the last check?"""
        return self.memory["devices"][mac]["seen"] == self.memory["last_check"]

    def waiting(self):
        """Open doors nobody approved, on devices that are on."""
        return [
            (mac, port)
            for mac, device in self.memory["devices"].items()
            if self.present(mac)
            for port in device["open"]
            if port in self.ports and port not in device["approved"]
        ]

    async def check(self):
        async with self.checking:
            log("Checking")
            began = time.monotonic()
            present = await find_devices(self.networks)
            targets = {ip: mac for ip, mac in present.items() if mac not in self.skip}
            if not targets:
                log("No devices found: is the network down? Nothing changed")
                return
            slots = asyncio.Semaphore(AT_ONCE)

            async def device(address):
                own = asyncio.Semaphore(PER_DEVICE)

                async def one(port):
                    async with own, slots:
                        return port if await is_open(address, port) else None

                return {p for p in await asyncio.gather(*map(one, self.ports)) if p}

            answers = dict(zip(targets, await asyncio.gather(*map(device, targets))))
            open_now = {}
            for address, ports in answers.items():
                mac = targets[address]
                open_now.setdefault(mac, {"ip": address, "ports": set()})
                if len(ports) >= len(open_now[mac]["ports"]):
                    open_now[mac]["ip"] = address
                open_now[mac]["ports"] |= ports

            first = self.memory["last_check"] is None
            now = datetime.datetime.now().astimezone().isoformat(timespec="seconds")
            before = set(self.waiting())
            for mac, seen in open_now.items():
                record = self.memory["devices"].setdefault(mac, {"approved": []})
                record.update(ip=seen["ip"], seen=now, open=sorted(seen["ports"]))
                if first:
                    record["approved"] = list(record["open"])
            for mac in self.skip:  # Skipped later on: forget it
                self.memory["devices"].pop(mac, None)
            self.memory["last_check"] = now
            self.save()
            fresh = self.fresh(before)
            log(
                f"Done in {time.monotonic() - began:.0f} s: {len(open_now)} devices, "
                f"{sum(len(d['ports']) for d in open_now.values())} open doors, {len(fresh)} new"
            )
            self.show()
            self.ask(fresh)

    def fresh(self, before):
        """What deserves an alert: a yellow door once, a red door each time it comes back."""
        waiting = set(self.waiting())
        fresh = set()
        for mac, port in waiting:
            told = self.memory["devices"][mac].setdefault("told", [])
            if port not in told:
                told.append(port)
                fresh.add((mac, port))
            elif self.ports[port]["level"] == "red" and (mac, port) not in before:
                fresh.add((mac, port))
        for mac, device in self.memory["devices"].items():
            if self.present(mac):  # A door that was closed in between counts as new again
                device["told"] = [p for p in device.get("told", []) if p in device["open"]]
        self.save()
        return fresh

    def ask(self, fresh):
        doors = []
        for mac, port in sorted(self.waiting()):
            doors.append(
                {
                    "text": f"{self.name(mac)}: {self.door(port)} [{mac} {port}]",
                    "ip": self.memory["devices"][mac]["ip"],
                    "level": self.ports[port]["level"],
                    "new": (mac, port) in fresh,
                }
            )
        self.client.publish(NEW, json.dumps({"doors": doors}), qos=1)

    def show(self):
        """Tell the page what is open."""
        if self.memory["last_check"] is None:
            return
        waiting = set(self.waiting())
        levels = [self.ports[port]["level"] for _mac, port in waiting]
        rows = []
        for mac, device in self.memory["devices"].items():
            doors = [
                self.door(p) + ("" if (mac, p) not in waiting else " *")
                for p in device["open"]
                if p in self.ports
            ]
            if doors:
                row = {"name": self.name(mac), "ip": device["ip"], "doors": ", ".join(doors)}
                rows.append(row if self.present(mac) else {**row, "off": True})
        rows.sort(key=lambda row: ipaddress.ip_address(row["ip"]))
        result = {
            "open": sum(row["doors"].count("(") for row in rows),
            "waiting_red": levels.count("red"),
            "waiting_yellow": levels.count("yellow"),
            "waiting": [
                {"text": f"{self.name(mac)}: {self.door(p)}", "level": self.ports[p]["level"]}
                for mac, p in sorted(waiting)
            ],
            "last_check": self.memory["last_check"],
            "devices_checked": sum(
                self.present(mac) for mac in self.memory["devices"]
            ),
            "devices": rows,
        }
        self.client.publish(RESULT, json.dumps(result, ensure_ascii=False), qos=1, retain=True)

    def message(self, topic, payload):
        """A message from Home Assistant."""
        if topic == RUN:
            self.wake.set()
        elif topic == NAMES:
            names = json.loads(payload)
            if isinstance(names, dict) and names != self.memory["names"]:
                self.memory["names"] = {str(k).lower(): str(v) for k, v in names.items()}
                self.save()
                self.show()
                if self.lookups and self.lookups.counts:
                    self.lookups.show()
        elif topic == FORGET:
            mac, port = payload.decode().lower().split()
            device = self.memory["devices"].get(mac)
            if device and int(port) in device["approved"]:
                device["approved"].remove(int(port))
                self.save()
                log(f"No longer approved: {self.name(mac)}, {self.door(int(port))}")
                self.show()
        elif topic == APPROVE:
            mac, port = payload.decode().lower().split()
            device = self.memory["devices"].get(mac)
            if device and int(port) in device["open"] and int(port) not in device["approved"]:
                device["approved"] = sorted([*device["approved"], int(port)])
                self.save()
                log(f"Approved: {self.name(mac)}, {self.door(int(port))}")
                self.show()

    async def heartbeat(self):
        while True:
            self.client.publish(STATE, "ON")
            await asyncio.sleep(HEARTBEAT_SECONDS)

    async def hourly(self):
        await asyncio.sleep(LOOKUPS_START_SECONDS)
        while True:
            async with self.looking:
                await self.lookups.update()
            await asyncio.sleep(LOOKUPS_SECONDS)

    async def nightly(self):
        while True:
            now = datetime.datetime.now()
            then = datetime.datetime.combine(now.date(), self.at)
            if then <= now:
                then += datetime.timedelta(days=1)
            asked = True
            try:
                await asyncio.wait_for(self.wake.wait(), (then - now).total_seconds())
            except asyncio.TimeoutError:
                asked = False
            self.wake.clear()
            try:
                await self.check()
            except OSError as error:
                log(f"The check failed: {error}")
            if self.lookups and not asked:
                async with self.looking:
                    await self.lookups.update(nightly=True)
            await asyncio.sleep(1)


def connect(loop, handler):
    """handler() gives the Portcheck object, made after this."""
    login = wait_for_login()
    arguments = {"client_id": "portcheck"}
    if hasattr(mqtt, "CallbackAPIVersion"):
        arguments["callback_api_version"] = mqtt.CallbackAPIVersion.VERSION2
    client = mqtt.Client(**arguments)
    client.username_pw_set(login["username"], login["password"])
    if login.get("ssl"):
        client.tls_set()

    def announce():
        for topic, payload in DISCOVERY.items():
            client.publish(topic, json.dumps(payload), qos=1, retain=True)
        client.publish(STATE, "ON")
        loop.call_soon_threadsafe(handler().show)

    def on_connect(_client, _userdata, _flags, reason, *_):
        failed = reason.is_failure if hasattr(reason, "is_failure") else reason != 0
        if failed:
            log(f"MQTT refused the login: {reason}")
            return
        log("Connected to MQTT")
        client.subscribe([("homeassistant/status", 0), (NAMES, 1), (APPROVE, 1), (FORGET, 1), (RUN, 1)])
        announce()

    def handle(topic, payload):
        try:
            handler().message(topic, payload)
        except (ValueError, AttributeError) as error:
            log(f"Did not understand a message on {topic}: {error}")

    def on_message(_client, _userdata, message):
        if message.topic == "homeassistant/status":
            if message.payload == b"online":  # Home Assistant just started
                announce()
        else:
            loop.call_soon_threadsafe(handle, message.topic, message.payload)

    client.on_connect = on_connect
    client.on_message = on_message
    client.reconnect_delay_set(1, 60)
    client.connect_async(login["host"], login["port"], keepalive=60)
    return client


async def main():
    with open(os.path.join(DATA, "options.json"), encoding="utf-8") as file:
        options = json.load(file)
    # Only its own memory needs writing, so the app needs no rights
    if os.getuid() == 0:
        os.chown(DATA, NOBODY, NOBODY)
        for name in ("doors.json", "doors.json.new"):
            if os.path.exists(os.path.join(DATA, name)):
                os.chown(os.path.join(DATA, name), NOBODY, NOBODY)
        os.setgroups([])
        os.setgid(NOBODY)
        os.setuid(NOBODY)

    holder = []
    client = connect(asyncio.get_running_loop(), lambda: holder[0])
    checker = Portcheck(options, client)
    holder.append(checker)
    client.loop_start()
    log(f"{len(checker.ports)} doors, every night at {checker.at:%H:%M}, {len(checker.skip)} skipped")
    stop = asyncio.Event()
    for number in (signal.SIGTERM, signal.SIGINT):
        asyncio.get_running_loop().add_signal_handler(number, stop.set)
    tasks = [asyncio.create_task(checker.heartbeat()), asyncio.create_task(checker.nightly())]
    if checker.lookups:
        tasks.append(asyncio.create_task(checker.hourly()))
    ended = asyncio.create_task(stop.wait())
    await asyncio.wait([ended, *tasks], return_when=asyncio.FIRST_COMPLETED)
    crashed = [task for task in tasks if task.done()]
    for task in tasks:
        task.cancel()
    client.disconnect()
    client.loop_stop()
    for task in crashed:
        task.result()  # Stop with the error, so that the watchdog starts the app again
    log("Stopped")


asyncio.run(main())
