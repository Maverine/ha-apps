"""Tripwire: fake doors on the network that report whoever knocks."""

import asyncio
import json
import os
import signal
import socket
import time
import urllib.request

import paho.mqtt.client as mqtt

OPTIONS = os.environ.get("TRIPWIRE_OPTIONS", "/data/options.json")
SUPERVISOR = os.environ.get("TRIPWIRE_SUPERVISOR", "http://supervisor")
NOBODY = 65534
COLLECT_SECONDS = 5  # A scan touches several doors: report them as one
HOLD_SECONDS = 1
HEARTBEAT_SECONDS = 300
EXPIRE_SECONDS = 900
MAX_OPEN = 100

KNOCK = "tripwire/knock"
STATE = "tripwire/state"
DEVICE = {"identifiers": ["tripwire"], "name": "Tripwire", "model": "Fake doors on the Pi"}
DISCOVERY = {
    "homeassistant/binary_sensor/tripwire/running/config": {
        "name": "Running",
        "unique_id": "tripwire_running",
        "device_class": "running",
        "entity_category": "diagnostic",
        "state_topic": STATE,
        "expire_after": EXPIRE_SECONDS,
        "device": DEVICE,
    },
    "homeassistant/event/tripwire/knock/config": {
        "name": "Knock",
        "unique_id": "tripwire_knock",
        "event_types": ["knock"],
        "state_topic": KNOCK,
        "device": DEVICE,
    },
}


def log(text):
    print(time.strftime("%Y-%m-%d %H:%M:%S"), text, flush=True)


def plain(address):
    """An IPv4 address seen through IPv6 is still that IPv4 address."""
    return address.removeprefix("::ffff:").split("%")[0]


def mqtt_login():
    """Ask Home Assistant's Supervisor for the MQTT login made for apps."""
    request = urllib.request.Request(
        f"{SUPERVISOR}/services/mqtt",
        headers={"Authorization": f"Bearer {os.environ['SUPERVISOR_TOKEN']}"},
    )
    with urllib.request.urlopen(request, timeout=20) as answer:
        return json.load(answer)["data"]


class Tripwire:
    def __init__(self, options, client):
        self.doors = {door["port"]: door["name"] for door in options["doors"]}
        self.quiet = options["quiet_minutes"] * 60
        self.ignore = set(options["ignore"])
        self.client = client
        self.pending = {}  # address -> doors touched, being collected
        self.reported = {}  # address -> time of the last report
        self.tasks = set()
        self.open = 0

    async def visitor(self, port, writer):
        """Someone knocks: note who, wait a moment, hang up."""
        self.open += 1
        try:
            peer = writer.get_extra_info("peername")
            own = writer.get_extra_info("sockname")
            if peer and own:
                self.note(plain(peer[0]), plain(own[0]), port)
            if self.open <= MAX_OPEN:
                await asyncio.sleep(HOLD_SECONDS)
        finally:
            self.open -= 1
            writer.transport.abort()

    def note(self, address, own, port):
        if address == own or address in self.ignore:
            return
        if address in self.pending:
            self.pending[address].add(port)
            return
        last = self.reported.get(address)
        if last is not None and time.monotonic() - last < self.quiet:
            return
        self.pending[address] = {port}
        task = asyncio.create_task(self.report(address, own))
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)

    async def report(self, address, own):
        await asyncio.sleep(COLLECT_SECONDS)
        ports = sorted(self.pending.pop(address))
        now = time.monotonic()
        self.reported = {a: t for a, t in self.reported.items() if now - t < self.quiet}
        self.reported[address] = now
        doors = ", ".join(f"{self.doors[p]} ({p})" for p in ports)
        log(f"KNOCK from {address} on {own}: {doors}")
        self.client.publish(
            KNOCK,
            json.dumps({"event_type": "knock", "ip": address, "seen_on": own, "doors": doors}),
            qos=1,
        )

    async def heartbeat(self):
        while True:
            self.client.publish(STATE, "ON")
            await asyncio.sleep(HEARTBEAT_SECONDS)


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


def connect():
    login = wait_for_login()
    arguments = {"client_id": "tripwire"}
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

    def on_connect(_client, _userdata, _flags, reason, *_):
        failed = reason.is_failure if hasattr(reason, "is_failure") else reason != 0
        if failed:
            log(f"MQTT refused the login: {reason}")
            return
        log("Connected to MQTT")
        client.subscribe("homeassistant/status")
        announce()

    def on_message(_client, _userdata, message):
        if message.payload == b"online":  # Home Assistant just started
            announce()

    client.on_connect = on_connect
    client.on_message = on_message
    client.reconnect_delay_set(1, 60)
    client.connect_async(login["host"], login["port"], keepalive=60)
    return client


async def main():
    with open(OPTIONS, encoding="utf-8") as file:
        options = json.load(file)
    client = connect()
    wire = Tripwire(options, client)

    servers = []
    for port, name in wire.doors.items():
        opened = []
        for host in ("0.0.0.0", "::"):

            async def handle(_reader, writer, port=port):
                await wire.visitor(port, writer)

            try:
                servers.append(await asyncio.start_server(handle, host, port, limit=1024))
                opened.append("IPv4" if host == "0.0.0.0" else "IPv6")
            except OSError as error:
                if host == "0.0.0.0":  # IPv6 is a bonus, not every network has it
                    log(f"Cannot open {name} ({port}): {error}")
        if opened:
            log(f"Door open: {name} ({port}), {' and '.join(opened)}")
    if not servers:
        raise SystemExit("No door could be opened")

    # The doors are open, so the app no longer needs any rights
    if os.getuid() == 0:
        os.setgroups([])
        os.setgid(NOBODY)
        os.setuid(NOBODY)

    client.loop_start()
    stop = asyncio.Event()
    for number in (signal.SIGTERM, signal.SIGINT):
        asyncio.get_running_loop().add_signal_handler(number, stop.set)
    beat = asyncio.create_task(wire.heartbeat())
    await stop.wait()
    beat.cancel()
    client.disconnect()
    client.loop_stop()
    log("Stopped")


asyncio.run(main())
