# Port check

Tries about 25 common "doors" (network ports) on every device at home, every night.

- It only connects and hangs up. Nothing is sent, nobody logs in, nothing is changed.
- The first check is the starting point: whatever is open then counts as approved.
- A door that opens later waits for approval in Home Assistant.
  `red` doors are ways to take over a device, `yellow` doors are the rest.
- An approval can be taken back with the MQTT message `portcheck/forget`, `<hardware address> <port>`.
- A door only waits for approval while the device is on. A red door gives a new alert each time the device comes back
  with it open, a yellow door only the first time.
- Devices are remembered by hardware address, so a new IP address does not matter.
- Hardware addresses in `skip` are never touched.
- The Pi itself is not checked. The tripwire therefore never notices this app.
- Printer port 9100 is left out on purpose: some printers print a page when it is touched.

## AdGuard Home

With `adguard` on, the app asks AdGuard Home (the Home Assistant app, on the same machine) every hour:

- how many lookups each device made in the last 24 hours. After 14 nights of learning it reports a device that makes
  more than 4 times its usual number and at least 5000 more.
- which device tried to reach a site on AdGuard's list of dangerous ones. One report per device and site per day.
  This needs "Use AdGuard browsing security web service" to be on in AdGuard Home.

It never asks which other sites a device visits. Devices in `skip` are left out, and so are devices it cannot recognise.
