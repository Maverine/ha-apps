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
