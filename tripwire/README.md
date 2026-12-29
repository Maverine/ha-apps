# Tripwire

Opens a few fake "doors" (network ports) on the Pi. Nobody at home has a reason
to touch them, so any contact is suspicious.

- Nothing is behind the doors: a visitor is noted and hung up on. Nothing the
  visitor sends is read, answered or run.
- All doors touched within 5 seconds are reported together, over MQTT.
- After a report, the same address stays quiet for `quiet_minutes`.
- Every 5 minutes it tells Home Assistant that it is still running.
- Addresses in `ignore` are never reported (for our own port checks).

It only sees devices that touch the Pi and complete a connection.
