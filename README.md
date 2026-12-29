# Home Assistant apps

Two small apps that keep an eye on a home network. Both only watch: they never block or change anything.
They report over MQTT, so the MQTT integration and a broker (such as the Mosquitto app) are needed.

| App | What it does |
|---|---|
| [Tripwire](tripwire) | Opens fake doors on the Home Assistant machine and reports who touches them |
| [Port check](portcheck) | Checks which doors are open on the devices at home, and how busy they are in AdGuard Home |

## Installing

Settings > Apps > app store > three-dot menu > Repositories, and add `https://github.com/Maverine/ha-apps`.

## Changing something

- Home Assistant only offers an update when `version` in the app's `config.yaml` is higher than before.
- Add a line to the app's `CHANGELOG.md`: Home Assistant shows it with the update.
- Run `python3 tests/test_portcheck.py`, `python3 tests/test_adguard.py` and `python3 tests/test_tripwire.py` first
  (`pip install paho-mqtt amqtt pyyaml`). They start the app against a small MQTT broker and fake devices.
- This repository is public: no names, addresses or passwords.
