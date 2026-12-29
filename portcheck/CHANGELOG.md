# Changelog

## 1.2.0

- Reads from AdGuard Home how many lookups each device makes, and which device tried to reach a dangerous site.
  No login needed, and nothing in AdGuard Home is changed. Switch it off with `adguard: false`.

## 1.1.0

- Doors on a device that is off no longer wait for approval.
- When the device comes back with a red door still open, there is a new alert. A yellow door gives only one.
- The page can name the doors that wait.

## 1.0.1

- An approval can be taken back.
- Also looks for PostgreSQL databases.

## 1.0.0

- First version.
