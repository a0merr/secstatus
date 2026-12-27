# secstatus

[![CI](https://github.com/a0merr/secstatus/actions/workflows/ci.yml/badge.svg)](https://github.com/a0merr/secstatus/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10+-blue)
![License](https://img.shields.io/badge/license-MIT-green)

A small host intrusion detection daemon for a Linux desktop. It learns which programs normally open ports and talk to the network, then turns a panel yellow or red when something new does. One Python file, with an eBPF probe for the connections that polling misses.

```
THREAT      YELLOW
UFW BLOCKS  41  US18 NL9
UFW 24H     ▁▁▂▁▃▁▁█▂▁▁▁
AUTH FAILS  1  (1 in 10m)
LAST FAIL   14:02 203.0.113.9
SUDO EVENTS 6
NEW LISTEN  none
OUTBOUND    1 (wget NL)
```

*(Example values.)*

## What it watches

| Sensor | Catches |
|---|---|
| **eBPF** (`sock:inet_sock_set_state`, through bpftrace) | every outbound TCP connect, at the moment of `connect()`, with the command line and its parents: `wget -q https://…  <- bash <- cron` |
| **`ss`, every 5 seconds** | listening ports and established connections. Also the fallback when bpftrace isn't installed |
| **systemd journal** | UFW blocks, failed logins (SSH, sudo, su) and sudo use over the last 24 hours |

| Level | When |
|---|---|
| RED | 5 or more failed logins in 10 minutes |
| YELLOW | any recent failed login, a new port the network can reach, or a program connecting out for the first time |
| GREEN | none of these |

A new port bound only to loopback is logged but doesn't raise the level.

## Install

Needs Linux with systemd, Python 3.10+, `ss` and UFW. Optional: `bpftrace` (the eBPF sensor), `python3-maxminddb` (countries), Conky (the panel) and `notify-send` (popups).

```bash
git clone https://github.com/a0merr/secstatus && cd secstatus
./install.sh                    # installs two systemd services; asks for sudo
sudo secstatus geoip-update     # optional: country lookup
```

`install.sh` also copies `security.conf` to `~/.config/conky/`. Change `wlp0s20f3` in it to your own network interface.

For the first 30 minutes it learns: every program that connects out is trusted. After that, new ones are flagged until you approve them.

```bash
sudo secstatus pending          # what's waiting, with the command that ran it
sudo secstatus approve wget     # trust one (no name: trust all of them)
sudo secstatus log 50           # recent events
sudo secstatus relearn          # start the 30 minutes again
```

## Treating its own input as hostile

A monitor reads data an attacker controls, so it can become the way in.

- **Process names.** A program can rename itself to anything up to 15 characters, and `${exec reboot}` fits. Conky runs commands it finds in the text it's given, so an early version of this daemon would have let any local program run a command as the desktop user. A newline in a name could also corrupt the status file and crash the popup service. Names are now cleaned as they come in from every sensor, and [a test](tests/test_secstatus.py) renames a real process to check it.
- **Command lines.** Passwords, tokens, `Authorization` headers and credentials in URLs are redacted before anything is written. The event log is readable by root only.
- **The service** runs with `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp` and `NoNewPrivileges`.

## What it won't catch

- **It trusts names, not files.** Malware that calls itself `firefox` looks like Firefox. Checking the program's path and hash is the next step.
- Anything already running during the learning period is trusted.
- The eBPF probe covers TCP only. UDP is seen only by the 5-second poll.
- Root can switch it off. It's an alarm for one desktop, not an EDR.

## Tests

```bash
python -m pytest -q
```

They need no root, systemd or eBPF.

IP geolocation by [DB-IP.com](https://db-ip.com), CC BY 4.0. MIT license.
