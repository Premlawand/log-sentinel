# log-sentinel

![tests](https://github.com/Premlawand/log-sentinel/actions/workflows/tests.yml/badge.svg)
![python](https://img.shields.io/badge/python-3.10%2B-blue)
![deps](https://img.shields.io/badge/dependencies-none-brightgreen)
![license](https://img.shields.io/badge/license-MIT-green)

Detect **SSH brute force**, **username enumeration** and **logins that follow a brute-force burst** in Linux auth logs (`/var/log/auth.log`, `/var/log/secure`, or `journalctl -u ssh` output).

Built as a first-pass triage tool for a SOC L1 analyst: point it at a log, get a ranked list of what deserves a ticket.

## Detections

| Rule | Severity | Fires when |
| --- | --- | --- |
| `SUCCESS_AFTER_BRUTE_FORCE` | critical | an IP that produced ≥ *threshold* failures later logs in successfully |
| `SSH_BRUTE_FORCE` | high | ≥ *threshold* failed logins from one IP, each ≤ *window* minutes apart |
| `USER_ENUMERATION` | medium | one IP tries ≥ *enum-users* different usernames |
| `ROOT_LOGIN` | medium | a successful direct login as `root` |

Maps to MITRE ATT&CK **T1110 Brute Force** (T1110.001 Password Guessing) and **T1078 Valid Accounts**.

## Install

No third-party dependencies, Python 3.10+.

```bash
git clone https://github.com/Premlawand/log-sentinel.git
cd log-sentinel
pip install .            # optional: adds the `log-sentinel` command
```

## Usage

```bash
log-sentinel /var/log/auth.log
python -m log_sentinel samples/auth.log -y 2026          # without installing
journalctl -u ssh --no-pager | log-sentinel -f json      # from stdin
log-sentinel auth.log -t 10 -w 2 -f csv > alerts.csv     # stricter burst, CSV for a spreadsheet
```

```
$ python -m log_sentinel samples/auth.log -y 2026
Parsed 38 sshd events: {'accepted': 4, 'invalid': 6, 'failed': 28}
[CRITICAL] SUCCESS_AFTER_BRUTE_FORCE  203.0.113.77     2026-12-03 10:02:04  18 failed logins then a successful password login as 'deploy'
[HIGH] SSH_BRUTE_FORCE            203.0.113.77     2026-12-03 10:02:04  18 failed logins (~15.4/min)
[HIGH] SSH_BRUTE_FORCE            192.0.2.140      2026-12-03 13:30:03  9 failed logins (~9.0/min)
[MEDIUM] USER_ENUMERATION           198.51.100.23    2026-12-03 09:20:00  6 different usernames tried
[MEDIUM] ROOT_LOGIN                 10.10.20.31      2026-12-03 16:05:00  direct root login via password; consider PermitRootLogin no
```

| Option | Default | Meaning |
| --- | --- | --- |
| `-t, --threshold` | 5 | failures that make a brute-force burst |
| `-w, --window` | 5 | max minutes between failures in one burst |
| `-u, --enum-users` | 4 | distinct usernames that flag enumeration |
| `-y, --year` | current | year for syslog lines (they carry none) |
| `-f, --format` | table | `table`, `json` or `csv` |

**Exit code** is `2` when a critical/high alert fires, so it drops straight into cron or a CI job.

## How it works

1. Each line is matched against syslog (`Dec  3 10:00:01`) and ISO-8601 timestamp formats, then against `Failed …`, `Accepted …` and `Invalid user …` messages.
2. Failures per source IP are grouped into **bursts**: a new burst starts when the gap exceeds the window.
3. A successful login is checked against the failures that IP produced before it.

## Responding to a `SUCCESS_AFTER_BRUTE_FORCE`

1. Treat the account as compromised: lock it and kill its sessions (`pkill -u <user>`).
2. Block the source IP at the firewall; check other hosts for the same IP.
3. Review what the session did: `last`, `~/.bash_history`, new keys in `~/.ssh/authorized_keys`, cron jobs.
4. Harden: key-only auth (`PasswordAuthentication no`), `PermitRootLogin no`, fail2ban or rate limiting.

## Tests

```bash
python -m unittest discover -s tests -v
```

## License

MIT © Prem Lawand
