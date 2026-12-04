"""Parse OpenSSH auth logs and detect brute force, user enumeration and suspicious logins."""
from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Iterable, Iterator

SYSLOG = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+sshd(?:\[\d+\])?:\s+(?P<msg>.*)$"
)
ISO = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.\d+)?(?:[+-]\d{2}:?\d{2}|Z)?\s+(?P<host>\S+)\s+sshd(?:\[\d+\])?:\s+(?P<msg>.*)$"
)
FAILED = re.compile(r"Failed (?:password|publickey|keyboard-interactive/pam) for (?:invalid user )?(?P<user>\S*) from (?P<ip>[0-9a-fA-F:.]+)")
ACCEPTED = re.compile(r"Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)")
INVALID = re.compile(r"Invalid user (?P<user>\S*) from (?P<ip>[0-9a-fA-F:.]+)")

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


@dataclass
class Event:
    ts: datetime
    kind: str  # failed | accepted | invalid
    user: str
    ip: str
    host: str
    method: str = ""


@dataclass
class Alert:
    rule: str
    severity: str
    ip: str
    first_seen: datetime
    last_seen: datetime
    count: int
    users: list[str] = field(default_factory=list)
    detail: str = ""

    def to_dict(self) -> dict:
        return {
            "rule": self.rule,
            "severity": self.severity,
            "ip": self.ip,
            "first_seen": self.first_seen.isoformat(),
            "last_seen": self.last_seen.isoformat(),
            "count": self.count,
            "users": self.users,
            "detail": self.detail,
        }


def parse_line(line: str, year: int) -> Event | None:
    """Turn one sshd log line into an Event, or None if it is not interesting."""
    line = line.rstrip("\n")
    m = SYSLOG.match(line)
    if m:
        ts = datetime.strptime(f"{year} {' '.join(m['ts'].split())}", "%Y %b %d %H:%M:%S")
    else:
        m = ISO.match(line)
        if not m:
            return None
        ts = datetime.strptime(m["ts"], "%Y-%m-%dT%H:%M:%S")
    msg, host = m["msg"], m["host"]
    for kind, rx in (("failed", FAILED), ("accepted", ACCEPTED), ("invalid", INVALID)):
        hit = rx.search(msg)
        if hit:
            return Event(ts, kind, hit["user"], hit["ip"], host, hit.groupdict().get("method") or "")
    return None


def parse(lines: Iterable[str], year: int | None = None) -> Iterator[Event]:
    year = year or datetime.now().year
    for line in lines:
        ev = parse_line(line, year)
        if ev:
            yield ev


def detect(
    events: Iterable[Event],
    threshold: int = 5,
    window: timedelta = timedelta(minutes=5),
    enum_users: int = 4,
) -> list[Alert]:
    """Run the detection rules over parsed events (any order) and return alerts, most severe first."""
    events = sorted(events, key=lambda e: e.ts)
    fails: dict[str, list[Event]] = defaultdict(list)
    alerts: list[Alert] = []

    for ev in events:
        if ev.kind in ("failed", "invalid"):
            fails[ev.ip].append(ev)
        elif ev.kind == "accepted":
            prior = [f for f in fails[ev.ip] if f.kind == "failed"]
            if len(prior) >= threshold:
                alerts.append(Alert(
                    "SUCCESS_AFTER_BRUTE_FORCE", "critical", ev.ip, prior[0].ts, ev.ts, len(prior) + 1,
                    sorted({f.user for f in prior} | {ev.user}),
                    f"{len(prior)} failed logins then a successful {ev.method} login as '{ev.user}'",
                ))
            if ev.user == "root":
                alerts.append(Alert(
                    "ROOT_LOGIN", "medium", ev.ip, ev.ts, ev.ts, 1, ["root"],
                    f"direct root login via {ev.method}; consider PermitRootLogin no",
                ))

    for ip, evs in fails.items():
        failed = [e for e in evs if e.kind == "failed"]
        # bursts: consecutive failures no more than `window` apart
        burst: list[Event] = []
        for e in failed + [None]:  # sentinel flushes the last burst
            if e is not None and (not burst or e.ts - burst[-1].ts <= window):
                burst.append(e)
                continue
            if len(burst) >= threshold:
                rate = len(burst) / max((burst[-1].ts - burst[0].ts).total_seconds() / 60, 1)
                alerts.append(Alert(
                    "SSH_BRUTE_FORCE", "high", ip, burst[0].ts, burst[-1].ts, len(burst),
                    sorted({b.user for b in burst}), f"{len(burst)} failed logins (~{rate:.1f}/min)",
                ))
            burst = [e] if e is not None else []
        users = sorted({e.user for e in evs if e.user})
        if len(users) >= enum_users:
            alerts.append(Alert(
                "USER_ENUMERATION", "medium", ip, evs[0].ts, evs[-1].ts, len(evs), users,
                f"{len(users)} different usernames tried",
            ))

    alerts.sort(key=lambda a: (SEVERITY_ORDER[a.severity], a.first_seen))
    return alerts


def summarize(events: list[Event]) -> dict:
    by_kind: dict[str, int] = defaultdict(int)
    ips: dict[str, int] = defaultdict(int)
    for e in events:
        by_kind[e.kind] += 1
        if e.kind != "accepted":
            ips[e.ip] += 1
    top = sorted(ips.items(), key=lambda kv: -kv[1])[:5]
    return {"events": len(events), "by_kind": dict(by_kind), "top_failing_ips": top}
