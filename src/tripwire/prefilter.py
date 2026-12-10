"""Cheap deterministic prefilter: pick the riskiest events for the LLM agents.

Pure heuristics over a rolling in-memory state. It reads only the public event
fields (it uses .get on everything, so `public_view(event)` gives identical
results) and has no knowledge of ground truth or fraud labels.

Many single attack steps score only mildly on purpose: connecting them is the
job of the shared-memory agents, not of this filter.

Usage:
    pf = Prefilter()
    picked = pf.select(events)          # list[Scored] at/above DEFAULT_THRESHOLD
    one = Prefilter().score(event)      # score one event, updating state
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Iterable

from . import geo

DEFAULT_THRESHOLD = 0.4

# Generic datacenter / VPS / proxy-heavy ASNs (a static threat-intel style list).
HOSTING_ASNS = frozenset({
    "AS9009", "AS14061", "AS16276", "AS20473", "AS24940", "AS60068",
    "AS49981", "AS202425", "AS396982", "AS212238",
})

IDENTITY_CHANGES = {
    "password_reset_request": 0.10,
    "email_change_request": 0.15,
    "sim_swap_request": 0.25,
}

MIN = 60
HOUR = 3600
BURST_WINDOW = 10 * MIN
SPRAY_WINDOW = 30 * MIN
MAX_SPEED_KMH = 900.0
POPULAR_PAYEE_USERS = 8  # payees used by this many accounts are billers, not drop accounts


@dataclass
class Scored:
    event_id: str
    score: float
    reasons: list[str]
    route: str  # "login" | "device" | "support" | "txn"


@dataclass
class _UserState:
    seen_login: bool = False
    devices: set[str] = field(default_factory=set)
    countries: set[str] = field(default_factory=set)
    cities: set[str] = field(default_factory=set)
    asns: set[str] = field(default_factory=set)
    last_login: tuple[float, str] | None = None  # (ts, city)
    fails: deque = field(default_factory=deque)  # failure timestamps
    last_new_device_ts: float | None = None
    last_identity_ts: float | None = None
    payees: dict[str, float | None] = field(default_factory=dict)  # payee -> added ts
    n_transfers: int = 0
    sum_transfers: float = 0.0


def _epoch(ts: str) -> float:
    return datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()


def _net24(ip: str | None) -> str | None:
    if not ip or ip.count(".") != 3:
        return None
    return ip.rsplit(".", 1)[0]


class Prefilter:
    def __init__(self) -> None:
        self.users: dict[str, _UserState] = {}
        self.ip_fails: dict[str, deque] = {}    # ip -> deque[(ts, user)]
        self.net_fails: dict[str, deque] = {}   # /24 -> deque[(ts, user)]
        self.fp_users: dict[str, list[str]] = {}      # fp -> accounts it logged into
        self.payee_adders: dict[str, list[str]] = {}  # payee -> accounts that added it
        self.payee_users: dict[str, list[str]] = {}   # payee -> accounts that paid it

    # ------------------------------------------------------------------ API

    def select(self, events: Iterable[dict[str, Any]],
               threshold: float | None = None) -> list[Scored]:
        thr = DEFAULT_THRESHOLD if threshold is None else threshold
        out = []
        for ev in events:
            s = self.score(ev)
            if s.score >= thr:
                out.append(s)
        return out

    def score(self, event: dict[str, Any]) -> Scored:
        channel = event.get("channel") or ""
        etype = event.get("type") or ""
        uid = event.get("user_id") or ""
        ts = _epoch(event["ts"])
        u = self.users.setdefault(uid, _UserState())
        hits: list[tuple[str, float, str]] = []  # (category, weight, text)

        if etype == "login_failed":
            self._login_failed(event, u, ts, hits)
        elif etype == "login_success":
            self._login_success(event, u, ts, hits)
        elif etype == "new_device":
            self._new_device(event, u, ts, hits)
        elif etype == "device_seen":
            self._device_seen(event, u, hits)
        elif etype in IDENTITY_CHANGES:
            self._identity_change(event, u, ts, hits)
        elif etype == "payee_added":
            self._payee_added(event, u, ts, hits)
        elif etype == "transfer":
            self._transfer(event, u, ts, hits)

        total = round(min(1.0, sum(w for _, w, _ in hits)), 3)
        hits.sort(key=lambda h: -h[1])
        route = hits[0][0] if hits else (channel if channel in
                                         ("login", "device", "support", "txn") else "login")
        return Scored(event_id=event.get("event_id", ""), score=total,
                      reasons=[h[2] for h in hits], route=route)

    # ---------------------------------------------------------------- rules

    def _hosting(self, event, hits, weight=0.15):
        asn = event.get("asn")
        if asn in HOSTING_ASNS:
            hits.append(("login", weight, f"hosting/proxy network {asn}"))

    def _recent(self, dq: deque, now: float, window: float) -> None:
        while dq and now - dq[0][0] > window:
            dq.popleft()

    def _login_failed(self, event, u, ts, hits) -> None:
        uid = event["user_id"]
        ip = event.get("ip") or ""
        net = _net24(ip)

        u.fails.append(ts)
        while u.fails and ts - u.fails[0] > BURST_WINDOW:
            u.fails.popleft()
        dq = self.ip_fails.setdefault(ip, deque())
        dq.append((ts, uid))
        self._recent(dq, ts, SPRAY_WINDOW)
        if net:
            nq = self.net_fails.setdefault(net, deque())
            nq.append((ts, uid))
            self._recent(nq, ts, SPRAY_WINDOW)

        n_ip = sum(1 for t, _ in dq if ts - t <= BURST_WINDOW)
        if n_ip >= 5:
            hits.append(("login", 0.35, f"{n_ip} failed logins from one IP in 10 min"))
        elif n_ip >= 3:
            hits.append(("login", 0.2, f"{n_ip} failed logins from one IP in 10 min"))
        if len(u.fails) >= 3:
            hits.append(("login", 0.15, f"{len(u.fails)} failed logins on this account in 10 min"))
        ip_users = len({usr for _, usr in dq})
        if ip_users >= 3:
            hits.append(("login", 0.3, f"IP failing against {ip_users} accounts in 30 min"))
        elif net:
            net_users = len({usr for _, usr in self.net_fails[net]})
            if net_users >= 4:
                hits.append(("login", 0.15, f"subnet failing against {net_users} accounts in 30 min"))
        self._hosting(event, hits, 0.15)

    def _login_success(self, event, u, ts, hits) -> None:
        uid = event["user_id"]
        fp = event.get("device_fp") or ""
        country = event.get("country") or ""
        city = event.get("city") or ""
        ip = event.get("ip") or ""

        # Device shared across accounts (tracked on successful logins only).
        users_fp = self.fp_users.setdefault(fp, [])
        if uid not in users_fp:
            users_fp.append(uid)
        if len(users_fp) >= 2 and fp:
            hits.append(("device", 0.35, f"device used on {len(users_fp)} different accounts"))

        if u.seen_login:
            new_dev = fp not in u.devices
            new_country = country not in u.countries
            if new_dev:
                hits.append(("device", 0.25, "login from a new device"))
                u.last_new_device_ts = ts
            if new_country:
                hits.append(("login", 0.25, f"login from a new country ({country})"))
            if new_dev and new_country:
                hits.append(("login", 0.05, "new device and new country together"))
            if new_dev and not new_country and city and city not in u.cities:
                hits.append(("login", 0.2, f"new device from a new city ({city})"))
            if new_dev and (event.get("asn") or "") not in u.asns:
                hits.append(("login", 0.05, f"new device on an unfamiliar network ({event.get('asn')})"))
            if u.last_login is not None:
                dt = ts - u.last_login[0]
                dist = geo.distance_km(u.last_login[1], city)
                if dist is not None and dist > 500 and dt > 0 and dist / (dt / HOUR) > MAX_SPEED_KMH:
                    hits.append(("login", 0.35,
                                 f"impossible travel: {u.last_login[1]} to {city} in {dt / HOUR:.1f}h"))
            # Success right after a failure burst on this IP or account.
            dq = self.ip_fails.get(ip)
            if dq:
                self._recent(dq, ts, SPRAY_WINDOW)
                n = len(dq)
                if n >= 3:
                    hits.append(("login", 0.25, f"success after {n} failed logins from this IP"))
            if len(u.fails) >= 3 and ts - u.fails[-1] <= SPRAY_WINDOW:
                hits.append(("login", 0.1, "success after repeated failures on this account"))
        self._hosting(event, hits, 0.15)

        u.seen_login = True
        u.devices.add(fp)
        u.countries.add(country)
        u.cities.add(city)
        u.asns.add(event.get("asn") or "")
        u.last_login = (ts, city)

    def _new_device(self, event, u, ts, hits) -> None:
        country = event.get("country") or ""
        fp = event.get("device_fp") or ""
        hits.append(("device", 0.2, "new device registered"))
        if u.countries and country not in u.countries:
            hits.append(("device", 0.15, f"new device from a new country ({country})"))
        users_fp = self.fp_users.get(fp, [])
        if len(users_fp) >= 2:
            hits.append(("device", 0.3, f"device used on {len(users_fp)} different accounts"))
        self._hosting(event, hits, 0.15)
        u.last_new_device_ts = ts if u.last_new_device_ts is None else max(u.last_new_device_ts, ts)

    def _device_seen(self, event, u, hits) -> None:
        fp = event.get("device_fp") or ""
        users_fp = self.fp_users.get(fp, [])
        if len(users_fp) >= 2:
            hits.append(("device", 0.35, f"device used on {len(users_fp)} different accounts"))

    def _identity_change(self, event, u, ts, hits) -> None:
        etype = event["type"]
        hits.append(("support", IDENTITY_CHANGES[etype], etype.replace("_", " ")))
        if u.last_new_device_ts is not None and ts - u.last_new_device_ts <= 24 * HOUR:
            mins = int((ts - u.last_new_device_ts) / MIN)
            hits.append(("support", 0.3, f"identity change {mins} min after a new-device login"))
        country = event.get("country") or ""
        if u.countries and country not in u.countries:
            hits.append(("support", 0.2, f"identity change from a new country ({country})"))
        if len(u.fails) >= 3 or (u.fails and ts - u.fails[-1] <= 24 * HOUR and len(u.fails) >= 3):
            hits.append(("login", 0.1, "recent failed-login burst on this account"))
        self._hosting(event, hits, 0.1)
        u.last_identity_ts = ts

    def _payee_added(self, event, u, ts, hits) -> None:
        uid = event["user_id"]
        payee = event.get("payee") or ""
        hits.append(("txn", 0.1, "first-time payee"))
        if u.last_new_device_ts is not None and ts - u.last_new_device_ts <= 24 * HOUR:
            hits.append(("txn", 0.3, "payee added within 24h of a new-device login"))
        if u.last_identity_ts is not None and ts - u.last_identity_ts <= 24 * HOUR:
            hits.append(("txn", 0.25, "payee added within 24h of an identity change"))
        adders = self.payee_adders.setdefault(payee, [])
        others = [a for a in adders if a != uid]
        if others and len(self.payee_users.get(payee, [])) < POPULAR_PAYEE_USERS:
            hits.append(("txn", 0.3, f"payee already added by {len(others)} other account(s)"))
        if uid not in adders:
            adders.append(uid)
        country = event.get("country") or ""
        if u.countries and country not in u.countries:
            hits.append(("txn", 0.1, f"payee added from a new country ({country})"))
        self._hosting(event, hits, 0.1)
        u.payees[payee] = ts

    def _transfer(self, event, u, ts, hits) -> None:
        uid = event["user_id"]
        payee = event.get("payee") or ""
        amount = float(event.get("amount") or 0.0)
        added = u.payees.get(payee, "unknown")

        recent_payee = isinstance(added, float) and ts - added <= 48 * HOUR
        if added == "unknown":
            hits.append(("txn", 0.1, "transfer to a payee not seen before"))
            u.payees[payee] = None
        elif recent_payee:
            hits.append(("txn", 0.15, "transfer to a recently added payee"))

        mean = (u.sum_transfers / u.n_transfers) if u.n_transfers else 150.0
        if amount <= 5.0 and (recent_payee or added == "unknown"):
            hits.append(("txn", 0.3, f"small test transfer (${amount:.2f}) to a new payee"))
        elif amount >= max(1000.0, 4 * mean):
            hits.append(("txn", 0.2, f"large transfer (${amount:,.0f}) vs typical ${mean:,.0f}"))
            if recent_payee:
                hits.append(("txn", 0.1, "large transfer to a payee added within 48h"))

        recent_ctx = max(u.last_new_device_ts or -1e18, u.last_identity_ts or -1e18)
        if ts - recent_ctx <= 48 * HOUR and (recent_payee or amount >= 1000.0):
            hits.append(("txn", 0.25, "transfer within 48h of a new-device login or identity change"))
        users_p = self.payee_users.setdefault(payee, [])
        if uid not in users_p:
            users_p.append(uid)
        n_add = len(self.payee_adders.get(payee, []))
        if n_add >= 2 and len(users_p) < POPULAR_PAYEE_USERS:
            hits.append(("txn", 0.2, f"payee linked to {n_add} accounts"))
        self._hosting(event, hits, 0.1)

        u.n_transfers += 1
        u.sum_transfers += amount
