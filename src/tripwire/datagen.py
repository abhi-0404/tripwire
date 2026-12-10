"""Synthetic bank event stream with planted account-takeover (ATO) attacks.

Usage: uv run python -m tripwire.datagen --seed 7 --out data/

Writes events.jsonl (chronological) and ground_truth.json. Output is a pure
function of the seed: one random.Random(seed), no wall-clock time, no sets
iterated in generation code.

Agents must only ever see `public_view(event)`, which strips the ground-truth
fields attack_id and attack_step.
"""

from __future__ import annotations

import argparse
import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from . import geo

BASE_TS = datetime(2026, 11, 1, tzinfo=timezone.utc)
DAYS = 14
N_USERS = 300
MINUTE = 60
HOUR = 3600
DAY = 86400
END_T = DAYS * DAY - 1

GROUND_TRUTH_FIELDS = ("attack_id", "attack_step")

Loc = tuple[str, str, str, str]  # (ip, asn, country, city)

BILLERS = [
    "BILL-ELEC", "BILL-TELCO", "BILL-WATER", "BILL-RENT-AGENCY",
    "BILL-INSURE", "BILL-STREAM", "BILL-GAS", "BILL-SCHOOL",
]


def public_view(event: dict[str, Any]) -> dict[str, Any]:
    """Return the event without ground-truth fields (what agents may see)."""
    return {k: v for k, v in event.items() if k not in GROUND_TRUTH_FIELDS}


def fmt_ts(seconds: int) -> str:
    return (BASE_TS + timedelta(seconds=int(seconds))).strftime("%Y-%m-%dT%H:%M:%SZ")


def read_events(path: str | Path) -> list[dict[str, Any]]:
    with open(path, encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


# --------------------------------------------------------------------------
# Campaign infrastructure
# --------------------------------------------------------------------------

class Infra:
    def __init__(self, name: str, net24: str, asn: str, fp_prefix: str,
                 mules: list[str], octet_pool: list[int]) -> None:
        self.name = name
        self.net24 = net24
        self.asn = asn
        self.fp_prefix = fp_prefix
        self.mules = mules
        self.octet_pool = octet_pool


C1 = Infra("C1", "203.0.113", "AS9009", "fp-a3f",
           ["ACCT-5830217", "ACCT-5830284"], [11, 23, 37, 48, 52, 66, 79, 91])
C2 = Infra("C2", "198.51.100", "AS14061", "fp-7d2",
           ["ACCT-9917403"], [14, 27, 88, 143, 201])
# A customer device fingerprint is never in an attacker device-farm family.
ATTACKER_FP_FAMILIES = (C1.fp_prefix, C2.fp_prefix)
RING_FP = "fp-7c2a91e4"
RING_PAYEE = "ACCT-4471902"


# --------------------------------------------------------------------------
# Stream builder
# --------------------------------------------------------------------------

# Shared by benign and attack support events so the text never reveals the label.
SUPPORT_DETAILS = {
    "password_reset_request": ["self-service reset", "reset via app", "agent-assisted reset"],
    "sim_swap_request": ["sim swap requested", "replacement SIM requested",
                         "number moved to new SIM"],
    "email_change_request": ["email change requested", "email updated via app",
                             "email change via agent"],
}


class Stream:
    def __init__(self, rng: random.Random, seed: int = 0) -> None:
        self.rng = rng
        # Separate stream so the details wording never perturbs the main RNG.
        self.detail_rng = random.Random(f"{seed}:details")
        self.rows: list[tuple[int, int, dict[str, Any]]] = []

    def emit(self, t: float, user_id: str, channel: str, etype: str, loc: Loc,
             device_fp: str, amount: float | None = None, payee: str | None = None,
             details: str = "", attack_id: str | None = None,
             attack_step: int | None = None) -> dict[str, Any]:
        t = max(0, min(END_T, int(t)))
        ip, asn, country, city = loc
        ev: dict[str, Any] = {
            "event_id": None,
            "ts": fmt_ts(t),
            "user_id": user_id,
            "channel": channel,
            "type": etype,
            "ip": ip,
            "asn": asn,
            "country": country,
            "city": city,
            "device_fp": device_fp,
            "amount": amount,
            "payee": payee,
            "details": details,
            "attack_id": attack_id,
            "attack_step": attack_step,
        }
        self.rows.append((t, len(self.rows), ev))
        return ev

    def support_details(self, etype: str) -> str:
        return self.detail_rng.choice(SUPPORT_DETAILS[etype])

    def finalize(self) -> list[dict[str, Any]]:
        self.rows.sort(key=lambda r: (r[0], r[1]))
        events = []
        for i, (_, _, ev) in enumerate(self.rows, start=1):
            ev["event_id"] = f"E{i:05d}"
            events.append(ev)
        return events


class User:
    def __init__(self) -> None:
        self.uid = ""
        self.vpn = False
        self.city = ""
        self.country = ""
        self.isps: list[tuple[str, str]] = []
        self.home: Loc = ("", "", "", "")
        self.mobile: Loc = ("", "", "", "")
        self.devices: list[str] = []
        self.payees: list[str] = []
        self.scale = 100.0
        self.new_phones: list[tuple[int, str]] = []
        self.trip: tuple[int, int, str] | None = None  # (start, end, dest city)
        self.no_login: list[tuple[int, int]] = []
        self.logins: list[tuple[int, str, Loc]] = []  # benign successful logins


def rand_fp(rng: random.Random) -> str:
    """Customer fingerprint: fp- plus 8 hex, never in an attacker family."""
    while True:
        fp = f"fp-{rng.getrandbits(32):08x}"
        if not fp.startswith(ATTACKER_FP_FAMILIES):
            return fp


def attacker_fp(rng: random.Random, infra: Infra) -> str:
    """Same shape as a customer fingerprint: fp- plus 3 hex family plus 5 hex."""
    return infra.fp_prefix + f"{rng.getrandbits(20):05x}"


def rand_ip(rng: random.Random, prefix: str) -> str:
    have = prefix.count(".") + 1
    parts = [prefix]
    for i in range(4 - have):
        parts.append(str(rng.randint(1, 254) if i == 4 - have - 1 else rng.randint(0, 255)))
    return ".".join(parts)


def isp_loc(rng: random.Random, isp: tuple[str, str], country: str, city: str) -> Loc:
    return (rand_ip(rng, isp[1]), isp[0], country, city)


# Extra residential ISPs for destinations that only attackers used before.
EXTRA_ISPS: dict[str, list[tuple[str, str]]] = {
    "RU": [("AS8359", "95.24")], "UA": [("AS15895", "46.211")],
    "BR": [("AS18881", "187.15")], "ID": [("AS7713", "36.68")],
    "NL": [("AS1136", "82.94")], "TR": [("AS9121", "88.230")],
    "NG": [("AS29465", "105.112")], "RO": [("AS8708", "86.120")],
    "VN": [("AS45899", "14.162")],
}
ALL_ISPS = {**geo.ISPS, **EXTRA_ISPS}
# Cities that real customers travel to even though attackers also use them.
EXOTIC_TRIP_CITIES = list(geo.ATTACK_CITIES)

# Corporate VPN / cloud desktop exits: (ASN, two-octet prefix). Benign customers
# use these too, so "hosting ASN" alone is never a label.
VPN_EXITS = [("AS9009", "193.32"), ("AS14061", "159.89"), ("AS16276", "51.68"),
             ("AS20473", "45.76"), ("AS24940", "95.216"), ("AS60068", "89.187"),
             ("AS9009", "193.32"), ("AS14061", "159.89")]


def assign_vpn(users: list[User], rng: random.Random) -> None:
    for u, exit_ in zip(users, VPN_EXITS):
        u.vpn = True
        u.home = isp_loc(rng, exit_, u.country, u.city)
        u.mobile = isp_loc(rng, exit_, u.country, u.city)


def make_users(rng: random.Random) -> list[User]:
    users = []
    for i in range(1, N_USERS + 1):
        u = User()
        u.uid = f"U{i:04d}"
        u.city = rng.choice(geo.HOME_CITIES)
        u.country = geo.CITIES[u.city].country
        u.isps = geo.ISPS[u.country]
        u.home = isp_loc(rng, rng.choice(u.isps), u.country, u.city)
        u.mobile = isp_loc(rng, rng.choice(u.isps), u.country, u.city)
        u.devices = [rand_fp(rng)]
        if rng.random() < 0.4:
            u.devices.append(rand_fp(rng))
        u.payees = [f"ACCT-{rng.randrange(10**7):07d}" for _ in range(rng.randint(1, 2))]
        u.payees += rng.sample(BILLERS, rng.randint(0, 2))
        u.scale = rng.uniform(30, 350)
        users.append(u)
    return users


def devices_at(u: User, t: int) -> list[str]:
    devs = list(u.devices)
    for pt, fp in u.new_phones:
        if t >= pt:
            devs[0] = fp
    return devs


def in_blackout(u: User, t: int) -> bool:
    return any(a <= t <= b for a, b in u.no_login)


def dyn_loc(rng: random.Random, u: User) -> Loc:
    loc = isp_loc(rng, rng.choice(u.isps), u.country, u.city)
    return u.home if u.vpn else loc


def transfer_amount(rng: random.Random, u: User, big: bool = False) -> float:
    if big:
        return round(rng.uniform(900, 2200), 2)
    amt = u.scale * rng.lognormvariate(0, 0.6)
    return round(min(max(amt, 8.0), 2500.0), 2)


# --------------------------------------------------------------------------
# Benign behaviour
# --------------------------------------------------------------------------

def plan_specials(rng: random.Random, users: list[User]) -> dict[str, list[User]]:
    pool = list(users)
    rng.shuffle(pool)
    sp: dict[str, list[User]] = {}
    sp["victims"] = pool[0:8]
    sp["ring"] = pool[8:14]
    rest = pool[14:]
    sp["travelers"] = rest[0:20]
    sp["travel_bait"] = rest[0:6]
    sp["new_phone"] = rest[20:35]
    sp["reset_plain"] = rest[35:44]
    sp["new_payee"] = rest[44:66]
    sp["typo_burst"] = rest[66:72]
    sp["big"] = rest[72:82]
    sp["vpn"] = rest[82:90]
    sp["exotic"] = rest[90:99]
    return sp


def gen_benign_extras(S: Stream, users: list[User], sp: dict[str, list[User]],
                      rng: random.Random) -> dict[str, list[dict[str, Any]]]:
    """Benign events that look like attack steps (own RNG, so other data is unchanged).

    Legit SIM swaps and email changes, tiny payments and large round-number
    transfers, so no event type, wording or amount pattern is attack-only.
    """
    used = {u.uid for k in ("victims", "ring", "travelers", "new_phone", "vpn", "exotic")
            for u in sp[k]}
    normal = [u for u in users if u.uid not in used]

    # Identity changes right after a legit new phone (4) and standalone (4).
    for k, u in enumerate(sp["new_phone"][3:7]):
        pt, fp = u.new_phones[0]
        etype = "sim_swap_request" if k % 2 == 0 else "email_change_request"
        S.emit(pt + rng.randint(600, 7200), u.uid, "support", etype, u.home, fp,
               details=S.support_details(etype))
    for k, u in enumerate(rng.sample(normal, 4)):
        at, fp, loc = rng.choice(u.logins)
        etype = "sim_swap_request" if k < 2 else "email_change_request"
        S.emit(at + rng.randint(60, 600), u.uid, "support", etype, loc, fp,
               details=S.support_details(etype))

    # Tiny payments to existing payees.
    for u in rng.sample(normal, 10):
        at, fp, loc = rng.choice(u.logins)
        S.emit(at + rng.randint(20, 600), u.uid, "txn", "transfer", loc, fp,
               amount=round(rng.uniform(1, 5), 2), payee=rng.choice(u.payees),
               details="transfer")

    # Large transfers (property, tuition, vehicle), many with round amounts.
    big_pool = list(sp["big"]) + rng.sample(normal, 4)
    for k, u in enumerate(rng.sample(big_pool, 10)):
        at, fp, loc = rng.choice(u.logins)
        amt = (float(rng.randrange(25, 96) * 100) if k < 6
               else round(rng.uniform(2500, 9500), 2))
        S.emit(at + rng.randint(20, 600), u.uid, "txn", "transfer", loc, fp,
               amount=amt, payee=rng.choice(u.payees), details="transfer")

    # Hard negatives: legit new phone, then SIM swap or email change within a day,
    # then a new payee and a moderate transfer to it within two days.
    hard: dict[str, list[dict[str, Any]]] = {}
    pool = [u for u in normal if len(u.devices) == 1]
    for k, u in enumerate(rng.sample(pool, 3)):
        etype = "email_change_request" if k == 1 else "sim_swap_request"
        fp = rand_fp(rng)
        t = rng.randrange(2 * DAY, 9 * DAY)
        evs = [
            S.emit(t, u.uid, "login", "login_success", u.home, fp, details="password ok"),
            S.emit(t + 4, u.uid, "device", "new_device", u.home, fp,
                   details="new device registered"),
        ]
        t += rng.randint(HOUR, 20 * HOUR)
        evs.append(S.emit(t, u.uid, "support", etype, u.home, fp,
                          details=S.support_details(etype)))
        t += rng.randint(HOUR, 12 * HOUR)
        payee = f"ACCT-{rng.randrange(10**7):07d}"
        evs.append(S.emit(t, u.uid, "txn", "payee_added", u.home, fp, payee=payee,
                          details="payee added"))
        t += rng.randint(10 * MINUTE, 30 * HOUR)
        evs.append(S.emit(t, u.uid, "txn", "transfer", u.home, fp,
                          amount=round(rng.uniform(100, 900), 2), payee=payee,
                          details="transfer"))
        hard[u.uid] = evs
    return hard


def gen_benign(S: Stream, users: list[User], sp: dict[str, list[User]]) -> None:
    rng = S.rng
    travel_bait_ids = {u.uid for u in sp["travel_bait"]}
    reset_after_phone = {u.uid for u in sp["new_phone"][:3]}
    typo_ids = {u.uid for u in sp["typo_burst"]}
    big_ids = {u.uid for u in sp["big"]}
    payee_users = sp["new_payee"]
    large_payee_ids = {u.uid for u in payee_users[:3]}
    new_payee_ids = {u.uid for u in payee_users}
    reset_plain_ids = {u.uid for u in sp["reset_plain"]}
    exotic_ids = {u.uid for u in sp["exotic"]}

    # Plan trips and new phones first so logins can respect them.
    for u in sp["travelers"]:
        t0 = rng.randrange(2 * DAY, 10 * DAY)
        t1 = t0 + rng.randint(2, 4) * DAY
        domestic = rng.random() < 0.35
        cands = [c for c in geo.TRAVEL_CITIES if c != u.city
                 and (geo.CITIES[c].country == u.country) == domestic]
        if not cands:
            cands = [c for c in geo.TRAVEL_CITIES if c != u.city]
        dest = rng.choice(cands)
        dist = geo.distance_km(u.city, dest) or 0.0
        need = int(dist / 600.0 * HOUR) + HOUR
        u.trip = (t0, t1, dest)
        u.no_login.append((t0 - need, t1 + need))
        if u.uid in travel_bait_ids:
            u.new_phones.append((t0 + rng.randrange(0, 2 * HOUR), rand_fp(rng)))
    for k, u in enumerate(sp["exotic"]):
        t0 = rng.randrange(2 * DAY, 10 * DAY)
        t1 = t0 + rng.randint(2, 4) * DAY
        dest = EXOTIC_TRIP_CITIES[k % len(EXOTIC_TRIP_CITIES)]
        dist = geo.distance_km(u.city, dest) or 0.0
        need = int(dist / 600.0 * HOUR) + HOUR
        u.trip = (t0, t1, dest)
        u.no_login.append((t0 - need, t1 + need))
    for u in sp["new_phone"]:
        u.new_phones.append((rng.randrange(2 * DAY, 12 * DAY), rand_fp(rng)))
        u.no_login.append((u.new_phones[-1][0] - 1800, u.new_phones[-1][0] + 1800))

    for u in users:
        is_victim = u in sp["victims"]
        uid = u.uid
        # Baseline login on day 0 so every user has a known device.
        t = rng.randrange(0, 22 * HOUR)
        S.emit(t, uid, "login", "login_success", u.home, u.devices[0], details="password ok")
        u.logins.append((t, u.devices[0], u.home))

        # Regular logins.
        n = rng.randint(2, 4)
        times = sorted(rng.randrange(HOUR, END_T - HOUR) for _ in range(n))
        burst_done = False
        for t in times:
            if in_blackout(u, t):
                continue
            devs = devices_at(u, t)
            fp = devs[0] if len(devs) == 1 or rng.random() < 0.7 else devs[1]
            r = rng.random()
            loc = u.home if r < 0.65 else u.mobile if r < 0.88 else dyn_loc(rng, u)
            if uid in typo_ids and not burst_done:
                burst_done = True
                for k in range(3):
                    S.emit(t - 120 + k * rng.randint(20, 40), uid, "login", "login_failed",
                           loc, fp, details="wrong password")
            elif rng.random() < 0.07 and not is_victim:
                for k in range(rng.randint(1, 2)):
                    S.emit(t - 90 + k * 30, uid, "login", "login_failed", loc, fp,
                           details="wrong password")
            S.emit(t, uid, "login", "login_success", loc, fp, details="password ok")
            u.logins.append((t, fp, loc))
            if rng.random() < 0.1:
                S.emit(t + 2, uid, "device", "device_seen", loc, fp, details="known device")

        # Trip logins (travel city, travel ISP).
        if u.trip:
            t0, t1, dest = u.trip
            ccountry = geo.CITIES[dest].country
            isp = rng.choice(ALL_ISPS[ccountry])
            tloc = isp_loc(rng, isp, ccountry, dest)
            trip_times = [t0 + rng.randrange(0, 2 * HOUR)]
            for _ in range(rng.randint(1, 2)):
                trip_times.append(rng.randrange(t0 + 4 * HOUR, t1 - HOUR))
            for k, t in enumerate(sorted(trip_times)):
                devs = devices_at(u, t)
                S.emit(t, uid, "login", "login_success", tloc, devs[0],
                       details="password ok")
                u.logins.append((t, devs[0], tloc))
                if k == 0 and uid in travel_bait_ids:
                    S.emit(t + 4, uid, "device", "new_device", tloc, devs[0],
                           details="new device registered")
            if uid in exotic_ids:
                # Small payments from abroad on the usual device.
                for _ in range(rng.randint(1, 2)):
                    at = rng.choice(trip_times)
                    S.emit(at + rng.randint(30, 600), uid, "txn", "transfer", tloc,
                           devices_at(u, at)[0], amount=round(rng.uniform(10, 80), 2),
                           payee=rng.choice(u.payees), details="transfer")

        # Legit new phone.
        for pt, fp in u.new_phones:
            if uid in travel_bait_ids:
                continue
            S.emit(pt, uid, "login", "login_success", u.home, fp, details="password ok")
            S.emit(pt + 4, uid, "device", "new_device", u.home, fp,
                   details="new device registered")
            u.logins.append((pt, fp, u.home))
            if uid in reset_after_phone:
                rt = pt + rng.randint(300, 1500)
                S.emit(rt - 60, uid, "login", "login_failed", u.home, fp, details="wrong password")
                S.emit(rt, uid, "support", "password_reset_request", u.home, fp,
                       details=S.support_details("password_reset_request"))
                S.emit(rt + rng.randint(300, 900), uid, "login", "login_success", u.home, fp,
                       details="password ok")

        # Legit password reset on a home device, then normal activity.
        if uid in reset_plain_ids:
            rt = rng.randrange(DAY, 13 * DAY)
            devs = devices_at(u, rt)
            for k in range(rng.randint(1, 2)):
                S.emit(rt - 60 + 20 * k, uid, "login", "login_failed", u.home, devs[0],
                       details="wrong password")
            S.emit(rt + rng.randint(30, 200), uid, "support", "password_reset_request",
                   u.home, devs[0], details=S.support_details("password_reset_request"))
            lt = rt + rng.randint(300, 900)
            S.emit(lt, uid, "login", "login_success", u.home, devs[0], details="password ok")
            u.logins.append((lt, devs[0], u.home))
            if rng.random() < 0.5:
                S.emit(lt + rng.randint(3600, 3 * HOUR), uid, "txn", "transfer", u.home,
                       devs[0], amount=transfer_amount(rng, u), payee=rng.choice(u.payees),
                       details="transfer")

        # Normal transfers to existing payees, anchored on a login.
        n_tr = rng.choices([0, 1, 2, 3], [0.3, 0.35, 0.25, 0.1])[0]
        if uid in big_ids:
            n_tr += 2
        for _ in range(n_tr):
            at, fp, loc = rng.choice(u.logins)
            big = uid in big_ids and rng.random() < 0.5
            S.emit(at + rng.randint(20, 600), uid, "txn", "transfer", loc, fp,
                   amount=transfer_amount(rng, u, big), payee=rng.choice(u.payees),
                   details="transfer")

        # Legit new payee, then a normal transfer to it.
        if uid in new_payee_ids:
            at, fp, loc = rng.choice(u.logins[1:] or u.logins)
            payee = f"ACCT-{rng.randrange(10**7):07d}"
            pt = at + rng.randint(30, 300)
            S.emit(pt, uid, "txn", "payee_added", loc, fp, payee=payee,
                   details="payee added")
            amt = (round(rng.uniform(1100, 1800), 2) if uid in large_payee_ids
                   else transfer_amount(rng, u))
            S.emit(pt + rng.randint(60, 480), uid, "txn", "transfer", loc, fp,
                   amount=amt, payee=payee, details="transfer")


# --------------------------------------------------------------------------
# Attacks
# --------------------------------------------------------------------------

SPEEDS = {
    "fast": [(3, 8), (5, 10), (5, 10), (5, 15)],  # minutes
    "mid": [(3, 20), (20, 180), (30, 360), (60, 720)],
    "slow": [(5, 30), (60, 360), (120, 720), (360, 1200)],
}


def cashout_amount(rng: random.Random, aid: str) -> float:
    """Alternate round and non-round cash-outs (even attack numbers are non-round)."""
    base = rng.randrange(29, 96) * 100
    if int(aid[1:]) % 2 == 1:
        return float(base)
    if rng.random() < 0.5:
        return float(base - rng.randrange(1, 40) * 10)
    return round(base - rng.uniform(1, 399), 2)


def attacker_loc(rng: random.Random, infra: Infra, city: str, octet: int) -> Loc:
    return (f"{infra.net24}.{octet}", infra.asn, geo.CITIES[city].country, city)


def gen_attack(S: Stream, users: list[User], victim: User, infra: Infra, aid: str,
               wave: int, t_start: int, spare: list[User]) -> dict[str, Any]:
    rng = S.rng
    uid = victim.uid
    fp = attacker_fp(rng, infra)
    city = rng.choice(geo.ATTACK_CITIES)
    octets = rng.sample(infra.octet_pool, 2)
    loc1 = attacker_loc(rng, infra, city, octets[0])
    loc2 = attacker_loc(rng, infra, city, octets[1])
    speed = rng.choice(sorted(SPEEDS))
    gaps = [rng.randint(a * MINUTE, b * MINUTE) for a, b in SPEEDS[speed]]
    # Wave 1 alternates mules so both are in use before wave 2 reuses them.
    mule = infra.mules[(int(aid[1:]) - 1) % len(infra.mules)]

    def ev(t, channel, etype, loc, step, **kw):
        return S.emit(t, uid, channel, etype, loc, fp, attack_id=aid,
                      attack_step=step, **kw)

    victim_events: list[dict[str, Any]] = []
    stuffing: list[dict[str, Any]] = []

    # Step 1: credential stuffing burst from a hosting-ASN IP.
    n_fail = rng.randint(5, 7)
    t = t_start
    for _ in range(n_fail):
        t += rng.randint(15, 45)
        victim_events.append(ev(t, "login", "login_failed", loc1, 1, details="wrong password"))
    others = rng.sample(spare, rng.randint(3, 4))
    for o in others:
        st = t_start + rng.randint(10, max(60, t - t_start))
        stuffing.append(S.emit(st, o.uid, "login", "login_failed", loc1, fp,
                               details="wrong password"))
    t_last_fail = t

    # Step 2: successful login from the new device, new country.
    t = t_last_fail + gaps[0]
    victim_events.append(ev(t, "login", "login_success", loc2, 2, details="password ok"))
    victim_events.append(ev(t + 4, "device", "new_device", loc2, 2,
                            details="new device registered"))

    # Step 3: identity change through the support channel.
    t += gaps[1]
    stype = rng.choice(["password_reset_request", "sim_swap_request", "email_change_request"])
    victim_events.append(ev(t, "support", stype, loc2, 3, details=S.support_details(stype)))

    # Step 4: payee added, then small test transfers to the mule.
    t += gaps[2]
    victim_events.append(ev(t, "txn", "payee_added", loc2, 4, payee=mule,
                            details="payee added"))
    for _ in range(rng.randint(1, 2)):
        t += rng.randint(2 * MINUTE, 20 * MINUTE)
        victim_events.append(ev(t, "txn", "transfer", loc2, 4,
                                amount=round(rng.uniform(1, 5), 2), payee=mule,
                                details="transfer"))

    # Step 5: cash-out.
    t += gaps[3]
    takeover = ev(t, "txn", "transfer", loc2, 5,
                  amount=cashout_amount(rng, aid), payee=mule,
                  details="transfer")
    victim_events.append(takeover)
    return {
        "attack_id": aid, "campaign": infra.name, "wave": wave, "user_id": uid,
        "events": victim_events, "stuffing": stuffing, "takeover": takeover,
        "infra": {"ips": sorted({loc1[0], loc2[0]}), "asn": infra.asn, "device_fp": fp,
                  "fp_family": infra.fp_prefix, "payee": mule},
    }


def gen_stealth_attack(S: Stream, victim: User, infra: Infra, aid: str, wave: int,
                       t_start: int, seed: int, foreign: bool = False) -> dict[str, Any]:
    """Quiet follow-up by the same crew: bought credentials, no stuffing burst.

    The login comes from a residential-looking ISP in or near the victim's
    country, so only the new device fingerprint family and the mule payee link
    it to the earlier wave. Uses its own seeded RNG, so wave 1 is unaffected.
    """
    rng = random.Random(f"{seed}:{aid}")
    uid = victim.uid
    fp = attacker_fp(rng, infra)

    # Plausible travel: another city in the victim's country, else a nearby one.
    home = geo.CITIES[victim.city]
    cands = [c for c, info in geo.CITIES.items()
             if c != victim.city and info.country in geo.ISPS and info.country == home.country]
    if not cands:
        cands = [c for c in geo.CITIES
                 if c != victim.city and geo.CITIES[c].country in geo.ISPS
                 and (geo.distance_km(victim.city, c) or 1e9) < 5000]
    if foreign:
        # Residential proxy in a common, non-exotic country abroad.
        cands = [c for c in ("London", "Singapore", "New York")
                 if geo.CITIES[c].country != victim.country]
    city = rng.choice(cands)
    country = geo.CITIES[city].country
    victim_asns = {victim.home[1], victim.mobile[1]}
    isps = [i for i in geo.ISPS[country] if i[0] not in victim_asns] or geo.ISPS[country]
    loc = isp_loc(rng, rng.choice(isps), country, city)

    def ev(t, channel, etype, step, **kw):
        return S.emit(t, uid, channel, etype, loc, fp, attack_id=aid,
                      attack_step=step, **kw)

    mule = rng.choice(infra.mules)
    events: list[dict[str, Any]] = []
    t = t_start
    # Step 1: a single mistyped credential at most.
    events.append(ev(t, "login", "login_failed", 1, details="wrong password"))
    # Step 2: login from a new device of the crew's fingerprint family.
    t += rng.randint(2 * MINUTE, 15 * MINUTE)
    events.append(ev(t, "login", "login_success", 2, details="password ok"))
    events.append(ev(t + 4, "device", "new_device", 2, details="new device registered"))
    # Step 3: identity change 2-12 h later.
    t += rng.randint(2 * HOUR, 12 * HOUR)
    stype = rng.choice(["password_reset_request", "sim_swap_request", "email_change_request"])
    events.append(ev(t, "support", stype, 3, details=S.support_details(stype)))
    # Step 4: mule payee plus test transfers.
    t += rng.randint(30 * MINUTE, 4 * HOUR)
    events.append(ev(t, "txn", "payee_added", 4, payee=mule, details="payee added"))
    for _ in range(rng.randint(1, 2)):
        t += rng.randint(2 * MINUTE, 20 * MINUTE)
        events.append(ev(t, "txn", "transfer", 4, amount=round(rng.uniform(1, 5), 2),
                         payee=mule, details="transfer"))
    # Step 5: cash-out.
    t += rng.randint(HOUR, 10 * HOUR)
    takeover = ev(t, "txn", "transfer", 5, amount=cashout_amount(rng, aid),
                  payee=mule, details="transfer")
    events.append(takeover)
    return {
        "attack_id": aid, "campaign": infra.name, "wave": wave, "user_id": uid,
        "events": events, "stuffing": [], "takeover": takeover,
        "infra": {"ips": [loc[0]], "asn": loc[1], "device_fp": fp,
                  "fp_family": infra.fp_prefix, "payee": mule},
    }


def gen_ring(S: Stream, ring_users: list[User]) -> dict[str, Any]:
    rng = S.rng
    ev_list: list[dict[str, Any]] = []
    for i, u in enumerate(ring_users):
        t = int((1.0 + i * 2.2) * DAY + rng.randrange(0, DAY))
        isp = rng.choice(u.isps)
        loc = isp_loc(rng, isp, u.country, u.city)

        def e(tt, channel, etype, **kw):
            ev_list.append(S.emit(tt, u.uid, channel, etype, loc, RING_FP,
                                  attack_id="R1", **kw))

        e(t, "login", "login_success", details="password ok")
        e(t + 5, "device", "new_device", details="new device registered")
        t += rng.randint(5 * MINUTE, HOUR)
        e(t, "txn", "payee_added", payee=RING_PAYEE, details="payee added")
        for _ in range(rng.randint(1, 2)):
            t += rng.randint(MINUTE, 15 * MINUTE)
            e(t, "txn", "transfer", amount=round(rng.uniform(40, 95), 2), payee=RING_PAYEE,
              details="transfer")
    return {"events": ev_list}


# --------------------------------------------------------------------------
# Top level
# --------------------------------------------------------------------------

def build(seed: int) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    rng = random.Random(seed)
    S = Stream(rng, seed)
    users = make_users(rng)
    sp = plan_specials(rng, users)
    assign_vpn(sp["vpn"], random.Random(f"{seed}:vpn"))
    gen_benign(S, users, sp)
    hard = gen_benign_extras(S, users, sp, random.Random(f"{seed}:extras"))

    victims = sp["victims"]
    victim_ids = {u.uid for u in victims} | {u.uid for u in sp["ring"]}
    spare = [u for u in users if u.uid not in victim_ids]

    # (campaign infra, wave, start in days)
    plan: list[tuple[Infra, int, float]] = []
    for i in range(4):
        plan.append((C1, 1, 1.0 + i * 1.8 + rng.uniform(0, 1.2)))
    plan.append((C1, 2, 10.0 + rng.uniform(0, 0.8)))
    plan.append((C2, 2, 10.5 + rng.uniform(0, 1.5)))
    plan.append((C1, 2, 11.0 + rng.uniform(0, 0.8)))
    plan.append((C1, 2, 11.6 + rng.uniform(0, 0.5)))

    attacks = []
    for i, (infra, wave, day) in enumerate(plan):
        aid = f"A{i + 1:02d}"
        if infra is C1 and wave == 2:
            attacks.append(gen_stealth_attack(S, victims[i], infra, aid, wave,
                                              int(day * DAY), seed, foreign=(aid == "A07")))
        else:
            attacks.append(gen_attack(S, users, victims[i], infra, aid, wave,
                                      int(day * DAY), spare))
    ring = gen_ring(S, sp["ring"])

    events = S.finalize()

    gt_attacks = []
    for a in attacks:
        steps = sorted(a["events"], key=lambda e: (e["ts"], e["event_id"]))
        gt_attacks.append({
            "attack_id": a["attack_id"],
            "campaign": a["campaign"],
            "wave": a["wave"],
            "user_id": a["user_id"],
            "steps": [{"step": e["attack_step"], "event_id": e["event_id"], "ts": e["ts"]}
                      for e in steps],
            "stuffing_event_ids": sorted(e["event_id"] for e in a["stuffing"]),
            "takeover_event_id": a["takeover"]["event_id"],
            "infra": a["infra"],
        })
    ring_events = sorted(ring["events"], key=lambda e: e["event_id"])
    gt_ring = {
        "ring_id": "R1",
        "device_fp": RING_FP,
        "payee": RING_PAYEE,
        "user_ids": [u.uid for u in sp["ring"]],
        "event_ids": [e["event_id"] for e in ring_events],
    }

    by_channel: dict[str, int] = {}
    for e in events:
        by_channel[e["channel"]] = by_channel.get(e["channel"], 0) + 1
    n_attack = sum(1 for e in events if e["attack_id"] is not None)
    summary = {
        "seed": seed,
        "total_events": len(events),
        "users": N_USERS,
        "days": DAYS,
        "events_by_channel": dict(sorted(by_channel.items())),
        "fraud_events": n_attack,
        "benign_events": len(events) - n_attack,
        "attacks": len(gt_attacks),
        "attacks_wave1": sum(1 for a in gt_attacks if a["wave"] == 1),
        "attacks_wave2": sum(1 for a in gt_attacks if a["wave"] == 2),
        "attacks_campaign_C1": sum(1 for a in gt_attacks if a["campaign"] == "C1"),
        "attacks_campaign_C2": sum(1 for a in gt_attacks if a["campaign"] == "C2"),
        "ring_accounts": len(gt_ring["user_ids"]),
    }
    benign_cases = {
        "hard_negatives": [{"user_id": uid, "event_ids": [e["event_id"] for e in evs]}
                           for uid, evs in sorted(hard.items())],
        "vpn_users": sorted(u.uid for u in sp["vpn"]),
        "exotic_travelers": sorted(u.uid for u in sp["exotic"]),
    }
    truth = {"attacks": gt_attacks, "ring": gt_ring, "benign_cases": benign_cases,
             "summary": summary}
    return events, truth


def write(seed: int, out: str | Path) -> tuple[Path, Path]:
    events, truth = build(seed)
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    ev_path = out / "events.jsonl"
    gt_path = out / "ground_truth.json"
    with open(ev_path, "w", encoding="utf-8", newline="\n") as fh:
        for e in events:
            fh.write(json.dumps(e, separators=(",", ":")) + "\n")
    with open(gt_path, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(truth, fh, indent=2)
        fh.write("\n")
    return ev_path, gt_path


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Generate the synthetic Tripwire event stream.")
    p.add_argument("--seed", type=int, default=7)
    p.add_argument("--out", default="data")
    args = p.parse_args(argv)
    ev_path, gt_path = write(args.seed, args.out)
    events = read_events(ev_path)
    print(f"wrote {len(events)} events to {ev_path} ({ev_path.stat().st_size} bytes)")
    print(f"wrote ground truth to {gt_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
