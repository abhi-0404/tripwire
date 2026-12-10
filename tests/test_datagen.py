"""Tests for the synthetic event generator."""

from __future__ import annotations

from pathlib import Path

import pytest

from tripwire import datagen

SEED = 7


@pytest.fixture(scope="module")
def stream():
    events, truth = datagen.build(SEED)
    return events, truth, {e["event_id"]: e for e in events}


def test_determinism_same_seed_identical_bytes(tmp_path: Path):
    a = tmp_path / "a"
    b = tmp_path / "b"
    datagen.write(SEED, a)
    datagen.write(SEED, b)
    for name in ("events.jsonl", "ground_truth.json"):
        assert (a / name).read_bytes() == (b / name).read_bytes()


def test_different_seed_differs():
    e1, _ = datagen.build(1)
    e2, _ = datagen.build(2)
    assert e1 != e2


def test_cli_writes_files(tmp_path: Path):
    assert datagen.main(["--seed", str(SEED), "--out", str(tmp_path)]) == 0
    assert (tmp_path / "events.jsonl").stat().st_size < 1_000_000
    assert (tmp_path / "ground_truth.json").exists()


def test_event_count_and_users(stream):
    events, _, _ = stream
    assert 1800 <= len(events) <= 2200
    users = {e["user_id"] for e in events}
    assert len(users) == 300
    assert users == {f"U{i:04d}" for i in range(1, 301)}


def test_event_schema(stream):
    events, _, _ = stream
    fields = {"event_id", "ts", "user_id", "channel", "type", "ip", "asn", "country",
              "city", "device_fp", "amount", "payee", "details", "attack_id", "attack_step"}
    for e in events:
        assert set(e) == fields
        assert e["channel"] in {"login", "device", "support", "txn"}
        assert e["ts"].endswith("Z")
    assert len({e["event_id"] for e in events}) == len(events)
    assert events[0]["event_id"] == "E00001"


def test_chronological_and_span(stream):
    events, _, _ = stream
    ts = [e["ts"] for e in events]
    assert ts == sorted(ts)
    assert ts[0] >= "2026-11-01T00:00:00Z"
    assert ts[-1] < "2026-11-15T00:00:00Z"
    ids = [e["event_id"] for e in events]
    assert ids == sorted(ids)


def test_attack_steps_complete_and_ordered(stream):
    events, truth, by_id = stream
    assert len(truth["attacks"]) == 8
    for a in truth["attacks"]:
        steps = a["steps"]
        assert {s["step"] for s in steps} == {1, 2, 3, 4, 5}
        nums = [s["step"] for s in steps]
        assert nums == sorted(nums)
        tss = [s["ts"] for s in steps]
        assert tss == sorted(tss)
        for s in steps:
            ev = by_id[s["event_id"]]
            assert ev["attack_id"] == a["attack_id"]
            assert ev["attack_step"] == s["step"]
            assert ev["user_id"] == a["user_id"]
        assert steps[-1]["event_id"] == a["takeover_event_id"]
        assert steps[-1]["step"] == 5
        assert by_id[a["takeover_event_id"]]["type"] == "transfer"


def test_attack_waves_and_campaigns(stream):
    _, truth, _ = stream
    atk = truth["attacks"]
    assert sum(1 for a in atk if a["wave"] == 1 and a["campaign"] == "C1") == 4
    assert sum(1 for a in atk if a["wave"] == 2 and a["campaign"] == "C1") == 3
    assert sum(1 for a in atk if a["wave"] == 2 and a["campaign"] == "C2") == 1
    assert len({a["user_id"] for a in atk}) == 8


def _infra(attack, by_id):
    evs = [by_id[s["event_id"]] for s in attack["steps"]]
    login = next(e for e in evs if e["attack_step"] == 2 and e["type"] == "login_success")
    payee = next(e for e in evs if e["type"] == "payee_added")
    return {
        "net24": login["ip"].rsplit(".", 1)[0],
        "asn": login["asn"],
        "fp_prefix": login["device_fp"][:6],
        "payee": payee["payee"],
        "n_failed": sum(1 for e in evs if e["type"] == "login_failed"),
    }


HOSTING = {"AS9009", "AS14061", "AS16276", "AS20473", "AS24940", "AS60068",
           "AS49981", "AS202425", "AS396982", "AS212238"}


def _split(truth, by_id):
    w1 = [_infra(a, by_id) for a in truth["attacks"] if a["wave"] == 1]
    w2 = [_infra(a, by_id) for a in truth["attacks"] if a["wave"] == 2 and a["campaign"] == "C1"]
    return w1, w2


def test_wave1_is_loud(stream):
    _, truth, by_id = stream
    w1, _ = _split(truth, by_id)
    assert len({i["net24"] for i in w1}) == 1  # one /24 in wave 1
    assert {i["asn"] for i in w1} == {"AS9009"}
    assert all(i["n_failed"] >= 5 for i in w1)


def test_wave2_c1_is_stealthy(stream):
    _, truth, by_id = stream
    w1, w2 = _split(truth, by_id)
    assert len(w2) == 3
    assert len({i["net24"] for i in w2}) == 3  # different network per attack
    for i in w2:
        assert i["n_failed"] <= 1
        assert i["asn"] not in HOSTING
        assert i["net24"] not in {x["net24"] for x in w1}


def test_wave2_c1_shares_fp_family_and_mule_with_wave1(stream):
    _, truth, by_id = stream
    w1, w2 = _split(truth, by_id)
    for i in w2:
        assert i["fp_prefix"] == w1[0]["fp_prefix"] == "fp-a3f"
        assert i["payee"] in {x["payee"] for x in w1}
    fps = [by_id[s["event_id"]]["device_fp"] for a in truth["attacks"] for s in a["steps"]
           if s["step"] == 2 and a["campaign"] == "C1"
           and by_id[s["event_id"]]["type"] == "login_success"]
    assert len(set(fps)) == len(fps) == 7  # a fresh fingerprint per attack
    for a in truth["attacks"]:
        assert a["infra"]["fp_family"] == ("fp-a3f" if a["campaign"] == "C1" else "fp-7d2")


def test_c2_uses_fresh_infrastructure(stream):
    _, truth, by_id = stream
    w1, _ = _split(truth, by_id)
    c2 = [_infra(a, by_id) for a in truth["attacks"] if a["campaign"] == "C2"][0]
    assert c2["net24"] not in {x["net24"] for x in w1}
    assert c2["asn"] not in {x["asn"] for x in w1}
    assert c2["fp_prefix"] not in {x["fp_prefix"] for x in w1}
    assert c2["payee"] not in {x["payee"] for x in w1}
    assert c2["n_failed"] >= 5  # C2 stays loud


def test_stealth_support_gap(stream):
    _, truth, by_id = stream
    from datetime import datetime

    def t(e):
        return datetime.fromisoformat(e["ts"].replace("Z", "+00:00"))

    for a in truth["attacks"]:
        if not (a["wave"] == 2 and a["campaign"] == "C1"):
            continue
        evs = [by_id[s["event_id"]] for s in a["steps"]]
        login = next(e for e in evs if e["attack_step"] == 2 and e["type"] == "login_success")
        support = next(e for e in evs if e["attack_step"] == 3)
        gap = (t(support) - t(login)).total_seconds() / 3600
        assert 2 <= gap <= 12


def test_attack_step_shapes(stream):
    _, truth, by_id = stream
    for a in truth["attacks"]:
        stealth = a["wave"] == 2 and a["campaign"] == "C1"
        evs = [by_id[s["event_id"]] for s in a["steps"]]
        step = lambda n: [e for e in evs if e["attack_step"] == n]  # noqa: E731
        assert all(e["type"] == "login_failed" for e in step(1))
        assert (len(step(1)) <= 1) if stealth else (len(step(1)) >= 5)
        assert any(e["type"] == "login_success" for e in step(2))
        assert step(3)[0]["channel"] == "support"
        assert step(3)[0]["type"] in {"password_reset_request", "sim_swap_request",
                                      "email_change_request"}
        s4 = step(4)
        assert s4[0]["type"] == "payee_added"
        assert all(1 <= e["amount"] <= 5 for e in s4[1:]) and 2 <= len(s4) <= 3
        assert step(5)[0]["amount"] >= 2500
        assert {e["payee"] for e in s4} == {step(5)[0]["payee"]}

def test_fraud_ring(stream):
    events, truth, by_id = stream
    ring = truth["ring"]
    assert len(set(ring["user_ids"])) == 6
    evs = [by_id[i] for i in ring["event_ids"]]
    assert {e["device_fp"] for e in evs} == {ring["device_fp"]}
    assert {e["user_id"] for e in evs} == set(ring["user_ids"])
    assert {e["payee"] for e in evs if e["payee"]} == {ring["payee"]}
    assert all(e["amount"] < 100 for e in evs if e["type"] == "transfer")
    logins = [e for e in evs if e["type"] == "login_success"]
    assert len(logins) == 6
    assert logins[-1]["ts"] > "2026-11-10"

def test_attack_support_details_also_used_by_benign(stream):
    events, _, _ = stream
    attack = {e["details"] for e in events if e["channel"] == "support" and e["attack_id"]}
    benign = {e["details"] for e in events if e["channel"] == "support" and not e["attack_id"]}
    assert attack and attack <= benign
    assert "support request" not in attack


def test_benign_sim_swaps_and_email_changes_exist(stream):
    events, _, _ = stream
    benign = [e for e in events if e["channel"] == "support" and not e["attack_id"]]
    sims = [e for e in benign if e["type"] == "sim_swap_request"]
    mails = [e for e in benign if e["type"] == "email_change_request"]
    assert 3 <= len(sims) <= 10 and 3 <= len(mails) <= 10
    assert len(benign) <= 40  # support volume stays plausible


def test_no_value_is_attack_only_except_infrastructure(stream):
    events, truth, _ = stream
    infra_asns = {a["infra"]["asn"] for a in truth["attacks"] if a["wave"] == 1}
    infra_asns.add([a for a in truth["attacks"] if a["campaign"] == "C2"][0]["infra"]["asn"])
    for field in ("type", "details", "channel"):
        att = {e[field] for e in events if e["attack_id"]}
        ben = {e[field] for e in events if not e["attack_id"]}
        assert att <= ben, (field, att - ben)
    att_asn = {e["asn"] for e in events if e["attack_id"]}
    ben_asn = {e["asn"] for e in events if not e["attack_id"]}
    assert att_asn - ben_asn <= infra_asns
    # Amount patterns overlap: tiny payments and large round transfers occur benignly.
    ben_amt = [e["amount"] for e in events if e["type"] == "transfer" and not e["attack_id"]]
    assert any(a <= 5 for a in ben_amt)
    assert any(a >= 2500 and a % 100 == 0 for a in ben_amt)
    # The ring's names must not carry labels.
    ring = truth["ring"]
    assert "ring" not in ring["device_fp"].lower() and "ring" not in ring["payee"].lower()


def test_labels_only_on_victim_and_ring_accounts(stream):
    events, truth, by_id = stream
    victims = {a["user_id"] for a in truth["attacks"]}
    ring_users = set(truth["ring"]["user_ids"])
    for e in events:
        if e["attack_id"] is not None:
            assert e["user_id"] in victims | ring_users
            if e["attack_id"] == "R1":
                assert e["user_id"] in ring_users
    stuffed = [i for a in truth["attacks"] for i in a["stuffing_event_ids"]]
    assert len(stuffed) >= 12
    for i in stuffed:
        e = by_id[i]
        assert e["attack_id"] is None and e["attack_step"] is None
        assert e["type"] == "login_failed" and e["user_id"] not in victims | ring_users

FAMILIES = ("fp-a3f", "fp-7d2")


def _stuffed_ids(truth):
    return {i for a in truth["attacks"] for i in a["stuffing_event_ids"]}


def test_fingerprint_shape_is_identical_for_all_events(stream):
    import re

    events, truth, _ = stream
    for e in events:
        assert re.fullmatch(r"fp-[0-9a-f]{8}", e["device_fp"]), e["device_fp"]
        assert len(e["device_fp"]) == 11
    # A family match is attacker-only: no customer device is in a family.
    stuffed = _stuffed_ids(truth)
    for e in events:
        if e["device_fp"].startswith(FAMILIES):
            assert e["attack_id"] is not None or e["event_id"] in stuffed, e["event_id"]
    assert {a["infra"]["fp_family"] for a in truth["attacks"]} == set(FAMILIES)


def test_hosting_asn_is_not_attack_only(stream):
    from tripwire.prefilter import HOSTING_ASNS

    events, truth, _ = stream
    stuffed = _stuffed_ids(truth)
    benign = [e for e in events if e["attack_id"] is None and e["event_id"] not in stuffed]
    on_hosting = [e for e in benign if e["asn"] in HOSTING_ASNS]
    assert {"AS9009", "AS14061"} <= {e["asn"] for e in on_hosting}
    users = {e["user_id"] for e in on_hosting}
    assert 6 <= len(users) <= 10
    assert users == set(truth["benign_cases"]["vpn_users"])
    # Consistent: every successful login of a VPN user is on a hosting ASN.
    for e in benign:
        if e["user_id"] in users and e["type"] == "login_success":
            assert e["asn"] in HOSTING_ASNS
    # Their devices are stable (one or two fingerprints over the whole period).
    for u in users:
        fps = {e["device_fp"] for e in benign if e["user_id"] == u and e["channel"] == "login"}
        assert 1 <= len(fps) <= 2
    # No attacker network address is used by a customer.
    attack_nets = {e["ip"].rsplit(".", 1)[0] for e in events if e["attack_id"]
                   and e["asn"] in HOSTING_ASNS}
    assert not attack_nets & {e["ip"].rsplit(".", 1)[0] for e in on_hosting}


def test_exotic_countries_are_not_attack_only(stream):
    events, truth, _ = stream
    stuffed = _stuffed_ids(truth)
    benign = [e for e in events if e["attack_id"] is None and e["event_id"] not in stuffed]
    for cc in ("RU", "ID", "UA", "BR"):
        here = [e for e in benign if e["country"] == cc]
        assert any(e["type"] == "login_success" for e in here), cc
        assert any(e["type"] == "transfer" and e["amount"] < 100 for e in here), cc
    travellers = set(truth["benign_cases"]["exotic_travelers"])
    assert len(travellers) >= 4
    for e in benign:
        if e["country"] in {"RU", "ID", "UA", "BR"}:
            assert e["user_id"] in travellers


def test_a_stealthy_attack_uses_common_foreign_proxy(stream):
    events, truth, by_id = stream
    found = False
    for a in truth["attacks"]:
        if not (a["wave"] == 2 and a["campaign"] == "C1"):
            continue
        login = next(by_id[s["event_id"]] for s in a["steps"]
                     if s["step"] == 2 and by_id[s["event_id"]]["type"] == "login_success")
        home = next(e for e in events if e["user_id"] == a["user_id"]
                    and e["type"] == "login_success")
        if login["country"] != home["country"] and login["country"] in {"GB", "SG", "US"}:
            found = True
    assert found


def test_hard_negatives_present(stream):
    events, truth, by_id = stream
    hn = truth["benign_cases"]["hard_negatives"]
    assert 2 <= len(hn) <= 3
    victims = {a["user_id"] for a in truth["attacks"]}
    for case in hn:
        assert case["user_id"] not in victims
        evs = [by_id[i] for i in case["event_ids"]]
        assert all(e["attack_id"] is None and e["user_id"] == case["user_id"] for e in evs)
        kinds = [e["type"] for e in evs]
        assert kinds == ["login_success", "new_device", kinds[2], "payee_added", "transfer"]
        assert kinds[2] in {"sim_swap_request", "email_change_request"}
        login, newdev, ident, payee, xfer = evs
        assert login["device_fp"] == ident["device_fp"] == xfer["device_fp"]
        assert login["asn"] not in {"AS9009", "AS14061"}
        from datetime import datetime

        def ts(e):
            return datetime.fromisoformat(e["ts"].replace("Z", "+00:00"))

        assert (ts(ident) - ts(login)).total_seconds() <= 24 * 3600
        assert (ts(xfer) - ts(login)).total_seconds() <= 48 * 3600 + 24 * 3600
        assert xfer["payee"] == payee["payee"] and 100 <= xfer["amount"] <= 900
        # Same country as the user's earliest event.
        first = next(e for e in events if e["user_id"] == case["user_id"])
        assert login["country"] == first["country"]


def test_cashouts_about_half_non_round(stream):
    events, truth, by_id = stream
    amts = [by_id[a["takeover_event_id"]]["amount"] for a in truth["attacks"]]
    non_round = [x for x in amts if x % 100 != 0]
    assert 3 <= len(non_round) <= 5
    assert all(x >= 2500 for x in amts)


def test_public_view_strips_ground_truth(stream):
    events, _, _ = stream
    assert any(e["attack_id"] for e in events)
    for e in events:
        pv = datagen.public_view(e)
        assert "attack_id" not in pv and "attack_step" not in pv
        assert set(pv) == set(e) - {"attack_id", "attack_step"}
    # input not mutated
    assert "attack_id" in events[0]


def test_benign_events_have_no_labels(stream):
    events, _, _ = stream
    for e in events:
        if e["attack_id"] is None:
            assert e["attack_step"] is None
