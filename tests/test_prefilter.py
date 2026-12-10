"""Tests for the deterministic prefilter."""

from __future__ import annotations

import pytest

from tripwire import datagen
from tripwire.prefilter import DEFAULT_THRESHOLD, Prefilter, Scored

SEED = 7


@pytest.fixture(scope="module")
def stream():
    events, truth = datagen.build(SEED)
    return events, truth


@pytest.fixture(scope="module")
def selected(stream):
    events, _ = stream
    return Prefilter().select([datagen.public_view(e) for e in events])


def test_selection_rate_within_5_to_12_percent(stream, selected):
    events, _ = stream
    rate = len(selected) / len(events)
    assert 0.05 <= rate <= 0.12, rate


def test_every_attack_caught_at_step_1_or_2(stream, selected):
    _, truth = stream
    ids = {s.event_id for s in selected}
    for a in truth["attacks"]:
        early = [s["event_id"] for s in a["steps"] if s["step"] in (1, 2)]
        assert any(i in ids for i in early), a["attack_id"]


def test_takeover_steps_mostly_caught(stream, selected):
    _, truth = stream
    ids = {s.event_id for s in selected}
    hit = sum(a["takeover_event_id"] in ids for a in truth["attacks"])
    assert hit >= 6


def test_selects_steps_2_to_5_of_every_stealthy_wave2_attack(stream, selected):
    events, truth = stream
    by_id = {e["event_id"]: e for e in events}
    ids = {s.event_id for s in selected}
    stealthy = [a for a in truth["attacks"] if a["wave"] == 2 and a["campaign"] == "C1"]
    assert len(stealthy) == 3
    for a in stealthy:
        for step in (2, 3, 4, 5):
            evs = [s["event_id"] for s in a["steps"] if s["step"] == step
                   and by_id[s["event_id"]]["type"] != "new_device"]
            assert evs and all(i in ids for i in evs), (a["attack_id"], step)


def test_prefilter_source_has_no_campaign_knowledge():
    from pathlib import Path

    src = (Path(__file__).resolve().parents[1] / "src/tripwire/prefilter.py").read_text(
        encoding="utf-8")
    for needle in ("fp-a3f", "fp-7d2", "mx7", "MULE", "mule", "C1", "C2", "campaign"):
        assert needle not in src, needle

def test_does_not_read_ground_truth_fields(stream):
    events, _ = stream
    with_labels = Prefilter().select(events, threshold=0.0)
    public = Prefilter().select([datagen.public_view(e) for e in events], threshold=0.0)
    assert with_labels == public
    # Scrambling the labels must not change anything either.
    scrambled = []
    for i, e in enumerate(events):
        e2 = dict(e)
        e2["attack_id"] = None if e["attack_id"] else f"X{i}"
        e2["attack_step"] = None if e["attack_step"] else 5
        scrambled.append(e2)
    assert Prefilter().select(scrambled, threshold=0.0) == public


def test_deterministic(stream):
    events, _ = stream
    pub = [datagen.public_view(e) for e in events]
    assert Prefilter().select(pub) == Prefilter().select(pub)


def test_reasons_and_shape(stream, selected):
    assert selected
    for s in selected:
        assert isinstance(s, Scored)
        assert s.reasons and all(isinstance(r, str) and r for r in s.reasons)
        assert 0.0 <= s.score <= 1.0
        assert s.score >= DEFAULT_THRESHOLD
        assert s.route in {"login", "device", "support", "txn"}
        assert s.event_id.startswith("E")


def test_score_is_stateful_single_event_api(stream):
    events, _ = stream
    pf = Prefilter()
    s = pf.score(datagen.public_view(events[0]))
    assert s.event_id == events[0]["event_id"]
    assert 0.0 <= s.score <= 1.0


def test_no_dashes_in_sources():
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    for rel in ("src/tripwire/datagen.py", "src/tripwire/prefilter.py", "src/tripwire/geo.py"):
        text = (root / rel).read_text(encoding="utf-8")
        assert "\u2014" not in text and "\u2013" not in text, rel
