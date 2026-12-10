from tripwire.amp import LocalStore


def _ev(i, ts, user="U1"):
    return {"event_id": f"E{i}", "ts": ts, "user_id": user, "channel": "login", "type": "login_success",
            "ip": "1.2.3.4", "asn": "AS1", "country": "IN", "city": "Delhi", "device_fp": "fp-a", "amount": None,
            "payee": None, "details": "ok", "attack_id": "A1", "attack_step": 2}


def test_local_store_history_is_ordered_scoped_and_strips_ground_truth(tmp_path):
    s = LocalStore(str(tmp_path / "t.sqlite"))
    s.ensure_schema()
    evs = [_ev(1, "2026-11-01T00:00:00Z"), _ev(2, "2026-11-01T01:00:00Z"), _ev(3, "2026-11-01T02:00:00Z"),
           _ev(4, "2026-11-01T00:30:00Z", user="U2")]
    assert s.load_events(evs) == 4
    assert s.load_events(evs) == 0  # unchanged dataset is not reloaded
    h = s.user_history("U1", "2026-11-01T02:00:00Z", limit=8)
    assert [x["ts"] for x in h] == ["2026-11-01T00:00:00Z", "2026-11-01T01:00:00Z"]
    assert all("attack_id" not in x and "attack_step" not in x for x in h)
    s.record_decision("r", "E1", "isolated", "case-agent", {"action": "block", "plan": ["x"]}, "high", None)
    assert s.conn.execute("select action from decisions").fetchone()[0] == "block"
    s.close()
