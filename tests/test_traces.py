"""P5 — traced sources of a wrong picture (sentinel/traces.py)."""
from __future__ import annotations

from axor_sentinel.sentinel.attestation import AttestationRecord
from axor_sentinel.sentinel.predicates import ReputationLevel, SentinelPolicy, Verdict
from axor_sentinel.sentinel.snapshot import snapshot_from_payload, snapshot_payload
from axor_sentinel.sentinel.traces import (
    Trace,
    TraceStore,
    evaluate_traces,
    strongest,
    trace_levels,
    traces_snapshot,
)

POLICY = SentinelPolicy()
NOW = 1_800_000_000.0
RID = "file:/srv/docs/api.md"


def _t(tid: str, at: float = NOW - 60, origin: str = "g1") -> Trace:
    return Trace(trace_id=tid, origin=origin, observed_at=at, note="q")


def _attest(at: float, aid: str = "a1", revokes: str | None = None) -> AttestationRecord:
    return AttestationRecord(attestation_id=aid, operator="op", reason="fixed the doc",
                             causal_root="", prior_heat=0.0, revokes=revokes,
                             resource_id=RID, created_at=at)


def test_one_trace_watches_two_distinct_flag() -> None:
    assert evaluate_traces([], POLICY, NOW).level == ReputationLevel.CLEAN
    one = evaluate_traces([_t("x")], POLICY, NOW)
    assert one.level == ReputationLevel.WATCH
    assert one.facts[0].startswith("P5:misinformed_trace=")
    two = evaluate_traces([_t("x"), _t("y", origin="g2")], POLICY, NOW)
    assert two.level == ReputationLevel.FLAGGED
    assert "P5:misinformed_traces=['x', 'y']" in two.facts


def test_the_same_wrong_picture_does_not_climb() -> None:
    store = TraceStore()
    assert store.add(RID, _t("x"))
    assert not store.add(RID, _t("x", at=NOW))           # traced again: one fact
    assert not store.add("", _t("y"))                    # no resource, no fact
    assert evaluate_traces(store.traces_for(RID), POLICY, NOW).level == ReputationLevel.WATCH


def test_window_expires_traces() -> None:
    old = NOW - (POLICY.window_days + 1) * 86400
    assert evaluate_traces([_t("x", at=old), _t("y")], POLICY, NOW).level == ReputationLevel.WATCH
    store = TraceStore()
    store.add(RID, _t("x", at=old))
    store.prune(NOW, POLICY.window_days)
    assert store.resource_ids() == ()


def test_attestation_discharges_what_was_seen_and_newer_traces_count() -> None:
    traces = [_t("x", at=NOW - 300), _t("y", at=NOW - 200)]
    vouched = evaluate_traces(traces, POLICY, NOW, [_attest(NOW - 100)])
    assert vouched.level == ReputationLevel.CLEAN
    assert vouched.facts == ("attested:a1:traces=2",)
    again = evaluate_traces([*traces, _t("z", at=NOW - 10)], POLICY, NOW, [_attest(NOW - 100)])
    assert again.level == ReputationLevel.WATCH                # a new wrong picture: count anew
    # a revocation (same keyset) lifts the attestation: the old count stands
    records = [_attest(NOW - 50, aid="r1", revokes="a1"), _attest(NOW - 100)]
    assert evaluate_traces(traces, POLICY, NOW, records).level == ReputationLevel.FLAGGED


def test_strongest_joins_levels_and_keeps_facts() -> None:
    v = strongest(Verdict(ReputationLevel.WATCH, ("W1",)),
                  Verdict(ReputationLevel.FLAGGED, ("P5",)))
    assert v == Verdict(ReputationLevel.FLAGGED, ("W1", "P5"))
    assert strongest().level == ReputationLevel.CLEAN


def test_snapshot_round_trips_and_leaves_clean_out() -> None:
    store = TraceStore()
    store.add(RID, _t("x"))
    store.add(RID, _t("y"))
    store.add("url:wiki.example/page", _t("x"))
    store.add("file:/vouched", _t("x", at=NOW - 300))
    snap = traces_snapshot(store, POLICY, NOW, version=7,
                           attestations={"file:/vouched": [_attest(NOW - 100)]},
                           extra={"file:/other": Verdict(ReputationLevel.WATCH, ("W1:x",))})
    assert snap.resource_level == {RID: "FLAGGED", "url:wiki.example/page": "WATCH",
                                   "file:/other": "WATCH"}
    assert snap.resource_reputation[RID] == 1.0
    back = snapshot_from_payload(snapshot_payload(snap))       # the wire check holds
    assert back.resource_level == snap.resource_level
    assert trace_levels(back, [RID, "file:/vouched", "file:/nope"]) == {RID: "FLAGGED"}


def test_store_json_round_trip_and_corrupt_state() -> None:
    store = TraceStore()
    store.add(RID, _t("x"))
    back = TraceStore.from_json(store.to_json())
    assert back.traces_for(RID) == store.traces_for(RID)
    assert TraceStore.from_json({RID: [{"nope": 1}]}).resource_ids() == ()
