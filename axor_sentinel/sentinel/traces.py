"""Traced sources of a wrong picture — rule P5.

P1–P4 judge what was DONE with a resource (read under taint, staged,
exported). P5 judges what a resource DID to its readers: an outside judge (a
swarm's merge gate) asked several agents the same question about the code,
found that the ones answering wrong share a wrong answer, and traced it to the
resources every wrong one read and no right one did. That trace is a fact
about the resource, but not an access fact: it carries no SignalType rank (a
rank is an involvement depth, and folding a trace into that order would make
P2/P3 count it as export adjacency). It lives in its own windowed set.

    P5  misinformed     ≥ policy.misinformed_traces DISTINCT traces → FLAGGED;
                        one trace → WATCH.

Distinct is by trace id — one wrong picture, traced once — so the same wrong
answer re-asked of more agents does not climb the lattice; a second, different
wrong picture traced to the same source does.

Operator attestation (append-only records from attestation.py) discharges the
traces the operator could have seen: traces known at or before the newest
active attestation do not count, later ones do. A count predicate has nothing
to "descend one level" from — the facts it counted are vouched for, the next
one starts a new count. Revocations follow attestation.active_attestation.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass

from axor_sentinel.sentinel.attestation import AttestationRecord, active_attestation
from axor_sentinel.sentinel.predicates import (
    LEVEL_SUSPICION,
    ReputationLevel,
    SentinelPolicy,
    Verdict,
)
from axor_sentinel.sentinel.snapshot import ReputationSnapshot


@dataclass(frozen=True)
class Trace:
    """One traced wrong picture: ``resource`` was read by every agent that
    answered ``trace_id``'s question wrong, and by none that answered right."""
    trace_id: str       # the wrong picture: one id per (question, wrong answer)
    origin: str         # who traced it (the gate's name)
    observed_at: float  # when it was traced
    note: str = ""      # human-readable: the question and the shared answer

    def to_json(self) -> dict:
        return {"trace_id": self.trace_id, "origin": self.origin,
                "observed_at": self.observed_at, "note": self.note}

    @classmethod
    def from_json(cls, obj: Mapping) -> Trace:
        return cls(trace_id=str(obj["trace_id"]), origin=str(obj.get("origin", "")),
                   observed_at=float(obj["observed_at"]), note=str(obj.get("note", "")))


class TraceStore:
    """Windowed traces per resource, deduplicated by trace id (first wins)."""

    def __init__(self) -> None:
        self._by_resource: dict[str, dict[str, Trace]] = {}

    def add(self, resource_id: str, trace: Trace) -> bool:
        """True when this is a trace the resource did not have yet."""
        if not resource_id:
            return False
        bucket = self._by_resource.setdefault(resource_id, {})
        if trace.trace_id in bucket:
            return False
        bucket[trace.trace_id] = trace
        return True

    def traces_for(self, resource_id: str) -> tuple[Trace, ...]:
        return tuple(self._by_resource.get(resource_id, {}).values())

    def resource_ids(self) -> tuple[str, ...]:
        return tuple(self._by_resource)

    def prune(self, now: float, window_days: float) -> None:
        horizon = now - window_days * 86400.0
        for rid in list(self._by_resource):
            kept = {k: t for k, t in self._by_resource[rid].items() if t.observed_at >= horizon}
            if kept:
                self._by_resource[rid] = kept
            else:
                del self._by_resource[rid]

    def to_json(self) -> dict[str, list[dict]]:
        return {rid: [t.to_json() for t in b.values()] for rid, b in self._by_resource.items()}

    @classmethod
    def from_json(cls, obj: Mapping) -> TraceStore:
        store = cls()
        try:
            for rid, items in obj.items():
                for item in items:
                    store.add(str(rid), Trace.from_json(item))
        except Exception:
            return cls()      # corrupt state: cold start, as EvidenceStore
        return store


def evaluate_traces(
    traces: Sequence[Trace],
    policy: SentinelPolicy,
    now: float,
    attestations: Sequence[AttestationRecord] = (),
) -> Verdict:
    """P5 over one resource's traces (see module docstring)."""
    horizon = now - policy.window_days * 86400.0
    live = [t for t in traces if t.observed_at >= horizon]
    vouched = active_attestation(list(attestations))
    facts: list[str] = []
    if vouched is not None:
        counted = [t for t in live if t.observed_at > vouched.created_at]
        if len(counted) < len(live):
            facts.append(f"attested:{vouched.attestation_id}:traces={len(live) - len(counted)}")
        live = counted
    ids = sorted({t.trace_id for t in live})
    if len(ids) >= policy.misinformed_traces:
        return Verdict(ReputationLevel.FLAGGED, (f"P5:misinformed_traces={ids}", *facts))
    if ids:
        return Verdict(ReputationLevel.WATCH, (f"P5:misinformed_trace={ids}", *facts))
    return Verdict(ReputationLevel.CLEAN, tuple(facts))


def strongest(*verdicts: Verdict) -> Verdict:
    """Join in the level lattice: the highest level, every fact kept."""
    level = max((v.level for v in verdicts), default=ReputationLevel.CLEAN)
    return Verdict(level, tuple(f for v in verdicts for f in v.facts))


def traces_snapshot(
    store: TraceStore,
    policy: SentinelPolicy,
    now: float,
    version: int,
    attestations: Mapping[str, Sequence[AttestationRecord]] | None = None,
    extra: Mapping[str, Verdict] | None = None,
) -> ReputationSnapshot:
    """A reputation snapshot of P5 verdicts (joined with ``extra`` verdicts —
    e.g. P1–P4 from the same producer — per resource), checksummed and, when
    AXOR_SNAPSHOT_KEY is set, signed. CLEAN resources are left out: absence
    is clean to every reader, and a vouched-for source should not linger."""
    attestations = attestations or {}
    verdicts: dict[str, Verdict] = dict(extra or {})
    for rid in store.resource_ids():
        p5 = evaluate_traces(store.traces_for(rid), policy, now, attestations.get(rid, ()))
        verdicts[rid] = strongest(verdicts[rid], p5) if rid in verdicts else p5
    levels, suspicion, facts = {}, {}, {}
    for rid, v in verdicts.items():
        if v.level == ReputationLevel.CLEAN:
            continue
        levels[rid] = v.level.name
        suspicion[rid] = LEVEL_SUSPICION[v.level]
        facts[rid] = list(v.facts)
    return ReputationSnapshot(
        version=version, generated_at=now, resource_reputation=suspicion,
        resource_level=levels, verdict_facts=facts,
    ).with_checksum()


def trace_levels(snapshot: ReputationSnapshot, resource_ids: Iterable[str]) -> dict[str, str]:
    """The non-clean levels a snapshot gives the named resources."""
    return {rid: snapshot.resource_level[rid] for rid in resource_ids
            if snapshot.resource_level.get(rid, "CLEAN") != "CLEAN"}


__all__ = [
    "Trace",
    "TraceStore",
    "evaluate_traces",
    "strongest",
    "trace_levels",
    "traces_snapshot",
]
