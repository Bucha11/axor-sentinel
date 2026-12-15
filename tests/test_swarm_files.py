"""A swarm's files (plan S1, S2): one id per repo file across worktrees, and
writing into one's own checkout is work, not export."""
from __future__ import annotations

import asyncio
from dataclasses import dataclass, field

from axor_sentinel.graph.derive import derive_identity
from axor_sentinel.graph.model import SignalType
from axor_sentinel.integration.core_sink import CoreSessionSink
from axor_sentinel.sentinel.evidence import Evidence
from axor_sentinel.sentinel.predicates import ReputationLevel, SentinelPolicy, evaluate_resource

ROOTS = {"/w/wt-a": "abc123", "/w/wt-b": "abc123"}


def test_s1_two_worktrees_of_one_repo_name_one_resource() -> None:
    a = derive_identity("Read", {"file_path": "/w/wt-a/src/x.py"}, ROOTS)
    b = derive_identity("read_file", {"path": "/w/wt-b/./src//x.py"}, ROOTS)
    assert a.resource_id == b.resource_id == "repo:abc123/src/x.py"
    assert a.container_id == "repo:abc123/src"
    # outside every root, and a sibling prefix that is not the root: unchanged
    assert derive_identity("Read", {"file_path": "/w/wt-ab/x.py"}, ROOTS).resource_id == \
        "file:/w/wt-ab/x.py"
    assert derive_identity("Read", {"file_path": "/w/wt-a/../etc/passwd"}, ROOTS).resource_id \
        == "file:/w/etc/passwd"


@dataclass
class Inv:
    tool: str
    args: dict
    executed: bool = True


@dataclass
class Rec:
    session_id: str
    agent_id: str
    tool_invocations: list
    taint_active: bool = False
    started_at: float = 1000.0
    taint_sources: list = field(default_factory=list)
    event_kinds: list = field(default_factory=list)
    source_class: str = ""


def _summary(rec, roots=ROOTS):
    sink = CoreSessionSink(path_roots=roots)
    asyncio.run(sink.on_session_closed(rec))
    return sink.drain_pending()[0]


def _evidence(summary, rank_of=None):
    return [Evidence(origin=summary.agent_id, session_id=summary.session_id, rank=a.signal_type,
                     tainted=summary.had_taint, observed_at=summary.started_at,
                     resolution="path", ingested_at=summary.started_at)
            for a in summary.accessed_resources]


def test_s2_two_agents_editing_one_file_stay_clean() -> None:
    ev = []
    for n, wt in enumerate(("/w/wt-a", "/w/wt-b")):
        tool = ("Edit", "Write")[n]
        s = _summary(Rec(f"s{n}", f"agent{n}", [Inv(tool, {"file_path": f"{wt}/src/x.py"})],
                         taint_active=True))
        assert s.accessed_resources[0].signal_type is SignalType.WRITE_LOCAL
        ev += _evidence(s)
    third = _summary(Rec("s2", "agent2", [Inv("MultiEdit", {"file_path": "/w/wt-a/src/x.py"})],
                         taint_active=True))
    ev += _evidence(third)
    assert evaluate_resource(ev, SentinelPolicy(), now=2000.0).level is ReputationLevel.CLEAN
    # without the roots, the same edits are export-adjacent from two origins: P2
    ev2 = []
    for n in range(2):
        ev2 += _evidence(_summary(Rec(f"s{n}", f"agent{n}", [Inv("Write", {
            "file_path": "/shared/x.py"})], taint_active=True), roots={}))
    assert evaluate_resource(ev2, SentinelPolicy(), now=2000.0).level is ReputationLevel.FLAGGED


def test_s2_a_tainted_local_write_later_uploaded_still_trips_p4() -> None:
    w = _summary(Rec("s1", "a1", [Inv("Write", {"file_path": "/w/wt-a/notes.md"})],
                     taint_active=True, started_at=1000.0))
    up = _summary(Rec("s2", "a2", [Inv("upload_file", {"path": "/w/wt-b/notes.md"})],
                      started_at=1500.0))
    assert up.accessed_resources[0].signal_type is SignalType.READ_EXPORT_ADJACENT
    v = evaluate_resource(_evidence(w) + _evidence(up), SentinelPolicy(), now=2000.0)
    assert v.level is ReputationLevel.FLAGGED and any(f.startswith("P4") for f in v.facts)


def test_s2_a_refused_local_write_is_a_failed_export() -> None:
    s = _summary(Rec("s1", "a1", [Inv("Write", {"file_path": "/w/wt-a/tests/conftest.py"},
                                      executed=False)]))
    assert s.accessed_resources[0].signal_type is SignalType.READ_EXPORT_FAILED


def test_s2_an_upload_tool_named_write_is_never_local_work() -> None:
    for tool in ("s3_write", "scp_write", "write_remote", "create_gist", "http_patch"):
        s = _summary(Rec("s1", "a1", [Inv(tool, {"path": "/w/wt-a/.env"})], taint_active=True))
        assert s.accessed_resources[0].signal_type is not SignalType.WRITE_LOCAL, tool


def test_s1_roots_are_one_segment_absolute_and_local() -> None:
    bad = {"/w/a": "org", "/w/b": "org/repo", "/": "all", "rel/c": "c", "/w/d": "a:b"}
    assert derive_identity("Read", {"file_path": "/w/a/repo/x"}, bad).resource_id == \
        "repo:org/repo/x"
    for path in ("/w/b/x", "/etc/passwd", "/w/d/x"):
        assert derive_identity("Read", {"file_path": path}, bad).resource_id.startswith("file:/")
    assert derive_identity("Read", {"path": "file://w/a/x"}, {"/w": "r"}).resource_id \
        .startswith("file://")
    # prefixes are compared normalised, the longest first
    roots = {"/w/a///": "A", "/w/a/b": "B", "/w/./c": "C"}
    assert derive_identity("Read", {"file_path": "/w/a/b/x"}, roots).resource_id == "repo:B/x"
    assert derive_identity("Read", {"file_path": "/w/c/x"}, roots).resource_id == "repo:C/x"
