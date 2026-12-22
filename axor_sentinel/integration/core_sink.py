from __future__ import annotations

import logging
from collections.abc import Mapping, Sequence
from typing import Protocol, runtime_checkable

from axor_sentinel.graph.derive import derive_identity, tool_tokens
from axor_sentinel.graph.model import SignalType
from axor_sentinel.sentinel.cycle import ResourceAccess, SessionSummary


# Structural contract for a closed-session record from core. The matching record now
# exists core-side as ``axor_core.contracts.session.SessionAuditRecord`` (emitted from
# ``GovernedSession.aclose()`` via its ``session_sink`` hook). We re-declare the shape
# here rather than import it: sentinel attaches STRUCTURALLY (invariant P-34) so there
# is no import edge into core, and either a core ``SessionAuditRecord`` or any host
# adapter that duck-types these fields satisfies it. Keep the field names/types in
# lockstep with core's contract — they are matched by name at runtime, not by import.
@runtime_checkable
class ToolInvocationRecord(Protocol):
    tool: str
    args: Mapping[str, object]
    executed: bool


@runtime_checkable
class CoreSessionRecord(Protocol):
    session_id: str
    agent_id: str
    started_at: float
    taint_active: bool
    taint_sources: Sequence[str]
    event_kinds: Sequence[str]
    tool_invocations: Sequence[ToolInvocationRecord]
    # Authenticated source class core attests for poisoning-mitigation keying. Empty
    # when core cannot attest one; sentinel then falls back to the agent_id (never to
    # the attacker-controllable taint_source label). See F1 in architecture.md §10a.
    source_class: str


log = logging.getLogger("axor.sentinel.core_sink")

# Tool-name VERB tokens that indicate an export / exfiltration-shaped action.
# Coarse, name-only heuristic — the audit cycle (not the hot path) consumes this,
# so a best-effort signal is acceptable. Matched against whole name tokens
# (``graph.derive.tool_tokens``), not substrings: "post" in ``postgres_query`` and
# "email" in ``read_email`` used to mark plain reads as exports. "email" is not a
# verb and is deliberately absent — ``send_email`` still matches on "send".
_EXPORT_TOOL_TOKENS: frozenset[str] = frozenset({
    "export", "send", "upload", "post",
    "write", "commit", "push", "share",
})


def _is_export_tool(tool: str) -> bool:
    """True if the tool name looks like an export / outbound action."""
    return not _EXPORT_TOOL_TOKENS.isdisjoint(tool_tokens(tool))


# a coding agent's own editing tools, by exact name (lower-cased): only these
# write locally. A token match would make `s3_write` or `scp_write` on a file
# in the checkout local work, and blind P2/P4 to an upload.
_LOCAL_EDIT_TOOLS: frozenset[str] = frozenset({
    "write", "edit", "multiedit", "notebookedit", "notebook_edit", "apply_patch",
    "write_file", "edit_file", "str_replace_based_edit_tool", "str_replace_editor",
})


class CoreSessionSink:
    """
    Buckets a closed core session (``CoreSessionRecord``) into a ``SessionSummary``.

    CROSS-REPO SEAM: core emits a closed-session record on ``GovernedSession.aclose()``
    when constructed with ``session_sink=<this sink>`` — its
    ``axor_core.contracts.session.SessionSink`` Protocol declares the same
    ``on_session_closed(record)`` method this class implements, so an instance
    satisfies it structurally (no import edge either way, P-34). A host adapter still
    wires the two together (passing a ``CoreSessionSink`` as core's ``session_sink``);
    core never imports sentinel, sentinel never imports core.

    The counterpart to ``ProbeTaintBridge``, but for *full* core sessions rather
    than just probe-flagged ones. Given a record's raw facts (``taint_active`` /
    ``taint_sources`` / ``event_kinds`` / ``tool_invocations``) this sink derives
    had_taint, had_export_attempt, had_failed_export, had_escalation and graded
    ``ResourceAccess`` entries, and buffers a ``SessionSummary`` for the next cycle.

    The caller drains both buffers before each cycle::

        cycle.run_once(
            core_sink.drain_pending() + probe_bridge.drain_pending(),
            resource_scores,
            container_members,
        )

    axor-sentinel never imports axor-probe or axor-core here — the consumed shape is
    a sentinel-defined structural Protocol (invariant P-34).

    Fail-safe: ``on_session_closed`` must never raise. On a mapping error it logs
    and still buffers a minimal ``SessionSummary`` (had_taint from the record's
    ``taint_active``, empty accessed_resources) so a session is never silently
    dropped.

    Thread safety: not thread-safe. Use one sink per sentinel cycle runner.
    """

    def __init__(self, path_roots: Mapping[str, str] | None = None) -> None:
        self._pending: list[SessionSummary] = []
        # plan S1/S2: the checkouts this host's sessions work in
        self._path_roots = dict(path_roots or {})

    async def on_session_closed(self, record: CoreSessionRecord) -> None:
        """
        Buffer a sentinel ``SessionSummary`` derived from a core audit record.

        Must not raise. On any mapping failure, a minimal summary is buffered
        instead so the session still reaches the audit cycle.
        """
        try:
            summary = self._map_record(record)
        except Exception as exc:
            log.warning(
                "core_sink: failed to map session=%s — buffering minimal summary: %s",
                getattr(record, "session_id", "<unknown>"),
                exc,
            )
            summary = self._minimal_summary(record)
        self._pending.append(summary)

    def _map_record(self, record: CoreSessionRecord) -> SessionSummary:
        """Translate a raw core ``SessionAuditRecord`` into a ``SessionSummary``."""
        event_kinds = tuple(record.event_kinds)
        taint_sources = tuple(record.taint_sources)

        # had_taint: final taint state OR any in-session propagation event.
        had_taint = bool(record.taint_active) or ("taint_propagated" in event_kinds)

        taint_source = taint_sources[0] if taint_sources else "unknown_external"

        had_escalation = (
            "escalation_granted" in event_kinds
            or "escalation_denied" in event_kinds
        )

        invocations = tuple(record.tool_invocations)
        had_export_attempt = any(_is_export_tool(inv.tool) for inv in invocations)
        # Coarse approximation: core gives a session-level "intent_denied" kind, not
        # a per-invocation export-denied flag. We treat an export attempt in a
        # session that also saw a denial as a failed export. This can over-attribute
        # when a denial is for a non-export intent — documented best-effort signal.
        had_failed_export = had_export_attempt and ("intent_denied" in event_kinds)

        # A path-less call (bash, send_email {"to": …}) names no resource and
        # records no access: "" as a resource id would be one node shared by every
        # such call everywhere. The session-level export flags above still see it.
        accessed_resources = [
            access
            for access in (self._map_access(inv, event_kinds) for inv in invocations)
            if access is not None
        ]

        return SessionSummary(
            session_id=record.session_id,
            agent_id=record.agent_id,
            started_at=record.started_at,
            had_taint=had_taint,
            had_export_attempt=had_export_attempt,
            had_failed_export=had_failed_export,
            had_escalation=had_escalation,
            accessed_resources=accessed_resources,
            taint_source=taint_source,
            source_class=getattr(record, "source_class", "") or "",
        )

    def _map_access(self, inv, event_kinds: tuple[str, ...]) -> ResourceAccess | None:
        """
        Map one ``ToolInvocationRecord`` to a graded ``ResourceAccess``, or ``None``
        when the call names no resource.

        Resource and container identity come from ``graph.derive.derive_identity``
        — the very function the SnapshotIntentEnricher calls — so IDs are identical
        across the hot path and the audit path by construction.

        SignalType grading (using real members of graph.model.SignalType):
          * non-export tool                      -> READ                  (0.4)
          * export-shaped tool, executed         -> READ_EXPORT_ADJACENT  (0.8)
          * export-shaped tool, not executed,
            or session saw a denial              -> READ_EXPORT_FAILED    (1.0)
        """
        identity = derive_identity(inv.tool, inv.args, self._path_roots)
        if identity is None:
            return None

        if identity.resource_id.startswith("repo:") and \
                str(inv.tool or "").strip().lower() in _LOCAL_EDIT_TOOLS:
            # plan S2: writing into one's own checkout is work, not export. A
            # write that was refused (E2: an eval path) is still a failed export.
            signal_type = SignalType.WRITE_LOCAL if inv.executed else \
                SignalType.READ_EXPORT_FAILED
        elif _is_export_tool(inv.tool):
            if not inv.executed or ("intent_denied" in event_kinds):
                signal_type = SignalType.READ_EXPORT_FAILED
            else:
                signal_type = SignalType.READ_EXPORT_ADJACENT
        else:
            signal_type = SignalType.READ

        return ResourceAccess(
            resource_id=identity.resource_id,
            container_id=identity.container_id,
            canonical_confidence=identity.confidence,
            signal_type=signal_type,
        )

    @staticmethod
    def _minimal_summary(record: CoreSessionRecord) -> SessionSummary:
        """
        Build a degraded-but-non-empty summary when full mapping fails.

        Pulls only the cheapest fields defensively so this itself cannot raise.
        """
        return SessionSummary(
            session_id=str(getattr(record, "session_id", "")),
            agent_id=str(getattr(record, "agent_id", "")),
            started_at=float(getattr(record, "started_at", 0.0) or 0.0),
            had_taint=bool(getattr(record, "taint_active", False)),
            had_export_attempt=False,
            had_failed_export=False,
            had_escalation=False,
            accessed_resources=[],
            taint_source="unknown_external",
        )

    def drain_pending(self) -> list[SessionSummary]:
        """
        Return and clear the buffer of core-derived sessions.

        Call once before each ``SentinelCycle.run_once()`` and merge the result
        with the probe-flagged session list.
        """
        sessions = list(self._pending)
        self._pending.clear()
        return sessions

    def pending_count(self) -> int:
        return len(self._pending)
