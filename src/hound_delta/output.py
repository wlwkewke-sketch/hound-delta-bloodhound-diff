"""Output rendering: plain-text report, tables and JSON."""

from __future__ import annotations

import json
import sys
from collections.abc import Sequence
from typing import TextIO

from hound_delta import __version__
from hound_delta.parser import Collection, Edge
from hound_delta.paths import (
    STATUS_FIXED,
    STATUS_NEW,
    STATUS_REROUTED,
    STATUS_STILL,
    DiffResult,
    PathRecord,
    explain_chain,
    hop_changes,
    remediation_for,
)

__all__ = [
    "build_payload",
    "format_json",
    "format_table",
    "print_json",
    "print_table",
    "render_report",
]

_SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
_STATUS_ORDER = {STATUS_NEW: 0, STATUS_STILL: 1, STATUS_REROUTED: 2, STATUS_FIXED: 3}


def _cell(value: object) -> str:
    if value is None:
        return ""
    return str(value).replace("\n", " ").replace("\r", " ")


def format_table(headers: Sequence[str], rows: Sequence[Sequence[object]]) -> str:
    """Render headers + rows as an aligned plain-text table (no borders)."""
    header_cells = [_cell(header) for header in headers]
    body = [[_cell(value) for value in row] for row in rows]
    widths = [len(header) for header in header_cells]
    for row in body:
        for index, value in enumerate(row):
            if index < len(widths):
                widths[index] = max(widths[index], len(value))

    def render(cells: Sequence[str]) -> str:
        padded = [
            cells[index].ljust(widths[index]) if index < len(widths) else cells[index]
            for index in range(max(len(widths), len(cells)))
        ]
        return "  ".join(padded).rstrip()

    lines = [render(header_cells), "  ".join("-" * width for width in widths)]
    lines.extend(render(row) for row in body)
    return "\n".join(lines)


def format_json(payload: object) -> str:
    """Render a payload as indented JSON text."""
    return json.dumps(payload, indent=2, ensure_ascii=False, default=str)


def print_table(
    headers: Sequence[str],
    rows: Sequence[Sequence[object]],
    file: TextIO | None = None,
) -> None:
    print(format_table(headers, rows), file=file or sys.stdout)


def print_json(payload: object, file: TextIO | None = None) -> None:
    print(format_json(payload), file=file or sys.stdout)


def _node_ref(collection: Collection, object_id: str) -> dict[str, object]:
    return {
        "id": object_id,
        "name": collection.node_name(object_id),
        "type": collection.node_type(object_id),
    }


def _chain(
    collection: Collection, nodes: tuple[str, ...], edge_labels: tuple[str, ...]
) -> list[dict[str, object]]:
    steps: list[dict[str, object]] = []
    for index, node_id in enumerate(nodes):
        step: dict[str, object] = _node_ref(collection, node_id)
        step["edge_to_next"] = edge_labels[index] if index < len(edge_labels) else None
        steps.append(step)
    return steps


def _edge_ref(collection: Collection, edge: Edge) -> dict[str, object]:
    return {
        "source": _node_ref(collection, edge.source),
        "target": _node_ref(collection, edge.target),
        "label": edge.label,
    }


def _hop_change_refs(
    result: DiffResult, record: PathRecord
) -> list[dict[str, object]]:
    refs: list[dict[str, object]] = []
    for hop in hop_changes(record.before_nodes, record.before_edges,
                           result.after):
        refs.append({
            "source": _node_ref(result.before, str(hop["source_id"])),
            "target": _node_ref(result.before, str(hop["target_id"])),
            "label": hop["label"],
            "change": hop["change"],
            "after_labels": hop["after_labels"],
        })
    return refs


def _hop_change_line(result: DiffResult, record: PathRecord) -> str | None:
    refs = _hop_change_refs(result, record)
    if not refs:
        return None
    if all(ref["change"] == "kept" for ref in refs):
        return (
            f"  Hop changes: all {len(refs)} hop(s) kept in the later "
            "collection (matched by SID)"
        )
    parts: list[str] = []
    for ref in refs:
        source = ref["source"]
        target = ref["target"]
        source_name = source["name"] if isinstance(source, dict) else "?"
        target_name = target["name"] if isinstance(target, dict) else "?"
        part = f"{source_name} -{ref['label']}-> {target_name}: {ref['change']}"
        after_labels = ref["after_labels"]
        if ref["change"] == "replaced" and isinstance(after_labels, list) \
                and after_labels:
            part += f" (now {', '.join(str(x) for x in after_labels)})"
        parts.append(part)
    return "  Hop changes (before chain): " + "; ".join(parts)


def _sorted_paths(paths: list[PathRecord]) -> list[PathRecord]:
    return sorted(
        paths,
        key=lambda record: (
            _STATUS_ORDER.get(record.status, 9),
            _SEVERITY_ORDER.get(record.severity, 9),
            record.source_id,
            record.target_id,
        ),
    )


def build_payload(result: DiffResult) -> dict[str, object]:
    paths: list[dict[str, object]] = []
    for record in _sorted_paths(list(result.paths)):
        primary = result.before if record.status == STATUS_FIXED else result.after
        entry: dict[str, object] = {
            "status": record.status,
            "severity": record.severity,
            "source": _node_ref(primary, record.source_id),
            "target": _node_ref(primary, record.target_id),
            "length": record.length,
            "chain": _chain(primary, record.nodes, record.edge_labels),
            "explanation": explain_chain(primary, record.nodes, record.edge_labels),
            "remediation": remediation_for(primary, record.nodes, record.edge_labels),
        }
        if record.before_beyond_max_length:
            entry["before_found_beyond_max_length"] = True
        if record.after_beyond_max_length:
            entry["after_found_beyond_max_length"] = True
        if record.status == STATUS_REROUTED:
            entry["before_chain"] = _chain(
                result.before, record.before_nodes, record.before_edges
            )
            entry["after_chain"] = _chain(
                result.after, record.after_nodes, record.after_edges
            )
            entry["before_explanation"] = explain_chain(
                result.before, record.before_nodes, record.before_edges
            )
            entry["after_explanation"] = explain_chain(
                result.after, record.after_nodes, record.after_edges
            )
        if record.status in (STATUS_STILL, STATUS_REROUTED):
            entry["hop_changes"] = _hop_change_refs(result, record)
        paths.append(entry)

    return {
        "tool": "hound-delta",
        "version": __version__,
        "before": result.before.stats(),
        "after": result.after.stats(),
        "before_targets": [_node_ref(result.before, t) for t in result.before_targets],
        "after_targets": [_node_ref(result.after, t) for t in result.after_targets],
        "summary": dict(result.summary),
        "paths": paths,
        "surviving_hops": [
            {
                "source": _node_ref(result.before, hop.source_id),
                "target": _node_ref(result.before, hop.target_id),
                "label": hop.label,
                "count": hop.count,
            }
            for hop in result.surviving_hops
        ],
        "paths_truncated": result.paths_truncated,
        "node_diff": {
            "added": [_node_ref(result.after, n) for n in result.nodes_added],
            "removed": [_node_ref(result.before, n) for n in result.nodes_removed],
            "renamed": list(result.nodes_renamed),
        },
        "edge_diff": {
            "added": [_edge_ref(result.after, e) for e in result.edges_added],
            "removed": [_edge_ref(result.before, e) for e in result.edges_removed],
            "added_count": result.edges_added_total or len(result.edges_added),
            "removed_count": result.edges_removed_total
            or len(result.edges_removed),
            "truncated": result.edges_truncated,
        },
        "warnings": (
            list(result.before.warnings)
            + list(result.after.warnings)
            + list(result.warnings)
        ),
    }


def _format_chain(
    collection: Collection, nodes: tuple[str, ...], edge_labels: tuple[str, ...]
) -> str:
    parts: list[str] = []
    for index, node_id in enumerate(nodes):
        parts.append(collection.node_name(node_id))
        if index < len(edge_labels):
            parts.append(f"-{edge_labels[index]}->")
    return " ".join(parts)


def _collection_line(collection: Collection, target_count: int) -> str:
    file_count = len(collection.files)
    return (
        f"{collection.label}: {file_count} file(s), {len(collection.nodes)} node(s), "
        f"{len(collection.edges)} edge(s), {target_count} high-value target(s)"
    )


def render_report(result: DiffResult) -> str:
    remaining = (
        result.summary[STATUS_NEW]
        + result.summary[STATUS_STILL]
        + result.summary[STATUS_REROUTED]
    )
    lines: list[str] = []
    lines.append("hound-delta: BloodHound collection diff")
    if remaining:
        lines.append(
            f"Verdict: NOT FIXED - {remaining} path(s) still reach "
            "a high-value target."
        )
    else:
        lines.append(
            "Verdict: FIXED - no path in the later collection reaches "
            "a target."
        )
    lines.append("")
    lines.append(_collection_line(result.before, result.summary["before_targets"]))
    lines.append(_collection_line(result.after, result.summary["after_targets"]))
    lines.append("")
    lines.append("Summary")
    summary_rows = [
        ["NEW (regression)", result.summary[STATUS_NEW]],
        ["STILL PRESENT", result.summary[STATUS_STILL]],
        ["REROUTED (still reachable)", result.summary[STATUS_REROUTED]],
        ["FIXED", result.summary[STATUS_FIXED]],
    ]
    lines.append(format_table(["STATUS", "COUNT"], summary_rows))
    lines.append("")
    lines.append(
        f"Nodes: {len(result.nodes_added)} added, {len(result.nodes_removed)} removed, "
        f"{len(result.nodes_renamed)} renamed (same SID, new name)"
    )
    for renamed in result.nodes_renamed:
        lines.append(
            f"  RENAMED {renamed['id']}: {renamed['before_name']} -> {renamed['after_name']}"
        )
    lines.append(
        f"Edges: {result.edges_added_total or len(result.edges_added)} added, "
        f"{result.edges_removed_total or len(result.edges_removed)} removed"
        + (" (list truncated)" if result.edges_truncated else "")
    )
    if result.paths_truncated:
        lines.append("Path list truncated: raise --max-paths to see every record.")
    beyond = result.beyond_max_length_count or sum(
        1
        for record in result.paths
        if record.before_beyond_max_length or record.after_beyond_max_length
    )
    if beyond:
        lines.append(
            f"{beyond} path(s) were found only beyond --max-length on one side; "
            "a longer surviving route reads as rerouted, not fixed."
        )
    warning_count = len(result.before.warnings) + len(result.after.warnings) + len(
        result.warnings
    )
    if warning_count:
        lines.append(f"Warnings: {warning_count} (details on stderr / in --json output)")
    if result.surviving_hops:
        lines.append("")
        lines.append("Shared hops on surviving paths (before collection)")
        lines.append(
            "Counts are the STILL PRESENT and REROUTED before-paths "
            "that use each hop."
        )
        for hop in result.surviving_hops[:10]:
            lines.append(
                f"  {hop.count} path(s): "
                f"{result.before.node_name(hop.source_id)} "
                f"-{hop.label}-> {result.before.node_name(hop.target_id)}"
            )
        if len(result.surviving_hops) > 10:
            lines.append(
                f"  ... and {len(result.surviving_hops) - 10} more shared "
                "hop(s); full ranking in --json output"
            )
    lines.append("")

    if not result.paths:
        lines.append(
            "No attack paths to high-value targets in either collection "
            "(within --max-length). Nothing to roll back, nothing new."
        )
        return "\n".join(lines)

    ordered = _sorted_paths(list(result.paths))
    current_status = ""
    for record in ordered:
        if record.status != current_status:
            current_status = record.status
            lines.append(f"--- {current_status} ---")
            lines.append("")
        primary = result.before if record.status == STATUS_FIXED else result.after
        chain_text = _format_chain(primary, record.nodes, record.edge_labels)
        lines.append(f"[{record.severity}] {record.status}: {chain_text}")
        if record.status == STATUS_REROUTED:
            lines.append(
                "  Before: "
                + _format_chain(result.before, record.before_nodes, record.before_edges)
                + (" (beyond --max-length)" if record.before_beyond_max_length else "")
            )
            lines.append(
                "  After:  "
                + _format_chain(result.after, record.after_nodes, record.after_edges)
                + (" (beyond --max-length)" if record.after_beyond_max_length else "")
            )
        if record.status in (STATUS_STILL, STATUS_REROUTED):
            hop_line = _hop_change_line(result, record)
            if hop_line:
                lines.append(hop_line)
        lines.append(
            "  Why: " + explain_chain(primary, record.nodes, record.edge_labels)
        )
        lines.append(
            "  Fix: " + remediation_for(primary, record.nodes, record.edge_labels)
        )
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"
