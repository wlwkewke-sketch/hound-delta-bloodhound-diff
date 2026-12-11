"""Per-hop change annotation and diff-scoped shared-hop ranking."""

import json

from conftest import AFTER_DIR, BEFORE_DIR, DA_SID

from hound_delta.cli import main
from hound_delta.parser import Collection, Edge
from hound_delta.paths import (
    STATUS_FIXED,
    STATUS_NEW,
    STATUS_REROUTED,
    STATUS_STILL,
    PathRecord,
    hop_changes,
    surviving_hop_ranking,
)

SRC = "S-1-5-21-1-2-3-1101"
MID = "S-1-5-21-1-2-3-1201"
DST = "S-1-5-21-1-2-3-512"


def _after(*edges):
    return Collection(label="After", edges=set(edges))


def test_hop_changes_kept_replaced_removed():
    after = _after(
        Edge(SRC, MID, "MemberOf"),
        Edge(MID, DST, "GenericAll"),
    )
    changes = hop_changes(
        (SRC, MID, DST, "S-1-5-21-1-2-3-9999"),
        ("MemberOf", "GenericWrite", "AddMember"),
        after,
    )
    assert [c["change"] for c in changes] == ["kept", "replaced", "removed"]
    assert changes[1]["after_labels"] == ["GenericAll"]
    assert changes[2]["after_labels"] == []


def test_hop_changes_dcsync_kept_when_replication_pair_present():
    after = _after(
        Edge(SRC, DST, "GetChanges"),
        Edge(SRC, DST, "GetChangesAll"),
    )
    (change,) = hop_changes((SRC, DST), ("DCSync",), after)
    assert change["change"] == "kept"
    assert change["after_labels"] == ["DCSync"]


def test_hop_changes_truncated_chain_stops_at_nodes():
    after = _after(Edge(SRC, MID, "MemberOf"))
    changes = hop_changes((SRC, MID), ("MemberOf", "GenericAll"), after)
    assert len(changes) == 1


def _record(status, nodes, labels):
    return PathRecord(
        status=status, severity="HIGH",
        source_id=nodes[0], target_id=nodes[-1],
        nodes=nodes, edge_labels=labels,
        before_nodes=nodes, before_edges=labels,
    )


def test_surviving_hop_ranking_counts_shared_hop_and_skips_other_statuses():
    shared = (SRC, MID, DST)
    records = [
        _record(STATUS_STILL, shared, ("MemberOf", "GenericWrite")),
        _record(STATUS_REROUTED, shared, ("MemberOf", "GenericAll")),
        # Same shared hop, but FIXED/NEW records must not count.
        _record(STATUS_FIXED, shared, ("MemberOf", "GenericWrite")),
        _record(STATUS_NEW, shared, ("MemberOf", "GenericWrite")),
    ]
    ranking = surviving_hop_ranking(records)
    counts = {(h.source_id, h.target_id, h.label): h.count for h in ranking}
    assert counts[(SRC, MID, "MemberOf")] == 2
    assert counts[(MID, DST, "GenericWrite")] == 1
    assert counts[(MID, DST, "GenericAll")] == 1
    # Highest count first.
    assert ranking[0].label == "MemberOf"
    assert ranking[0].count == 2


def test_cli_text_report_hop_changes_ranking_and_verdict_first(capsys):
    code = main([str(BEFORE_DIR), str(AFTER_DIR)])
    assert code == 1
    out = capsys.readouterr().out
    lines = out.splitlines()
    assert lines[1].startswith("Verdict: NOT FIXED")
    # Dave survives by a new route; the GenericAll hop is the one removed.
    assert (
        "SERVICEDESK@EXAMPLE.LOCAL -GenericAll-> "
        "HELPDESKADMINS@EXAMPLE.LOCAL: removed" in out
    )
    assert (
        "DAVE@EXAMPLE.LOCAL -MemberOf-> "
        "SERVICEDESK@EXAMPLE.LOCAL: kept" in out
    )
    assert "all 2 hop(s) kept" in out  # Bob, matched by SID despite rename
    assert "Shared hops on surviving paths (before collection)" in out
    assert (
        "1 path(s): HELPDESKADMINS@EXAMPLE.LOCAL -AddMember-> "
        "DOMAIN ADMINS@EXAMPLE.LOCAL" in out
    )


def test_cli_json_hop_changes_and_surviving_hops(capsys):
    code = main([str(BEFORE_DIR), str(AFTER_DIR), "--json"])
    assert code == 1
    payload = json.loads(capsys.readouterr().out)

    by_status = {}
    for path in payload["paths"]:
        by_status.setdefault(path["status"], path)

    bob = by_status[STATUS_STILL]
    assert [h["change"] for h in bob["hop_changes"]] == ["kept", "kept"]
    # Before names in hop refs: the renamed group keeps its old name here.
    assert bob["hop_changes"][0]["target"]["name"] == "LEGACYOPS@EXAMPLE.LOCAL"
    assert bob["hop_changes"][0]["target"]["id"].endswith("-1203")

    dave = by_status[STATUS_REROUTED]
    assert [h["change"] for h in dave["hop_changes"]] == [
        "kept", "removed", "kept"]

    assert "hop_changes" not in by_status[STATUS_FIXED]
    assert "hop_changes" not in by_status[STATUS_NEW]

    hops = payload["surviving_hops"]
    assert all(h["count"] == 1 for h in hops)
    triples = {
        (h["source"]["name"], h["label"], h["target"]["name"]) for h in hops
    }
    assert (
        "SERVICEDESK@EXAMPLE.LOCAL",
        "GenericAll",
        "HELPDESKADMINS@EXAMPLE.LOCAL",
    ) in triples
    assert (
        "BOB@EXAMPLE.LOCAL",
        "MemberOf",
        "LEGACYOPS@EXAMPLE.LOCAL",
    ) in triples
    # Every hop ends at or passes through the high-value target id space.
    assert any(h["target"]["id"] == DA_SID for h in hops)
