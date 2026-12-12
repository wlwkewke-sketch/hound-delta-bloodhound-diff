"""Shortest attack paths to high-value targets, and the diff between them."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field

from hound_delta.parser import Collection, Edge, is_high_value

EDGE_DIFF_CAP = 1000

_CRITICAL_RIGHTS = {
    "GenericAll",
    "WriteDacl",
    "WriteOwner",
    "Owns",
    "AllExtendedRights",
    "AddMember",
    "AddSelf",
    "AddKeyCredentialLink",
    "DCSync",
}
_HIGH_RIGHTS = {
    "ForceChangePassword",
    "GenericWrite",
    "AllowedToAct",
    "AddAllowedToAct",
    "AllowedToDelegate",
    "AdminTo",
    "WriteSPN",
    "WriteGPLink",
    "AddChild",
    "ReadLAPSPassword",
    "SyncLAPSPassword",
    "WriteAccountRestrictions",
    "ReadGMSAPassword",
}

# Rights that grant no control of the target object. Read access does not
# let the holder act as the target, and a lone replication right is only
# half of the pair a domain controller uses, so neither is a usable hop
# toward a target on its own. (The pair together is DCSync, below.)
_NON_STEP_RIGHTS = {
    "GenericRead",
    "GetChanges",
    "GetChangesAll",
    "GetChangesInFilteredSet",
}
_REPLICATION_RIGHTS = {"GetChanges", "GetChangesAll", "GetChangesInFilteredSet"}
_REPLICATION_PAIR = {"GetChanges", "GetChangesAll"}

_RIGHT_MEANING = {
    "GenericAll": "full control over",
    "GenericWrite": "write access to (attributes) on",
    "WriteDacl": "the ability to rewrite the ACL on",
    "WriteOwner": "the ability to take ownership of",
    "Owns": "ownership of",
    "AddMember": "the ability to add members to",
    "ForceChangePassword": "the ability to force a password reset on",
    "AllowedToAct": "an AllowedToAct delegation entry on",
    "AddAllowedToAct": "the ability to set AllowedToAct delegation on",
    "SIDHistory": "a SID-history link into",
    "MemberOf": "membership in",
    "GenericRead": "read access to",
    "GetChanges": (
        "one half of the directory replication pair (GetChanges) on; alone "
        "it does not complete a replication"
    ),
    "GetChangesAll": (
        "one half of the directory replication pair (GetChangesAll) on; "
        "alone it does not complete a replication"
    ),
    "GetChangesInFilteredSet": "a filtered replication right on",
    "DCSync": (
        "both directory replication rights (GetChanges and GetChangesAll) on"
    ),
    "AllExtendedRights": "all extended rights on",
    "AddSelf": "the ability to add itself to",
    "AddKeyCredentialLink": "the ability to add a key credential to",
    "WriteSPN": "the ability to write service principal names on",
    "WriteGPLink": "the ability to write the GPO link on",
    "AddChild": "the ability to create child objects under",
    "ReadLAPSPassword": "the ability to read the LAPS password of",
    "SyncLAPSPassword": "the ability to replicate the LAPS password of",
    "WriteAccountRestrictions": (
        "the ability to write account restrictions (including resource-based "
        "delegation) on"
    ),
    "ReadGMSAPassword": "the ability to read the gMSA password of",
}

_RIGHT_FIX = {
    "GenericAll": "remove the GenericAll ACE held by {src} on {dst}",
    "GenericWrite": "remove the GenericWrite ACE held by {src} on {dst}",
    "WriteDacl": "remove the WriteDacl ACE held by {src} on {dst}",
    "WriteOwner": "remove the WriteOwner ACE held by {src} on {dst}",
    "AddMember": "remove the AddMember ACE held by {src} on {dst}",
    "ForceChangePassword": (
        "remove the ForceChangePassword ACE held by {src} on {dst}"
    ),
    "AllowedToAct": "remove {src} from AllowedToAct on {dst}",
    "SIDHistory": "review the SID-history entry from {src} into {dst}",
    "MemberOf": "remove {src} from group {dst} (or move the account out of it)",
    "GenericRead": "remove the GenericRead ACE held by {src} on {dst}",
    "AdminTo": "remove {src} from the local Administrators group on {dst}",
    "HasSession": (
        "end the session of {dst} on {src} and keep privileged accounts "
        "off lower-tier hosts"
    ),
    "AllowedToDelegate": "remove the AllowedToDelegate entry for {src} on {dst}",
    "CanRDP": "remove {src} from Remote Desktop Users on {dst}",
    "CanPSRemote": "remove {src} from Remote Management Users on {dst}",
    "ExecuteDCOM": "remove {src} from Distributed COM Users on {dst}",
    "GetChanges": "remove the GetChanges ACE held by {src} on {dst}",
    "GetChangesAll": "remove the GetChangesAll ACE held by {src} on {dst}",
    "GetChangesInFilteredSet": (
        "remove the GetChangesInFilteredSet ACE held by {src} on {dst}"
    ),
    "DCSync": (
        "remove both replication ACEs (GetChanges and GetChangesAll) held "
        "by {src} on {dst} unless {src} is a domain controller"
    ),
    "AllExtendedRights": "remove the AllExtendedRights ACE held by {src} on {dst}",
    "AddSelf": "remove the AddSelf ACE held by {src} on {dst}",
    "Owns": "move ownership of {dst} away from {src}",
    "AddKeyCredentialLink": (
        "remove the AddKeyCredentialLink ACE held by {src} on {dst}"
    ),
    "AddAllowedToAct": (
        "remove the AddAllowedToAct ACE held by {src} on {dst} and any "
        "AllowedToAct entry it created on {dst}"
    ),
    "WriteSPN": "remove the WriteSPN ACE held by {src} on {dst}",
    "WriteGPLink": "remove the WriteGPLink ACE held by {src} on {dst}",
    "AddChild": "remove the AddChild ACE held by {src} on {dst}",
    "ReadLAPSPassword": "remove the ReadLAPSPassword ACE held by {src} on {dst}",
    "SyncLAPSPassword": (
        "remove the replication rights (DS-Replication-Get-Changes and "
        "Get-Changes-In-Filtered-Set) held by {src} on {dst}"
    ),
    "WriteAccountRestrictions": (
        "remove the write on the User-Account-Restrictions property set held "
        "by {src} on {dst}"
    ),
    "ReadGMSAPassword": "remove the ReadGMSAPassword ACE held by {src} on {dst}",
}

STATUS_FIXED = "FIXED"
STATUS_STILL = "STILL PRESENT"
STATUS_REROUTED = "REROUTED"
STATUS_NEW = "NEW"


@dataclass
class RawPath:
    nodes: tuple[str, ...]
    edges: tuple[str, ...]

    @property
    def signature(self) -> tuple[tuple[str, ...], tuple[str, ...]]:
        return (self.nodes, self.edges)


@dataclass
class PathRecord:
    status: str
    severity: str
    source_id: str
    target_id: str
    nodes: tuple[str, ...]
    edge_labels: tuple[str, ...]
    before_nodes: tuple[str, ...] = ()
    before_edges: tuple[str, ...] = ()
    after_nodes: tuple[str, ...] = ()
    after_edges: tuple[str, ...] = ()
    before_beyond_max_length: bool = False
    after_beyond_max_length: bool = False

    @property
    def length(self) -> int:
        return max(len(self.edge_labels), 0)


@dataclass
class SurvivingHop:
    """One before-collection hop ranked by how many surviving
    (STILL PRESENT / REROUTED) before-paths use it."""

    source_id: str
    target_id: str
    label: str
    count: int


@dataclass
class DiffResult:
    before: Collection
    after: Collection
    before_targets: list[str]
    after_targets: list[str]
    paths: list[PathRecord]
    summary: dict[str, int]
    nodes_added: list[str]
    nodes_removed: list[str]
    nodes_renamed: list[dict[str, str]]
    edges_added: list[Edge]
    edges_removed: list[Edge]
    before_sources: list[str] = field(default_factory=list)
    after_sources: list[str] = field(default_factory=list)
    edges_truncated: bool = False
    paths_truncated: bool = False
    warnings: list[str] = field(default_factory=list)
    surviving_hops: list[SurvivingHop] = field(default_factory=list)
    # True totals behind the capped edge-diff lists, and the beyond-cap
    # path count over every record (before any --max-paths truncation),
    # so the report never presents a capped count as the real one.
    edges_added_total: int = 0
    edges_removed_total: int = 0
    beyond_max_length_count: int = 0


def resolve_node_ids(collection: Collection, values: list[str]) -> tuple[list[str], list[str]]:
    """Resolve explicit ids/names to node ids. Matching is exact (after trim/case).

    A name shared by more than one node is ambiguous and stays unresolved
    rather than silently picking one of them; use the SID instead.
    """
    resolved: list[str] = []
    unresolved: list[str] = []
    by_name: dict[str, set[str]] = {}
    for node in collection.nodes.values():
        by_name.setdefault(node.name.strip().upper(), set()).add(node.object_id)
    for value in values:
        text = value.strip()
        if not text:
            continue
        key = text.upper()
        node_id = collection.nodes.get(key).object_id if key in collection.nodes else None
        if node_id is None:
            hits = by_name.get(key, set())
            node_id = next(iter(hits)) if len(hits) == 1 else None
        if node_id is None:
            unresolved.append(value)
        elif node_id not in resolved:
            resolved.append(node_id)
    return resolved, unresolved


def select_targets(
    collection: Collection, explicit: list[str] | None
) -> tuple[list[str], list[str]]:
    warnings: list[str] = []
    if explicit:
        resolved, unresolved = resolve_node_ids(collection, explicit)
        for value in unresolved:
            warnings.append(
                f"{collection.label}: --target {value!r} not found or "
                "ambiguous, ignored"
            )
        return sorted(resolved), warnings
    targets = sorted(
        node.object_id for node in collection.nodes.values() if is_high_value(node)
    )
    return targets, warnings


def _account_is_enabled(node: object) -> bool:
    """False only when the export explicitly marks the account disabled."""
    props = getattr(node, "properties", {})
    if not isinstance(props, dict):
        return True
    lowered = {str(k).strip().lower(): v for k, v in props.items()}
    value = lowered.get("enabled")
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() not in {"false", "0", "no"}
    if isinstance(value, int):
        return value != 0
    return True


def select_sources(
    collection: Collection,
    explicit: list[str] | None,
    target_ids: set[str],
) -> tuple[list[str], list[str]]:
    warnings: list[str] = []
    if explicit:
        resolved, unresolved = resolve_node_ids(collection, explicit)
        for value in unresolved:
            warnings.append(
                f"{collection.label}: --from {value!r} not found or "
                "ambiguous, ignored"
            )
        sources = []
        for node_id in resolved:
            if node_id in target_ids:
                warnings.append(
                    f"{collection.label}: --from "
                    f"{collection.node_name(node_id)!r} is a target, "
                    "ignored as a source"
                )
            else:
                sources.append(node_id)
        return sorted(sources), warnings
    sources = sorted(
        node.object_id
        for node in collection.nodes.values()
        if node.node_type == "User"
        and node.object_id not in target_ids
        and _account_is_enabled(node)
    )
    return sources, warnings


_TOP_RIGHTS = {
    "GenericAll",
    "WriteDacl",
    "WriteOwner",
    "Owns",
    "AllExtendedRights",
    "DCSync",
}


def _edge_rank(label: str) -> int:
    # Tie-break for parallel edges between the same pair of nodes: the
    # path shows the strongest right, not whichever sorts first by name
    # (WriteDacl must not lose to GenericRead merely by alphabet).
    if label in _TOP_RIGHTS:
        return 0
    if label in _CRITICAL_RIGHTS:
        return 1
    if label in _HIGH_RIGHTS:
        return 2
    if label == "MemberOf":
        return 3
    if label in {"CanRDP", "CanPSRemote", "ExecuteDCOM"}:
        return 4
    if label.startswith("Trust"):
        return 5
    return 6


def _merged_edges(collection: Collection) -> dict[tuple[str, str], str]:
    """One label per (source, target) pair for path purposes.

    Parallel ACEs between the same pair collapse to the strongest right
    (WriteDacl must not lose to GenericRead merely by alphabet), except
    that GetChanges plus GetChangesAll held by the same principal on the
    same object combine into a single DCSync hop: together they are the
    pair a domain controller uses to replicate, while either one alone
    (and GenericRead) grants no control of the target and is not a step
    toward it. The raw ACEs still appear in the edge diff.
    """
    grouped: dict[tuple[str, str], set[str]] = {}
    for edge in collection.edges:
        grouped.setdefault((edge.source, edge.target), set()).add(edge.label)
    merged: dict[tuple[str, str], str] = {}
    for pair, labels in grouped.items():
        step_labels = {label for label in labels if label not in _NON_STEP_RIGHTS}
        if _REPLICATION_PAIR <= labels and not (step_labels & _TOP_RIGHTS):
            # The pair is a DCSync step in its own right, so it competes
            # with any other right on the same pair instead of being
            # hidden by one (and outranks GenericWrite). It does not
            # displace an existing top right such as GenericAll, which
            # stays the label (and severity) it had on its own.
            step_labels.add("DCSync")
        if step_labels:
            merged[pair] = min(
                step_labels, key=lambda label: (_edge_rank(label), label)
            )
    return merged


def _merged_adjacency(
    collection: Collection,
) -> tuple[dict[str, list[tuple[str, str]]], dict[str, list[tuple[str, str]]]]:
    forward: dict[str, list[tuple[str, str]]] = {}
    reverse: dict[str, list[tuple[str, str]]] = {}
    for (source, target), label in _merged_edges(collection).items():
        forward.setdefault(source, []).append((target, label))
        reverse.setdefault(target, []).append((source, label))
    for neighbours in forward.values():
        neighbours.sort(key=lambda item: (item[0], _edge_rank(item[1]), item[1]))
    for neighbours in reverse.values():
        neighbours.sort(key=lambda item: (item[0], _edge_rank(item[1]), item[1]))
    return forward, reverse


def _paths_by_target(
    collection: Collection,
    by_target: dict[str, set[str]],
    max_length: int | None,
) -> dict[tuple[str, str], RawPath]:
    """One shortest path per (source, target) pair, by reverse BFS per target.

    Reverse BFS from a target settles every source that can reach it in
    one pass, where a forward search from each source repeats the same
    neighbourhood for every account (most of which reach nothing). The
    path for a pair is then rebuilt forward, taking the smallest next
    node that still lies on a shortest route.
    """
    forward, reverse = _merged_adjacency(collection)
    found: dict[tuple[str, str], RawPath] = {}
    for target_id, sources_needed in by_target.items():
        dist: dict[str, int] = {target_id: 0}
        remaining = {s for s in sources_needed if s != target_id}
        queue: deque[str] = deque([target_id])
        while queue and remaining:
            current = queue.popleft()
            distance = dist[current]
            if max_length is not None and distance >= max_length:
                continue
            for previous, _label in reverse.get(current, []):
                if previous in dist:
                    continue
                dist[previous] = distance + 1
                queue.append(previous)
                remaining.discard(previous)
        for source_id in sorted(sources_needed):
            if source_id == target_id or source_id not in dist:
                continue
            nodes: list[str] = [source_id]
            labels: list[str] = []
            cursor = source_id
            steps = dist[source_id]
            while steps > 0:
                advanced = False
                for neighbour, label in forward.get(cursor, []):
                    if dist.get(neighbour) == steps - 1:
                        nodes.append(neighbour)
                        labels.append(label)
                        cursor = neighbour
                        steps -= 1
                        advanced = True
                        break
                if not advanced:
                    break
            if steps == 0 and cursor == target_id:
                found[(source_id, target_id)] = RawPath(
                    nodes=tuple(nodes), edges=tuple(labels)
                )
    return found


def find_shortest_paths(
    collection: Collection,
    source_ids: list[str],
    target_ids: set[str],
    max_length: int,
) -> dict[tuple[str, str], RawPath]:
    """One shortest path per (source, target) pair, bounded by max_length."""
    by_target = {
        target_id: {s for s in source_ids if s != target_id}
        for target_id in sorted(target_ids)
    }
    return _paths_by_target(collection, by_target, max_length)


def _confirm_paths(
    collection: Collection, keys: list[tuple[str, str]]
) -> dict[tuple[str, str], RawPath]:
    """Shortest path (any length) for each (source, target) key that has one.

    Used to confirm a pair that is absent within ``--max-length`` on one
    side: the pair is only fixed (or new) when no path exists at any
    length, not merely none within the cap.
    """
    by_target: dict[str, set[str]] = {}
    for source_id, target_id in keys:
        by_target.setdefault(target_id, set()).add(source_id)
    return _paths_by_target(collection, by_target, None)


def severity_for(edge_labels: tuple[str, ...]) -> str:
    if not edge_labels:
        return "LOW"
    if set(edge_labels) <= _REPLICATION_RIGHTS:
        # A lone replication half (or the filtered-set right) replicates
        # nothing without its pair; the pair arrives here as DCSync.
        return "LOW"
    length = len(edge_labels)
    if length == 1 and edge_labels[0] == "MemberOf":
        # Already a direct member of the target group.
        return "CRITICAL"
    if any(label in _CRITICAL_RIGHTS for label in edge_labels):
        return "CRITICAL" if length == 1 else "HIGH"
    if any(label in _HIGH_RIGHTS for label in edge_labels):
        return "HIGH" if length <= 2 else "MEDIUM"
    return "MEDIUM" if length <= 2 else "LOW"


def _hop_phrase(src_name: str, label: str, dst_name: str) -> str:
    if label == "MemberOf":
        return f"{src_name} is a member of {dst_name}"
    if label == "HasSession":
        return f"{dst_name} was signed on to {src_name} when the collection ran"
    if label == "AdminTo":
        return f"{src_name} is a local administrator on {dst_name}"
    if label == "AllowedToDelegate":
        return f"{src_name} has an AllowedToDelegate entry for {dst_name}"
    if label == "CanRDP":
        return f"{src_name} may sign on to {dst_name} via Remote Desktop"
    if label == "CanPSRemote":
        return f"{src_name} may open PowerShell remoting sessions on {dst_name}"
    if label == "ExecuteDCOM":
        return f"{src_name} may activate DCOM objects on {dst_name}"
    if label.startswith("Trust"):
        return f"{src_name} reaches {dst_name} over a domain trust ({label})"
    meaning = _RIGHT_MEANING.get(label)
    if meaning:
        return f"{src_name} holds {label} over {dst_name} ({meaning} it)"
    return f"{src_name} reaches {dst_name} via {label}"


def explain_chain(
    collection: Collection, nodes: tuple[str, ...], edge_labels: tuple[str, ...]
) -> str:
    if len(nodes) < 2:
        return ""
    phrases = [
        _hop_phrase(
            collection.node_name(nodes[index]),
            edge_labels[index],
            collection.node_name(nodes[index + 1]),
        )
        for index in range(len(edge_labels))
    ]
    return "; ".join(phrases) + "."


def remediation_for(
    collection: Collection, nodes: tuple[str, ...], edge_labels: tuple[str, ...]
) -> str:
    fixes: list[str] = []
    for index, label in enumerate(edge_labels):
        if index + 1 >= len(nodes):
            break
        src_name = collection.node_name(nodes[index])
        dst_name = collection.node_name(nodes[index + 1])
        if label.startswith("Trust"):
            fix = f"review the trust relationship between {src_name} and {dst_name}"
        elif label in _RIGHT_FIX:
            fix = _RIGHT_FIX[label].format(src=src_name, dst=dst_name)
        else:
            fix = f"remove the {label} relationship from {src_name} to {dst_name}"
        if fix not in fixes:
            fixes.append(fix)
    if fixes:
        fix_text = "; then ".join(fixes)
    else:
        fix_text = "remove the weakest hop in the chain"
    return fix_text[0].upper() + fix_text[1:] + "."


def hop_changes(
    before_nodes: tuple[str, ...],
    before_edges: tuple[str, ...],
    after: Collection,
) -> list[dict[str, object]]:
    """Annotate each hop of a before path against the later collection.

    Matching is by SID pair and label, so a renamed node still counts as
    kept. ``kept`` means the same right on the same pair exists later
    (for a synthesized DCSync hop, both replication rights present counts
    as kept); ``replaced`` means the pair still has a right but not the
    same one, reported under ``after_labels`` with the merged step label
    a path through that pair would use now; ``removed`` means the pair
    has no edge at all later.
    """
    raw: dict[tuple[str, str], set[str]] = {}
    for edge in after.edges:
        raw.setdefault((edge.source, edge.target), set()).add(edge.label)
    merged = _merged_edges(after)
    changes: list[dict[str, object]] = []
    for index, label in enumerate(before_edges):
        if index + 1 >= len(before_nodes):
            break
        source_id = before_nodes[index]
        target_id = before_nodes[index + 1]
        pair = (source_id, target_id)
        if label in raw.get(pair, set()) or merged.get(pair) == label:
            change = "kept"
            after_labels: list[str] = [label]
        elif pair in raw:
            change = "replaced"
            after_labels = (
                [merged[pair]] if pair in merged else sorted(raw[pair])
            )
        else:
            change = "removed"
            after_labels = []
        changes.append({
            "source_id": source_id,
            "target_id": target_id,
            "label": label,
            "change": change,
            "after_labels": after_labels,
        })
    return changes


def surviving_hop_ranking(records: list[PathRecord]) -> list[SurvivingHop]:
    """Rank before-path hops by how many surviving paths use each hop.

    Only STILL PRESENT and REROUTED records count (the paths that
    survived the fix, in their before form), so the ranking answers
    "which hops do the paths that are still there share?" Counts cover
    every record passed in; callers compute this before any emit cap.
    """
    counts: dict[tuple[str, str, str], int] = {}
    for record in records:
        if record.status not in (STATUS_STILL, STATUS_REROUTED):
            continue
        nodes = record.before_nodes or record.nodes
        labels = record.before_edges or record.edge_labels
        for index, label in enumerate(labels):
            if index + 1 >= len(nodes):
                break
            key = (nodes[index], nodes[index + 1], label)
            counts[key] = counts.get(key, 0) + 1
    ranking = [
        SurvivingHop(source_id=src, target_id=dst, label=label, count=count)
        for (src, dst, label), count in counts.items()
    ]
    ranking.sort(key=lambda hop: (-hop.count, hop.source_id,
                                  hop.target_id, hop.label))
    return ranking


def _classify(
    before_map: dict[tuple[str, str], RawPath],
    after_map: dict[tuple[str, str], RawPath],
    before_beyond: set[tuple[str, str]],
    after_beyond: set[tuple[str, str]],
) -> list[PathRecord]:
    records: list[PathRecord] = []
    for key in sorted(set(before_map) | set(after_map)):
        source_id, target_id = key
        before_path = before_map.get(key)
        after_path = after_map.get(key)
        common = {
            "source_id": source_id,
            "target_id": target_id,
            "before_beyond_max_length": key in before_beyond,
            "after_beyond_max_length": key in after_beyond,
        }
        if before_path and after_path:
            status = (
                STATUS_STILL
                if before_path.signature == after_path.signature
                else STATUS_REROUTED
            )
            record = PathRecord(
                status=status,
                severity=severity_for(after_path.edges),
                nodes=after_path.nodes,
                edge_labels=after_path.edges,
                before_nodes=before_path.nodes,
                before_edges=before_path.edges,
                after_nodes=after_path.nodes,
                after_edges=after_path.edges,
                **common,
            )
        elif before_path:
            record = PathRecord(
                status=STATUS_FIXED,
                severity=severity_for(before_path.edges),
                nodes=before_path.nodes,
                edge_labels=before_path.edges,
                before_nodes=before_path.nodes,
                before_edges=before_path.edges,
                **common,
            )
        else:
            assert after_path is not None
            record = PathRecord(
                status=STATUS_NEW,
                severity=severity_for(after_path.edges),
                nodes=after_path.nodes,
                edge_labels=after_path.edges,
                after_nodes=after_path.nodes,
                after_edges=after_path.edges,
                **common,
            )
        records.append(record)
    return records


def diff_collections(
    before: Collection,
    after: Collection,
    *,
    targets: list[str] | None = None,
    sources: list[str] | None = None,
    max_length: int = 5,
    max_paths: int = 2000,
) -> DiffResult:
    """Diff two collections. ``targets``/``sources`` are explicit id/name lists."""
    warnings: list[str] = []
    if targets:
        # A name is a lookup key into a SID: resolve it on either side,
        # then keep the resolved SID on each side where that SID is
        # present. A renamed target therefore resolves on both sides,
        # while a deleted one stays absent from the side that lost it.
        # The cross-side carry below is per target value (see there).
        before_resolved, before_unresolved = resolve_node_ids(before, targets)
        after_resolved, after_unresolved = resolve_node_ids(after, targets)
        before_ids = set(before_resolved)
        after_ids = set(after_resolved)
        # Carry a SID resolved on one side to the other only when that
        # same value did not resolve to a different SID there: if the
        # name now belongs to a recreated object, the renamed original
        # must not be reported still present under the reused name.
        for value in targets:
            before_value, _ = resolve_node_ids(before, [value])
            after_value, _ = resolve_node_ids(after, [value])
            if before_value and not after_value:
                after_ids.update(before_value)
            if after_value and not before_value:
                before_ids.update(after_value)
        before_target_ids = sorted(
            node_id for node_id in before_ids if node_id in before.nodes
        )
        after_target_ids = sorted(
            node_id for node_id in after_ids if node_id in after.nodes
        )
        for collection, unresolved in (
            (before, before_unresolved),
            (after, after_unresolved),
        ):
            other_unresolved = (
                after_unresolved if collection is before else before_unresolved
            )
            for value in unresolved:
                if value in other_unresolved:
                    warnings.append(
                        f"{collection.label}: --target {value!r} not found or "
                        "ambiguous, ignored"
                    )
    else:
        before_target_ids, target_warn = select_targets(before, targets)
        warnings.extend(target_warn)
        after_target_ids, target_warn = select_targets(after, targets)
        warnings.extend(target_warn)
    before_source_ids, source_warn = select_sources(
        before, sources, set(before_target_ids)
    )
    warnings.extend(source_warn)
    after_source_ids, source_warn = select_sources(after, sources, set(after_target_ids))
    warnings.extend(source_warn)

    before_map = find_shortest_paths(
        before, before_source_ids, set(before_target_ids), max_length
    )
    after_map = find_shortest_paths(
        after, after_source_ids, set(after_target_ids), max_length
    )

    # A pair found within --max-length on one side and missing on the
    # other is not yet fixed (or new): it may survive on the other side by
    # a longer route. Confirm exhaustively before claiming either, and
    # report a longer surviving route as rerouted, flagged as beyond the
    # cap. Fixed therefore means no path at any length in the later
    # collection (and new means none at any length in the earlier one).
    before_beyond: set[tuple[str, str]] = set()
    after_beyond: set[tuple[str, str]] = set()
    fixed_candidates = [key for key in before_map if key not in after_map]
    for key, path in _confirm_paths(after, fixed_candidates).items():
        # With explicit targets, a pair is confirmed only to a target
        # on the confirming side: a renamed original whose old name a
        # new object took is not still present under that name.
        if targets and key[1] not in after_target_ids:
            continue
        # With default sources a disabled account is not a source on
        # that side, so a confirmed path for it must not resurrect it:
        # disabling the account between collections reads as fixed.
        # An explicit --from names the account, disabled or not.
        if not sources:
            source_node = after.nodes.get(key[0])
            if source_node is not None and not _account_is_enabled(source_node):
                continue
        after_map[key] = path
        if len(path.edges) > max_length:
            after_beyond.add(key)
    new_candidates = [key for key in after_map if key not in before_map]
    for key, path in _confirm_paths(before, new_candidates).items():
        if targets and key[1] not in before_target_ids:
            continue
        # Same disabled-source rule on the earlier side.
        if not sources:
            source_node = before.nodes.get(key[0])
            if source_node is not None and not _account_is_enabled(source_node):
                continue
        before_map[key] = path
        if len(path.edges) > max_length:
            before_beyond.add(key)

    records = _classify(before_map, after_map, before_beyond, after_beyond)

    # Counts cover every record, before the emit cap is applied, so the
    # summary and the exit code stay right when the list is truncated.
    summary = {
        STATUS_FIXED: sum(1 for r in records if r.status == STATUS_FIXED),
        STATUS_STILL: sum(1 for r in records if r.status == STATUS_STILL),
        STATUS_REROUTED: sum(1 for r in records if r.status == STATUS_REROUTED),
        STATUS_NEW: sum(1 for r in records if r.status == STATUS_NEW),
        "before_paths": len(before_map),
        "after_paths": len(after_map),
        "before_targets": len(before_target_ids),
        "after_targets": len(after_target_ids),
    }

    # Rank shared hops on the surviving paths before the emit cap, for
    # the same reason the summary counts every record.
    surviving_hops = surviving_hop_ranking(records)
    beyond_count = sum(
        1
        for record in records
        if record.before_beyond_max_length or record.after_beyond_max_length
    )

    paths_truncated = False
    if len(records) > max_paths:
        records = records[:max_paths]
        paths_truncated = True
        warnings.append(
            f"path list truncated to {max_paths} record(s); "
            "raise --max-paths or narrow --from/--target"
        )

    before_node_ids = set(before.nodes)
    after_node_ids = set(after.nodes)
    renamed: list[dict[str, str]] = []
    for node_id in sorted(before_node_ids & after_node_ids):
        before_node = before.nodes[node_id]
        after_node = after.nodes[node_id]
        if (
            before_node.name.strip().upper() != after_node.name.strip().upper()
            and not before_node.stub
            and not after_node.stub
            and not node_id.startswith("NAME:")
        ):
            renamed.append(
                {
                    "id": node_id,
                    "before_name": before_node.name,
                    "after_name": after_node.name,
                }
            )

    added_edges = sorted(
        after.edges - before.edges, key=lambda e: (e.source, e.target, e.label)
    )
    removed_edges = sorted(
        before.edges - after.edges, key=lambda e: (e.source, e.target, e.label)
    )
    edges_truncated = len(added_edges) > EDGE_DIFF_CAP or len(removed_edges) > EDGE_DIFF_CAP

    return DiffResult(
        before=before,
        after=after,
        before_targets=before_target_ids,
        after_targets=after_target_ids,
        paths=records,
        summary=summary,
        nodes_added=sorted(after_node_ids - before_node_ids),
        nodes_removed=sorted(before_node_ids - after_node_ids),
        nodes_renamed=renamed,
        edges_added=added_edges[:EDGE_DIFF_CAP],
        edges_removed=removed_edges[:EDGE_DIFF_CAP],
        before_sources=before_source_ids,
        after_sources=after_source_ids,
        edges_truncated=edges_truncated,
        paths_truncated=paths_truncated,
        warnings=warnings,
        surviving_hops=surviving_hops,
        edges_added_total=len(added_edges),
        edges_removed_total=len(removed_edges),
        beyond_max_length_count=beyond_count,
    )
