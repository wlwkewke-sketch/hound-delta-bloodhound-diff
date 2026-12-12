"""Read SharpHound/BloodHound collection JSON into one internal model.

Supported inputs (documented in the README):

- A folder of collection files, one or more files directly, or a zip
  archive of collection files (as downloaded from BloodHound CE).
- Each file is an object with a ``data`` array and an optional ``meta``
  object (``meta.type`` names the entry kind), or a bare JSON array.
- Legacy PascalCase keys (``ObjectIdentifier``, ``Properties``,
  ``PrincipalSID``, ``RightName`` ...) and camelCase /
  lower-case keys (``objectIdentifier``, ``objectId``, ``properties``,
  ``principalSid``, ``rightName`` ...) are both accepted. Key lookup is
  case-insensitive; unknown fields are ignored.
- Entry kinds are taken from ``meta.type``, then the file name, then
  per-entry hints (``ObjectType``, a ``Members`` list, a ``Trusts`` list).
- Ref lists wrapped as ``{"Collected": ..., "Results": [...]}`` (Sessions,
  and local-group lists in some exports) are unwrapped.
- Sessions are modelled as ``HasSession`` edges (computer -> user), both
  embedded under a computer entry's ``Sessions.Results`` and in standalone
  sessions files. Standalone trusts files and other unmodelled kinds are
  skipped with one warning per file.
- A graph export object with ``nodes`` and ``edges`` arrays is also
  accepted as a single-file input.

Edges built: group membership (``Members``, ``MemberOf``, primary group),
ACE rights (principal -> object), local group rights on computers
(``LocalAdmins`` -> ``AdminTo``, ``RemoteDesktopUsers`` -> ``CanRDP``,
``PSRemoteUsers`` -> ``CanPSRemote``, ``DCOMUsers`` -> ``ExecuteDCOM``, all
principal -> computer), ``AllowedToAct`` (listed principal -> computer),
``AllowedToDelegate`` (principal -> computer), sessions (computer ->
user), SID history (object -> the object whose SID it carries) and domain
trusts (trusted domain -> trusting domain, from the trust direction).
``SPNTargets`` are not traversed: they describe where a service account
has a service, not a privilege step toward a target. Accounts are also
linked to Everyone and Authenticated Users (and domain users to their
Domain Users group) when an edge from such an implicit principal is
present, since that membership is never listed in an export.
"""

from __future__ import annotations

import json
import re
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

MAX_FILE_BYTES = 250_000_000

_ID_KEYS = (
    "objectidentifier",
    "objectid",
    "object_id",
    "principalobjectidentifier",
    "id",
    "sid",
)
_PRINCIPAL_KEYS = (
    "principalsid",
    "principalid",
    "principalobjectidentifier",
    "objectidentifier",
    "objectid",
    "id",
    "sid",
)
_RIGHT_KEYS = ("rightname", "right", "rights")
_TYPE_KEYS = ("objecttype", "principaltype", "type", "kind")
_NAME_SYNTHETIC_PREFIX = "NAME:"

_CANONICAL_RIGHTS = {
    "genericall": "GenericAll",
    "genericwrite": "GenericWrite",
    "genericread": "GenericRead",
    "writedacl": "WriteDacl",
    "writeowner": "WriteOwner",
    "owns": "Owns",
    "addmember": "AddMember",
    "forcechangepassword": "ForceChangePassword",
    "addself": "AddSelf",
    "addkeycredentiallink": "AddKeyCredentialLink",
    "addallowedtoact": "AddAllowedToAct",
    "readlapspassword": "ReadLAPSPassword",
    "synclapspassword": "SyncLAPSPassword",
    "writeaccountrestrictions": "WriteAccountRestrictions",
    "readgmsapassword": "ReadGMSAPassword",
    "allextendedrights": "AllExtendedRights",
    "writespn": "WriteSPN",
    "writegplink": "WriteGPLink",
    "addchild": "AddChild",
    "getchanges": "GetChanges",
    "getchangesall": "GetChangesAll",
    "getchangesinfilteredset": "GetChangesInFilteredSet",
    "dcsync": "DCSync",
    # Edge kinds as they appear in graph exports, which may camelCase
    # them where collection files use ACE right names.
    "memberof": "MemberOf",
    "hassession": "HasSession",
    "adminto": "AdminTo",
    "canrdp": "CanRDP",
    "canpsremote": "CanPSRemote",
    "executedcom": "ExecuteDCOM",
    "allowedtoact": "AllowedToAct",
    "allowedtodelegate": "AllowedToDelegate",
    "sidhistory": "SIDHistory",
}

_SID_RE = re.compile(r"^S-\d+(?:-\d+)+$")
_UUID_RE = re.compile(
    r"^[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}$"
)

_TIER0_GROUP_NAMES = {"DOMAIN ADMINS", "ENTERPRISE ADMINS", "SCHEMA ADMINS"}
_TIER0_RID_SUFFIXES = ("-512", "-518", "-519")


class CollectionError(ValueError):
    """Raised when no usable collection data can be read."""


@dataclass
class Node:
    object_id: str
    name: str
    node_type: str = "Unknown"
    domain: str = ""
    properties: dict[str, object] = field(default_factory=dict)
    stub: bool = False

    @property
    def display_name(self) -> str:
        return self.name or self.object_id


@dataclass(frozen=True)
class Edge:
    source: str
    target: str
    label: str


@dataclass
class Collection:
    label: str
    files: list[str] = field(default_factory=list)
    nodes: dict[str, Node] = field(default_factory=dict)
    edges: set[Edge] = field(default_factory=set)
    warnings: list[str] = field(default_factory=list)
    skipped_entries: int = 0
    duplicate_entries: int = 0
    self_loop_edges: int = 0
    skipped_trust_edges: int = 0
    skipped_session_entries: int = 0

    def node_name(self, object_id: str) -> str:
        node = self.nodes.get(object_id)
        return node.display_name if node else object_id

    def node_type(self, object_id: str) -> str:
        node = self.nodes.get(object_id)
        return node.node_type if node else "Unknown"

    def stats(self) -> dict[str, object]:
        by_type: dict[str, int] = {}
        stub_count = 0
        for node in self.nodes.values():
            by_type[node.node_type] = by_type.get(node.node_type, 0) + 1
            if node.stub:
                stub_count += 1
        return {
            "label": self.label,
            "files": list(self.files),
            "nodes": len(self.nodes),
            "nodes_by_type": dict(sorted(by_type.items())),
            "stub_nodes": stub_count,
            "edges": len(self.edges),
            "skipped_entries": self.skipped_entries,
            "duplicate_entries": self.duplicate_entries,
            "skipped_trust_edges": self.skipped_trust_edges,
            "skipped_session_entries": self.skipped_session_entries,
        }


def _lower_map(value: object) -> dict[str, object]:
    if not isinstance(value, dict):
        return {}
    return {str(key).strip().lower(): item for key, item in value.items()}


def _ci_get(mapping: dict[str, object], *keys: str) -> object:
    for key in keys:
        if key in mapping:
            return mapping[key]
    return None


_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]+")


def _as_text(value: object) -> str:
    if isinstance(value, str):
        # Control characters (newlines included) never legitimately appear
        # in an id, name, type or right; flatten them so a crafted value
        # cannot inject extra lines into the human-readable report. Lone
        # surrogates (from JSON \u escapes) cannot be encoded on output
        # either, so replace those too.
        text = _CONTROL_RE.sub(" ", value).strip()
        if any(0xD800 <= ord(char) <= 0xDFFF for char in text):
            text = "".join(
                "\ufffd" if 0xD800 <= ord(char) <= 0xDFFF else char for char in text
            )
        return text
    return ""


def normalize_node_id(value: object) -> str:
    if isinstance(value, bool):
        return ""
    if isinstance(value, int):
        # Graph exports use integer ids; AD collection files use SID strings.
        return str(value)
    text = _as_text(value)
    return text.upper() if text else ""


def canonical_right(value: object) -> str:
    text = _as_text(value)
    return _CANONICAL_RIGHTS.get(text.lower(), text)


_KIND_TOKENS = {
    "user": "User",
    "users": "User",
    "group": "Group",
    "groups": "Group",
    "computer": "Computer",
    "computers": "Computer",
    "domain": "Domain",
    "domains": "Domain",
    "trust": "Trusts",
    "trusts": "Trusts",
    "session": "Sessions",
    "sessions": "Sessions",
}


def kind_from_text(text: str) -> str:
    # Exact tokens only, last token first: "collection_users" is a users
    # file, but "gpolocalgroup" must not read as a group file.
    tokens = [token for token in re.split(r"[^a-z]+", text.lower()) if token]
    for token in reversed(tokens):
        if token in _KIND_TOKENS:
            return _KIND_TOKENS[token]
    return ""


def _is_truthy(value: object) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in {"true", "1", "yes"}
    return bool(value)


def is_high_value(node: Node) -> bool:
    """True for Tier-0 style targets: flagged high-value, DA-class groups."""
    props = node.properties
    if _is_truthy(props.get("highvalue")) or _is_truthy(props.get("ishighvalue")):
        return True
    if _is_truthy(props.get("isda")):
        return True
    if node.node_type in {"Group", "Unknown"}:
        if any(node.object_id.endswith(suffix) for suffix in _TIER0_RID_SUFFIXES):
            return True
        base_name = node.name.split("@", 1)[0].strip().upper()
        if base_name in _TIER0_GROUP_NAMES:
            return True
    return False


def _ref_id_and_type(item: object) -> tuple[str, str]:
    """Extract (node id, type hint) from an edge reference entry."""
    if isinstance(item, str):
        text = item.strip()
        if not text:
            return "", ""
        # Bare SIDs and UUIDs keep their id; other bare strings are names,
        # resolved against real node names after all files are read. The
        # patterns are anchored: a host or group called e.g. "DEAD-BEEF"
        # is a name, not an id.
        upper = text.upper()
        if _SID_RE.match(upper) or _UUID_RE.match(upper):
            return upper, ""
        return _NAME_SYNTHETIC_PREFIX + upper, ""
    if isinstance(item, dict):
        lowered = _lower_map(item)
        ref_id = normalize_node_id(_ci_get(lowered, *_ID_KEYS))
        type_hint = _normalize_type(_as_text(_ci_get(lowered, *_TYPE_KEYS)))
        if ref_id:
            return ref_id, type_hint
        name = _as_text(_ci_get(lowered, "name", "displayname"))
        if name:
            return _NAME_SYNTHETIC_PREFIX + name.upper(), type_hint
    return "", ""


def _normalize_type(value: str) -> str:
    kind = kind_from_text(value)
    if kind in {"User", "Group", "Computer", "Domain"}:
        return kind
    return value.strip().capitalize() if value.strip() else ""


def _as_ref_list(value: object) -> list[object]:
    if isinstance(value, list):
        return value
    if isinstance(value, dict):
        # Some collectors wrap a ref list as {"Collected": ..., "Results":
        # [...]} (Sessions always; local-group lists in some exports).
        # Unwrap it; a dict with a Collected flag and no Results is empty.
        lowered = _lower_map(value)
        for key in ("results", "result", "data", "items"):
            inner = lowered.get(key)
            if isinstance(inner, list):
                return inner
        if "collected" in lowered:
            return []
        return [value]
    if isinstance(value, str):
        return [value] if value.strip() else []
    return []


def _field(
    lowered: dict[str, object], props: dict[str, object], *keys: str
) -> object:
    value = _ci_get(lowered, *keys)
    if value is not None:
        return value
    return _ci_get(props, *keys) if props else None


_SESSION_USER_ID_KEYS = (
    "usersid",
    "userobjectidentifier",
    "userid",
    "principalsid",
)
_SESSION_USER_NAME_KEYS = ("username", "userprincipalname", "user")
_SESSION_COMPUTER_ID_KEYS = (
    "computersid",
    "computerobjectidentifier",
    "computerid",
)
_SESSION_COMPUTER_NAME_KEYS = ("computername", "computerprincipalname", "computer")


def _session_ref(
    mapping: dict[str, object], id_keys: tuple[str, ...], name_keys: tuple[str, ...]
) -> str:
    ref_id = normalize_node_id(_ci_get(mapping, *id_keys))
    if ref_id:
        return ref_id
    name = _as_text(_ci_get(mapping, *name_keys))
    if name:
        return _NAME_SYNTHETIC_PREFIX + name.upper()
    return ""


def _session_ids(mapping: dict[str, object]) -> tuple[str, str]:
    """(computer id, user id) from one session record, "" when absent."""
    computer_id = _session_ref(
        mapping, _SESSION_COMPUTER_ID_KEYS, _SESSION_COMPUTER_NAME_KEYS
    )
    if not computer_id and isinstance(mapping.get("computer"), (dict, str)):
        computer_id, _ = _ref_id_and_type(mapping["computer"])
    user_id = _session_ref(mapping, _SESSION_USER_ID_KEYS, _SESSION_USER_NAME_KEYS)
    if not user_id and isinstance(mapping.get("user"), (dict, str)):
        user_id, _ = _ref_id_and_type(mapping["user"])
    return computer_id, user_id


# Trust direction is relative to the domain carrying the trust entry:
# Outbound means that domain trusts the listed domain, Inbound means the
# listed domain trusts it. Only the named forms are accepted: numeric
# forms use different bases in different collectors (LDAP 1/2/3 in some,
# a 0-based enum in others), so guessing at a number can reverse an edge.
_TRUST_DIRECTIONS = {
    "inbound": "Inbound",
    "outbound": "Outbound",
    "bidirectional": "Bidirectional",
}


def _trust_direction_name(value: object) -> str:
    if isinstance(value, bool):
        return ""
    return _TRUST_DIRECTIONS.get(_as_text(value).strip().lower(), "")


def _ensure_node(
    collection: Collection,
    object_id: str,
    type_hint: str = "",
    name: str = "",
) -> Node:
    node = collection.nodes.get(object_id)
    if node is None:
        node = Node(
            object_id=object_id,
            name=name or object_id,
            node_type=type_hint or "Unknown",
            stub=True,
        )
        collection.nodes[object_id] = node
    elif node.stub:
        if type_hint and node.node_type == "Unknown":
            node.node_type = type_hint
        if name and node.name == object_id:
            node.name = name
    return node


def _add_edge(
    collection: Collection,
    source: str,
    target: str,
    label: str,
    source_type: str = "",
    target_type: str = "",
) -> None:
    source = normalize_node_id(source)
    target = normalize_node_id(target)
    if not source or not target or not label:
        return
    if source == target:
        collection.self_loop_edges += 1
        return
    _ensure_node(collection, source, source_type)
    _ensure_node(collection, target, target_type)
    collection.edges.add(Edge(source=source, target=target, label=label))


def _entry_properties(entry: dict[str, object]) -> dict[str, object]:
    lowered = _lower_map(entry)
    raw_props = _ci_get(lowered, "properties", "props", "attributes")
    props: dict[str, object] = {}
    if isinstance(raw_props, dict):
        props = {str(k).strip().lower(): v for k, v in raw_props.items()}
    # Graph exports sometimes carry the high-value flags at the top level
    # instead of inside Properties.
    for key in ("highvalue", "ishighvalue", "isda"):
        if key in lowered and key not in props:
            props[key] = lowered[key]
    return props


def _parse_entry(
    collection: Collection,
    entry: object,
    kind_hint: str,
    file_label: str,
) -> None:
    if not isinstance(entry, dict):
        collection.skipped_entries += 1
        return
    lowered = _lower_map(entry)
    props = _entry_properties(entry)

    object_id = normalize_node_id(_ci_get(lowered, *_ID_KEYS))
    if not object_id:
        object_id = normalize_node_id(_ci_get(props, "sid", "objectidentifier", "id"))
    name = (
        _as_text(_ci_get(props, "name"))
        or _as_text(_ci_get(lowered, "name"))
        or _as_text(_ci_get(props, "displayname"))
        or _as_text(_ci_get(lowered, "displayname", "label"))
    )
    if not object_id and name:
        object_id = _NAME_SYNTHETIC_PREFIX + name.upper()
    if not object_id:
        collection.skipped_entries += 1
        return

    node_type = (
        kind_hint
        or _normalize_type(_as_text(_ci_get(lowered, *_TYPE_KEYS)))
        or _normalize_type(_as_text(_ci_get(props, *_TYPE_KEYS)))
    )
    if not node_type:
        if isinstance(_ci_get(lowered, "members"), list):
            node_type = "Group"
        elif isinstance(_ci_get(lowered, "trusts"), list):
            node_type = "Domain"
        else:
            node_type = "Unknown"
    domain = _as_text(_ci_get(props, "domain")) or _as_text(_ci_get(lowered, "domain"))

    existing = collection.nodes.get(object_id)
    if existing is not None and not existing.stub:
        collection.duplicate_entries += 1
        existing.properties.update(props)
        if node_type != "Unknown":
            existing.node_type = node_type
        if name:
            existing.name = name
        node = existing
    else:
        node = Node(
            object_id=object_id,
            name=name or object_id,
            node_type=node_type,
            domain=domain,
            properties=dict(props),
            stub=False,
        )
        collection.nodes[object_id] = node

    _add_entry_edges(collection, lowered, props, node)


def _add_entry_edges(
    collection: Collection,
    lowered: dict[str, object],
    props: dict[str, object],
    node: Node,
) -> None:
    # Group membership listed on the group: member -> group.
    for item in _as_ref_list(_field(lowered, props, "members", "member", "hasmember")):
        ref_id, ref_type = _ref_id_and_type(item)
        if ref_id:
            _add_edge(collection, ref_id, node.object_id, "MemberOf", ref_type)

    # Membership listed on the member (some exports): member -> group.
    for item in _as_ref_list(_field(lowered, props, "memberof")):
        ref_id, ref_type = _ref_id_and_type(item)
        if ref_id:
            _add_edge(collection, node.object_id, ref_id, "MemberOf", "", ref_type or "Group")

    primary_group, _ = _ref_id_and_type(
        _field(lowered, props, "primarygroupsid", "primarygroup")
    )
    if primary_group:
        _add_edge(collection, node.object_id, primary_group, "MemberOf", "", "Group")

    # Local group membership listed on a computer: principal -> computer.
    for key, label in (
        ("localadmins", "AdminTo"),
        ("remotedesktopusers", "CanRDP"),
        ("psremoteusers", "CanPSRemote"),
        ("dcomusers", "ExecuteDCOM"),
    ):
        for item in _as_ref_list(_field(lowered, props, key)):
            ref_id, ref_type = _ref_id_and_type(item)
            if ref_id:
                _add_edge(collection, ref_id, node.object_id, label, ref_type)

    # AdminTo listed on the principal (some exports): principal -> computer.
    for item in _as_ref_list(_field(lowered, props, "adminto")):
        ref_id, ref_type = _ref_id_and_type(item)
        if ref_id:
            _add_edge(
                collection, node.object_id, ref_id, "AdminTo", "", ref_type or "Computer"
            )

    # AllowedToDelegate listed on the principal: principal -> computer.
    for item in _as_ref_list(_field(lowered, props, "allowedtodelegate")):
        ref_id, ref_type = _ref_id_and_type(item)
        if ref_id:
            _add_edge(
                collection,
                node.object_id,
                ref_id,
                "AllowedToDelegate",
                "",
                ref_type or "Computer",
            )

    # ACEs: principal -> this object, labelled with the right.
    for ace in _as_ref_list(_field(lowered, props, "aces", "ace")):
        if not isinstance(ace, dict):
            continue
        ace_map = _lower_map(ace)
        principal_id = normalize_node_id(_ci_get(ace_map, *_PRINCIPAL_KEYS))
        if not principal_id and isinstance(ace_map.get("principal"), (dict, str)):
            principal_id, _ = _ref_id_and_type(ace_map["principal"])
        if not principal_id:
            principal_name = _as_text(
                _ci_get(ace_map, "principalname", "principal_name")
            )
            if principal_name:
                principal_id = _NAME_SYNTHETIC_PREFIX + principal_name.upper()
        principal_type = _normalize_type(_as_text(_ci_get(ace_map, *_TYPE_KEYS)))
        rights = _ci_get(ace_map, *_RIGHT_KEYS)
        if isinstance(rights, str):
            rights = [rights]
        if not isinstance(rights, list):
            continue
        for right in rights:
            label = canonical_right(right)
            if principal_id and label:
                _add_edge(collection, principal_id, node.object_id, label, principal_type)

    # AllowedToAct: listed principal -> this object (delegation abuse step).
    for item in _as_ref_list(_field(lowered, props, "allowedtoact")):
        ref_id, ref_type = _ref_id_and_type(item)
        if ref_id:
            _add_edge(collection, ref_id, node.object_id, "AllowedToAct", ref_type)

    # SID history: this object carries the listed SID(s) in its
    # sIDHistory, so it effectively holds rights of the listed object.
    # The edge therefore runs this object -> listed object, and a path
    # from this object continues through whatever the listed object controls.
    for item in _as_ref_list(_field(lowered, props, "hassidhistory", "sidhistory")):
        ref_id, ref_type = _ref_id_and_type(item)
        if ref_id:
            _add_edge(collection, node.object_id, ref_id, "SIDHistory", "", ref_type)

    # Sessions embedded on a computer (or, rarely, on a user): the
    # computer holding the session -> the signed-on user.
    sessions_raw = _field(lowered, props, "sessions", "session")
    session_results: list[object] = []
    if isinstance(sessions_raw, dict):
        session_results = _as_ref_list(
            _ci_get(_lower_map(sessions_raw), "results", "result", "data", "sessions")
        )
    elif isinstance(sessions_raw, list):
        session_results = sessions_raw
    for item in session_results:
        if isinstance(item, str):
            user_id, _ = _ref_id_and_type(item)
            if user_id and node.node_type == "Computer":
                _add_edge(collection, node.object_id, user_id, "HasSession", "", "User")
            else:
                collection.skipped_session_entries += 1
            continue
        if not isinstance(item, dict):
            collection.skipped_session_entries += 1
            continue
        computer_id, user_id = _session_ids(_lower_map(item))
        if node.node_type == "Computer" and not computer_id:
            computer_id = node.object_id
        if node.node_type == "User" and not user_id:
            user_id = node.object_id
        if computer_id and user_id:
            _add_edge(collection, computer_id, user_id, "HasSession", "Computer", "User")
        else:
            collection.skipped_session_entries += 1

    # Domain trusts listed on the domain. The edge runs from the trusted
    # domain to the trusting domain: an Outbound trust on this domain
    # means this domain trusts the listed one, so the edge runs listed ->
    # this. Without a recognised direction no edge is built.
    for item in _as_ref_list(_field(lowered, props, "trusts", "trust")):
        if not isinstance(item, dict):
            collection.skipped_trust_edges += 1
            continue
        trust_map = _lower_map(item)
        target_id = normalize_node_id(
            _ci_get(
                trust_map,
                "targetdomainsid",
                "targetdomainobjectidentifier",
                "targetobjectidentifier",
                "objectidentifier",
                "objectid",
                "id",
                "sid",
            )
        )
        if not target_id:
            target_name = _as_text(_ci_get(trust_map, "targetdomainname", "name"))
            if target_name:
                target_id = _NAME_SYNTHETIC_PREFIX + target_name.upper()
        direction_name = _trust_direction_name(
            _ci_get(trust_map, "trustdirection", "direction")
        )
        if not target_id or not direction_name:
            collection.skipped_trust_edges += 1
            continue
        label = f"Trust:{direction_name}"
        if direction_name in {"Outbound", "Bidirectional"}:
            _add_edge(collection, target_id, node.object_id, label, "Domain", "")
        if direction_name in {"Inbound", "Bidirectional"}:
            _add_edge(collection, node.object_id, target_id, label, "", "Domain")


def _parse_session_records(collection: Collection, entries: list[object]) -> None:
    """Standalone sessions file: each entry is a computer -> user edge."""
    for entry in entries:
        if not isinstance(entry, dict):
            collection.skipped_session_entries += 1
            continue
        computer_id, user_id = _session_ids(_lower_map(entry))
        if computer_id and user_id:
            _add_edge(collection, computer_id, user_id, "HasSession", "Computer", "User")
        else:
            collection.skipped_session_entries += 1


def _resolve_name_stubs(collection: Collection) -> None:
    """Point name-only references at the real node with that name, if any."""
    by_name: dict[str, set[str]] = {}
    for node in collection.nodes.values():
        if not node.stub and not node.object_id.startswith(_NAME_SYNTHETIC_PREFIX):
            by_name.setdefault(node.name.strip().upper(), set()).add(node.object_id)
    remap: dict[str, str] = {}
    for node_id in list(collection.nodes):
        if node_id.startswith(_NAME_SYNTHETIC_PREFIX):
            # A name shared by two real nodes is ambiguous: leave the
            # reference as its own stub rather than picking one silently.
            hits = by_name.get(node_id[len(_NAME_SYNTHETIC_PREFIX):], set())
            real_id = next(iter(hits)) if len(hits) == 1 else None
            if real_id and real_id != node_id:
                remap[node_id] = real_id
    if not remap:
        return
    for old_id, new_id in remap.items():
        collection.nodes.pop(old_id, None)
    resolved: set[Edge] = set()
    for edge in collection.edges:
        source = remap.get(edge.source, edge.source)
        target = remap.get(edge.target, edge.target)
        if source != target:
            resolved.add(Edge(source=source, target=target, label=edge.label))
    collection.edges = resolved


_WELLKNOWN_PRINCIPAL_NAMES = {
    "S-1-5-1": "EVERYONE",
    "S-1-5-11": "AUTHENTICATED USERS",
}


def _add_wellknown_principal_edges(collection: Collection) -> None:
    """Link accounts to implicit well-known principals they belong to.

    Membership in Everyone and Authenticated Users is not listed in a
    collection, and Domain Users membership is listed only when the group
    file was collected. An ACE held by one of those principals therefore
    reaches every account in scope even though no MemberOf edge shows it.
    Only principals that actually appear as an edge source are linked, so
    a collection with no such ACE is unchanged.
    """
    sources = {edge.source for edge in collection.edges}
    candidates = {sid for sid in _WELLKNOWN_PRINCIPAL_NAMES if sid in sources}
    domain_users_by_user: dict[str, str] = {}
    nodes = list(collection.nodes.values())
    for node in nodes:
        if node.node_type != "User" or not _SID_RE.match(node.object_id):
            continue
        domain_users = node.object_id.rsplit("-", 1)[0] + "-513"
        if domain_users in sources:
            candidates.add(domain_users)
            domain_users_by_user[node.object_id] = domain_users
    if not candidates:
        return
    for sid in candidates:
        node = collection.nodes.get(sid)
        if node is not None and node.stub:
            if node.node_type == "Unknown":
                node.node_type = "Group"
            if node.name == sid:
                node.name = _WELLKNOWN_PRINCIPAL_NAMES.get(sid, "DOMAIN USERS")
    everyone_and_auth = [sid for sid in sorted(candidates) if sid in _WELLKNOWN_PRINCIPAL_NAMES]
    for node in nodes:
        if node.node_type not in {"User", "Computer"}:
            continue
        targets = list(everyone_and_auth)
        domain_users = domain_users_by_user.get(node.object_id)
        if domain_users:
            targets.append(domain_users)
        for target_id in targets:
            _add_edge(collection, node.object_id, target_id, "MemberOf", "", "Group")


def _parse_graph_export(collection: Collection, payload: dict[str, object]) -> bool:
    nodes = payload.get("nodes")
    edges = payload.get("edges")
    if not isinstance(nodes, list) or not isinstance(edges, list):
        return False
    for entry in nodes:
        if isinstance(entry, dict):
            _parse_entry(collection, entry, "", "graph")
        else:
            collection.skipped_entries += 1
    edge_keys = 0
    for entry in edges:
        if not isinstance(entry, dict):
            continue
        edge_map = _lower_map(entry)
        source = normalize_node_id(_ci_get(edge_map, "source", "from", "src", "startnodeid"))
        target = normalize_node_id(_ci_get(edge_map, "target", "to", "dst", "endnodeid"))
        label = canonical_right(_ci_get(edge_map, "kind", "label", "type", "rightname"))
        if source and target and label:
            _add_edge(collection, source, target, label)
            edge_keys += 1
    return edge_keys > 0 or bool(nodes)


def _expand_inputs(inputs: list[Path], label: str) -> list[Path]:
    files: list[Path] = []
    for raw in inputs:
        path = raw.expanduser()
        if not path.exists():
            raise CollectionError(f"{label}: input not found: {path}")
        if path.is_dir():
            try:
                entries = list(path.iterdir())
            except OSError as exc:
                raise CollectionError(
                    f"{label}: cannot list folder {path}: {exc}"
                ) from exc
            contained = sorted(
                (
                    p
                    for p in entries
                    if p.is_file() and p.suffix.lower() in {".json", ".zip"}
                ),
                key=lambda p: p.name.lower(),
            )
            if not contained:
                raise CollectionError(
                    f"{label}: no .json or .zip files in folder: {path}"
                )
            files.extend(contained)
        elif path.is_file():
            files.append(path)
        else:
            raise CollectionError(f"{label}: input is neither file nor folder: {path}")
    return files


def _ingest_payload(
    collection: Collection,
    label: str,
    payload: object,
    file_label: str,
    display_path: str,
    kind_hint: str,
) -> bool:
    """Ingest one decoded JSON payload. True when the file was usable."""
    entries: list[object] | None = None
    meta_type = ""
    meta_kind = ""
    meta_count: object = None
    if isinstance(payload, dict):
        lowered_payload = _lower_map(payload)
        meta = _lower_map(_ci_get(lowered_payload, "meta"))
        meta_type = _as_text(_ci_get(meta, "type", "kind"))
        meta_count = _ci_get(meta, "count")
        if meta_type:
            # meta.type, when present, is authoritative over the file
            # name; an unmodelled type is skipped below.
            meta_kind = kind_from_text(meta_type)
            kind_hint = meta_kind
        data = _ci_get(lowered_payload, "data")
        if isinstance(data, list):
            entries = data
        elif _parse_graph_export(collection, payload):
            collection.files.append(display_path)
            return True
    elif isinstance(payload, list):
        entries = payload

    if entries is None:
        collection.warnings.append(
            f"{label}: {file_label} skipped: no 'data' array or 'nodes'/'edges' object"
        )
        return False
    if meta_type and not meta_kind:
        collection.warnings.append(
            f"{label}: {file_label} skipped: unsupported meta.type {meta_type!r}"
        )
        return False
    if isinstance(meta_count, int) and not isinstance(meta_count, bool):
        if meta_count != len(entries):
            collection.warnings.append(
                f"{label}: {file_label}: meta.count is {meta_count} but the "
                f"file holds {len(entries)} entr"
                f"{'y' if len(entries) == 1 else 'ies'} (incomplete export?)"
            )
    if kind_hint == "Trusts":
        collection.warnings.append(
            f"{label}: {file_label} skipped: standalone trusts files are not "
            "modelled (trust edges come from the domains file)"
        )
        return False
    if kind_hint == "Sessions":
        _parse_session_records(collection, entries)
        collection.files.append(display_path)
        return True

    before_skipped = collection.skipped_entries
    for entry in entries:
        _parse_entry(collection, entry, kind_hint, file_label)
    skipped_here = collection.skipped_entries - before_skipped
    if skipped_here:
        collection.warnings.append(
            f"{label}: {file_label}: {skipped_here} entr"
            f"{'y' if skipped_here == 1 else 'ies'} skipped "
            "(not an object, or no identifier and no name)"
        )
    collection.files.append(display_path)
    return True


def _ingest_zip(collection: Collection, label: str, path: Path) -> int:
    """Ingest every .json member of a zip archive. Returns usable count.

    Members are read in memory, never extracted to disk, and each member
    is subject to the same size cap as a loose file (checked against the
    uncompressed size before anything is read).
    """
    usable = 0
    try:
        archive = zipfile.ZipFile(path)
    except (OSError, zipfile.BadZipFile) as exc:
        collection.warnings.append(f"{label}: {path.name} skipped: {exc}")
        return 0
    with archive:
        members = sorted(archive.infolist(), key=lambda info: info.filename.lower())
        for info in members:
            member = info.filename
            if info.is_dir() or not member.lower().endswith(".json"):
                continue
            if info.file_size > MAX_FILE_BYTES:
                collection.warnings.append(
                    f"{label}: {member} skipped (over "
                    f"{MAX_FILE_BYTES // 1_000_000} MB size limit)"
                )
                continue
            try:
                # Read at most one byte past the cap, so a member whose
                # header understates its size cannot expand without bound.
                with archive.open(info) as handle:
                    raw = handle.read(MAX_FILE_BYTES + 1)
            except (
                OSError,
                RuntimeError,
                EOFError,
                NotImplementedError,
                zipfile.BadZipFile,
            ) as exc:
                collection.warnings.append(f"{label}: {member} skipped: {exc}")
                continue
            if len(raw) > MAX_FILE_BYTES:
                collection.warnings.append(
                    f"{label}: {member} skipped (over "
                    f"{MAX_FILE_BYTES // 1_000_000} MB size limit)"
                )
                continue
            try:
                payload = json.loads(raw.decode("utf-8-sig"))
            except (
                UnicodeDecodeError,
                ValueError,  # also an integer literal over sys.get_int_max_str_digits()
                RecursionError,
            ) as exc:
                collection.warnings.append(f"{label}: {member} skipped: {exc}")
                continue
            kind_hint = kind_from_text(Path(member).stem)
            if _ingest_payload(
                collection, label, payload, member, f"{path}#{member}", kind_hint
            ):
                usable += 1
    return usable


def parse_collection(inputs: list[Path], label: str) -> Collection:
    """Parse every input file/folder into one Collection.

    A file that fails to parse contributes one warning and no data; a fatal
    error is raised only when nothing usable remains.
    """
    collection = Collection(label=label)
    files = _expand_inputs(inputs, label)
    usable_files = 0

    for path in files:
        file_label = path.name
        try:
            size = path.stat().st_size
        except OSError as exc:
            collection.warnings.append(f"{label}: cannot stat {file_label}: {exc}")
            continue
        if size > MAX_FILE_BYTES:
            collection.warnings.append(
                f"{label}: {file_label} skipped (over "
                f"{MAX_FILE_BYTES // 1_000_000} MB size limit)"
            )
            continue
        if path.suffix.lower() == ".zip":
            usable_files += _ingest_zip(collection, label, path)
            continue
        try:
            payload = json.loads(path.read_text(encoding="utf-8-sig"))
        except (
            OSError,
            UnicodeDecodeError,
            ValueError,  # also an integer literal over sys.get_int_max_str_digits()
            RecursionError,
        ) as exc:
            collection.warnings.append(f"{label}: {file_label} skipped: {exc}")
            continue
        if _ingest_payload(
            collection,
            label,
            payload,
            file_label,
            str(path),
            kind_from_text(path.stem),
        ):
            usable_files += 1

    _resolve_name_stubs(collection)
    _add_wellknown_principal_edges(collection)
    for node in collection.nodes.values():
        if node.stub and node.object_id.startswith(_NAME_SYNTHETIC_PREFIX):
            node.name = node.object_id[len(_NAME_SYNTHETIC_PREFIX):]
    if collection.self_loop_edges:
        collection.warnings.append(
            f"{label}: {collection.self_loop_edges} self-loop edge(s) dropped"
        )
    if collection.skipped_trust_edges:
        collection.warnings.append(
            f"{label}: {collection.skipped_trust_edges} trust edge(s) skipped "
            "(no target domain, or missing/unknown trust direction)"
        )
    if collection.skipped_session_entries:
        collection.warnings.append(
            f"{label}: {collection.skipped_session_entries} session record(s) "
            "skipped (no computer or user identifier)"
        )
    if collection.duplicate_entries:
        collection.warnings.append(
            f"{label}: {collection.duplicate_entries} duplicate node entr"
            f"{'y' if collection.duplicate_entries == 1 else 'ies'} merged"
        )
    if usable_files == 0 or not collection.nodes:
        detail = "; ".join(collection.warnings) or (
            "files held no usable entries" if usable_files else "no usable files"
        )
        raise CollectionError(f"{label}: no usable collection data ({detail})")
    return collection
