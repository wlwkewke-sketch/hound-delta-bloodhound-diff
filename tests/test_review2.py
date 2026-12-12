"""Regression tests: replication pair, implicit principals, zip input."""

import json
import sys
import zipfile
from pathlib import Path

import pytest
from conftest import ALICE_SID, DA_SID

from hound_delta.cli import main
from hound_delta.parser import (
    Collection,
    CollectionError,
    Edge,
    Node,
    canonical_right,
    is_high_value,
    parse_collection,
)
from hound_delta.paths import (
    STATUS_FIXED,
    STATUS_NEW,
    STATUS_STILL,
    diff_collections,
    explain_chain,
    severity_for,
)

DOMAIN_SID = "S-1-5-21-1-2-3"
AUTH_USERS_SID = "S-1-5-11"
TEAM_SID = "S-1-5-21-1-2-3-1201"


def _write_json(path, payload):
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def _collection(label, nodes, edges):
    return Collection(
        label=label, nodes={node.object_id: node for node in nodes}, edges=set(edges)
    )


def _user_and_da():
    return [
        Node(ALICE_SID, "ALICE@EXAMPLE.LOCAL", "User"),
        Node(
            DA_SID,
            "DOMAIN ADMINS@EXAMPLE.LOCAL",
            "Group",
            properties={"highvalue": True},
        ),
    ]


def _domain_collection(label, rights):
    nodes = _user_and_da() + [
        Node(
            DOMAIN_SID,
            "EXAMPLE.LOCAL",
            "Domain",
            properties={"highvalue": True},
        )
    ]
    edges = {Edge(ALICE_SID, DOMAIN_SID, right) for right in rights}
    return _collection(label, nodes, edges)


def test_lone_replication_right_is_not_a_path():
    before = _domain_collection("Before", ["GetChangesAll"])
    after = _domain_collection("After", [])
    result = diff_collections(before, after)
    assert result.paths == []
    assert result.summary[STATUS_FIXED] == 0
    # The ACE itself is still in the edge diff.
    assert Edge(ALICE_SID, DOMAIN_SID, "GetChangesAll") in result.edges_removed


def test_replication_pair_is_one_dcsync_hop():
    before = _domain_collection("Before", ["GetChanges", "GetChangesAll"])
    after = _domain_collection("After", [])
    result = diff_collections(before, after)
    (record,) = result.paths
    assert record.status == STATUS_FIXED
    assert record.edge_labels == ("DCSync",)
    assert record.severity == "CRITICAL"
    text = explain_chain(before, record.nodes, record.edge_labels)
    assert "GetChanges" in text and "GetChangesAll" in text


def test_genericread_bridge_is_not_a_path():
    group_sid = "S-1-5-21-1-2-3-1201"
    nodes = _user_and_da() + [Node(group_sid, "G1@EXAMPLE.LOCAL", "Group")]
    before = _collection(
        "Before",
        nodes,
        [
            Edge(ALICE_SID, group_sid, "GenericRead"),
            Edge(group_sid, DA_SID, "GenericAll"),
        ],
    )
    after = _collection("After", nodes, [])
    result = diff_collections(before, after)
    assert result.paths == []


def test_replication_pair_beats_genericwrite_on_the_same_pair():
    before = _domain_collection(
        "Before", ["GetChanges", "GetChangesAll", "GenericWrite"]
    )
    after = _domain_collection("After", [])
    (record,) = diff_collections(before, after).paths
    assert record.edge_labels == ("DCSync",)
    assert record.severity == "CRITICAL"

    before = _domain_collection(
        "Before", ["GetChanges", "GetChangesAll", "GenericAll"]
    )
    (record,) = diff_collections(before, after).paths
    assert record.severity == "CRITICAL"
    # The synthesized pair does not displace an existing top right.
    assert record.edge_labels == ("GenericAll",)


def _enabled_transition_collections(before_enabled, after_enabled):
    def build(label, enabled):
        nodes = [
            Node(
                ALICE_SID,
                "ALICE@EXAMPLE.LOCAL",
                "User",
                properties={"enabled": enabled},
            ),
            Node(
                DA_SID,
                "DOMAIN ADMINS@EXAMPLE.LOCAL",
                "Group",
                properties={"highvalue": True},
            ),
        ]
        return _collection(label, nodes, [Edge(ALICE_SID, DA_SID, "GenericAll")])

    return build("Before", before_enabled), build("After", after_enabled)


@pytest.mark.parametrize("disabled_value", [False, "false", 0])
def test_account_disabled_between_collections_reads_fixed(disabled_value):
    before, after = _enabled_transition_collections(True, disabled_value)
    result = diff_collections(before, after)
    assert [record.status for record in result.paths] == [STATUS_FIXED]


def test_account_enabled_between_collections_reads_new():
    before, after = _enabled_transition_collections(False, True)
    result = diff_collections(before, after)
    assert [record.status for record in result.paths] == [STATUS_NEW]


def test_explicit_from_disabled_account_transition_stays_present():
    before, after = _enabled_transition_collections(True, False)
    result = diff_collections(
        before, after, sources=["ALICE@EXAMPLE.LOCAL"]
    )
    assert [record.status for record in result.paths] == [STATUS_STILL]


def test_sid_history_edge_and_path_through_the_histories_object(tmp_path):
    # Alice carries TEAM's SID in her sIDHistory, so she effectively holds
    # TEAM's rights: the path runs Alice -> TEAM -> DOMAIN ADMINS.
    def build(label):
        folder = tmp_path / label
        folder.mkdir()
        _write_json(
            folder / "collection_users.json",
            {
                "data": [
                    {
                        "ObjectIdentifier": ALICE_SID,
                        "Properties": {
                            "name": "ALICE@EXAMPLE.LOCAL",
                            "enabled": True,
                        },
                        "HasSIDHistory": [
                            {"ObjectIdentifier": TEAM_SID, "ObjectType": "Group"}
                        ],
                    }
                ],
                "meta": {"type": "users", "count": 1},
            },
        )
        _write_json(
            folder / "collection_groups.json",
            {
                "data": [
                    {
                        "ObjectIdentifier": TEAM_SID,
                        "Properties": {"name": "TEAM@EXAMPLE.LOCAL"},
                        "Members": [],
                        "Aces": [],
                    },
                    {
                        "ObjectIdentifier": DA_SID,
                        "Properties": {
                            "name": "DOMAIN ADMINS@EXAMPLE.LOCAL",
                            "highvalue": True,
                        },
                        "Members": [
                            {"ObjectIdentifier": TEAM_SID, "ObjectType": "Group"}
                        ],
                        "Aces": [],
                    },
                ],
                "meta": {"type": "groups", "count": 2},
            },
        )
        return parse_collection([folder], label)

    before = build("before")
    after = build("after")
    assert Edge(ALICE_SID, TEAM_SID, "SIDHistory") in before.edges
    assert Edge(TEAM_SID, ALICE_SID, "SIDHistory") not in before.edges
    result = diff_collections(before, after)
    (record,) = result.paths
    assert record.status == STATUS_STILL
    assert record.nodes == (ALICE_SID, TEAM_SID, DA_SID)
    assert record.edge_labels == ("SIDHistory", "MemberOf")


def test_explicit_target_by_name_resolves_after_a_rename():
    def build(label, da_name):
        nodes = [
            Node(ALICE_SID, "ALICE@EXAMPLE.LOCAL", "User"),
            Node(
                DA_SID,
                da_name,
                "Group",
                properties={"highvalue": True},
            ),
        ]
        return _collection(
            label, nodes, [Edge(ALICE_SID, DA_SID, "MemberOf")]
        )

    before = build("Before", "DOMAIN ADMINS@EXAMPLE.LOCAL")
    after = build("After", "DOMAIN ADMINS RENAMED@EXAMPLE.LOCAL")
    for target_name in (
        "DOMAIN ADMINS@EXAMPLE.LOCAL",
        "DOMAIN ADMINS RENAMED@EXAMPLE.LOCAL",
    ):
        result = diff_collections(before, after, targets=[target_name])
        assert result.before_targets == [DA_SID]
        assert result.after_targets == [DA_SID]
        assert [record.status for record in result.paths] == [STATUS_STILL]
        assert not any("--target" in w for w in result.warnings)

    # A target deleted in the later collection does not come back through
    # the rename union: the later side stays empty.
    after_without_da = _collection(
        "After", [Node(ALICE_SID, "ALICE@EXAMPLE.LOCAL", "User")], []
    )
    deleted = diff_collections(
        before,
        after_without_da,
        targets=["DOMAIN ADMINS@EXAMPLE.LOCAL"],
    )
    assert deleted.before_targets == [DA_SID]
    assert deleted.after_targets == []


def test_renamed_target_by_old_name_runs_through_the_cli(tmp_path, capsys):
    def build(label, da_name):
        folder = tmp_path / label
        folder.mkdir()
        _write_json(
            folder / "collection_users.json",
            {
                "data": [
                    {
                        "ObjectIdentifier": ALICE_SID,
                        "Properties": {
                            "name": "ALICE@EXAMPLE.LOCAL",
                            "enabled": True,
                        },
                    }
                ],
                "meta": {"type": "users", "count": 1},
            },
        )
        _write_json(
            folder / "collection_groups.json",
            {
                "data": [
                    {
                        "ObjectIdentifier": DA_SID,
                        "Properties": {"name": da_name, "highvalue": True},
                        "Members": [],
                        "Aces": [
                            {
                                "PrincipalSID": ALICE_SID,
                                "PrincipalType": "User",
                                "RightName": "GenericAll",
                            }
                        ],
                    }
                ],
                "meta": {"type": "groups", "count": 1},
            },
        )
        return folder

    before = build("before", "DOMAIN ADMINS@EXAMPLE.LOCAL")
    after = build("after", "DOMAIN ADMINS RENAMED@EXAMPLE.LOCAL")
    code = main(
        [str(before), str(after), "--target", "DOMAIN ADMINS@EXAMPLE.LOCAL"]
    )
    captured = capsys.readouterr()
    assert code == 1
    assert "STILL PRESENT" in captured.out
    assert "--target" not in captured.err


def test_target_name_reused_by_a_new_object_is_not_still_present():
    recreated_sid = "S-1-5-21-1111111111-2222222222-3333333333-1512"

    def build(label, targets):
        nodes = [Node(ALICE_SID, "ALICE@EXAMPLE.LOCAL", "User")]
        nodes += [
            Node(sid, name, "Group", properties={"highvalue": True})
            for sid, name in targets
        ]
        edges = [Edge(ALICE_SID, sid, "MemberOf") for sid, _name in targets]
        return _collection(label, nodes, edges)

    before = build("Before", [(DA_SID, "DOMAIN ADMINS@EXAMPLE.LOCAL")])
    # Deleted and recreated under the same name, with a new SID.
    after = build("After", [(recreated_sid, "DOMAIN ADMINS@EXAMPLE.LOCAL")])
    result = diff_collections(
        before, after, targets=["DOMAIN ADMINS@EXAMPLE.LOCAL"]
    )
    assert result.before_targets == [DA_SID]
    assert result.after_targets == [recreated_sid]
    assert sorted(record.status for record in result.paths) == [
        STATUS_FIXED,
        STATUS_NEW,
    ]

    # Renamed original still present, but a new object took its old name:
    # the name-target must not carry the original SID across as unchanged.
    after = build(
        "After",
        [
            (DA_SID, "DOMAIN ADMINS RENAMED@EXAMPLE.LOCAL"),
            (recreated_sid, "DOMAIN ADMINS@EXAMPLE.LOCAL"),
        ],
    )
    result = diff_collections(
        before, after, targets=["DOMAIN ADMINS@EXAMPLE.LOCAL"]
    )
    assert result.before_targets == [DA_SID]
    assert result.after_targets == [recreated_sid]
    assert sorted(record.status for record in result.paths) == [
        STATUS_FIXED,
        STATUS_NEW,
    ]


def test_genericread_does_not_hide_a_takeover_right_on_the_same_pair():
    before = _collection(
        "Before",
        _user_and_da(),
        [Edge(ALICE_SID, DA_SID, "GenericRead"), Edge(ALICE_SID, DA_SID, "WriteDacl")],
    )
    after = _collection("After", _user_and_da(), [])
    result = diff_collections(before, after)
    assert result.paths[0].edge_labels == ("WriteDacl",)


def test_disabled_user_is_not_a_default_source_but_explicit_from_is():
    nodes = [
        Node(ALICE_SID, "ALICE@EXAMPLE.LOCAL", "User", properties={"enabled": False}),
        Node(
            DA_SID,
            "DOMAIN ADMINS@EXAMPLE.LOCAL",
            "Group",
            properties={"highvalue": True},
        ),
    ]
    edges = [Edge(ALICE_SID, DA_SID, "GenericAll")]
    before = _collection("Before", nodes, edges)
    after = _collection("After", nodes, edges)
    assert diff_collections(before, after).paths == []
    explicit = diff_collections(
        before, after, sources=["ALICE@EXAMPLE.LOCAL"]
    )
    assert [record.status for record in explicit.paths] == [STATUS_STILL]


def test_authenticated_users_ace_reaches_every_user(tmp_path):
    ace = {
        "PrincipalSID": AUTH_USERS_SID,
        "PrincipalType": "Group",
        "RightName": "GenericAll",
    }
    collections = []
    for label in ("before", "after"):
        folder = tmp_path / label
        folder.mkdir()
        _write_json(
            folder / "collection_users.json",
            {
                "data": [
                    {
                        "ObjectIdentifier": ALICE_SID,
                        "Properties": {
                            "name": "ALICE@EXAMPLE.LOCAL",
                            "enabled": True,
                        },
                    }
                ],
                "meta": {"type": "users", "count": 1},
            },
        )
        _write_json(
            folder / "collection_groups.json",
            {
                "data": [
                    {
                        "ObjectIdentifier": DA_SID,
                        "Properties": {
                            "name": "DOMAIN ADMINS@EXAMPLE.LOCAL",
                            "highvalue": True,
                        },
                        "Aces": [ace],
                        "Members": [],
                    }
                ],
                "meta": {"type": "groups", "count": 1},
            },
        )
        collections.append(parse_collection([folder], label))
    before, after = collections
    assert Edge(ALICE_SID, AUTH_USERS_SID, "MemberOf") in before.edges
    assert before.node_name(AUTH_USERS_SID) == "AUTHENTICATED USERS"
    result = diff_collections(before, after)
    (record,) = result.paths
    assert record.status == STATUS_STILL
    assert record.edge_labels == ("MemberOf", "GenericAll")


def test_domain_users_ace_reaches_domain_users_without_group_file(tmp_path):
    domain_users_sid = f"{DOMAIN_SID}-513"
    alice = "S-1-5-21-1-2-3-1101"
    collections = []
    for label in ("before", "after"):
        folder = tmp_path / label
        folder.mkdir()
        _write_json(
            folder / "collection_users.json",
            {
                "data": [
                    {
                        "ObjectIdentifier": alice,
                        "Properties": {
                            "name": "ALICE@EXAMPLE.LOCAL",
                            "enabled": True,
                        },
                    }
                ],
                "meta": {"type": "users", "count": 1},
            },
        )
        _write_json(
            folder / "collection_groups.json",
            {
                "data": [
                    {
                        "ObjectIdentifier": DA_SID,
                        "Properties": {
                            "name": "DOMAIN ADMINS@EXAMPLE.LOCAL",
                            "highvalue": True,
                        },
                        "Aces": [
                            {
                                "PrincipalSID": domain_users_sid,
                                "PrincipalType": "Group",
                                "RightName": "GenericAll",
                            }
                        ],
                        "Members": [],
                    }
                ],
                "meta": {"type": "groups", "count": 1},
            },
        )
        collections.append(parse_collection([folder], label))
    before, _after = collections
    assert Edge(alice, domain_users_sid, "MemberOf") in before.edges
    assert before.node_name(domain_users_sid) == "DOMAIN USERS"
    result = diff_collections(before, before)
    (record,) = result.paths
    assert record.status == STATUS_STILL
    assert record.edge_labels == ("MemberOf", "GenericAll")


def test_zip_archive_and_folder_of_zip_parse(tmp_path):
    payloads = {
        "20240101_collection_users.json": {
            "data": [
                {
                    "ObjectIdentifier": ALICE_SID,
                    "Properties": {"name": "ALICE@EXAMPLE.LOCAL"},
                }
            ],
            "meta": {"type": "users", "count": 1},
        },
        "20240101_collection_groups.json": {
            "data": [
                {
                    "ObjectIdentifier": DA_SID,
                    "Properties": {
                        "name": "DOMAIN ADMINS@EXAMPLE.LOCAL",
                        "highvalue": True,
                    },
                    "Aces": [
                        {
                            "PrincipalSID": ALICE_SID,
                            "PrincipalType": "User",
                            "RightName": "GenericAll",
                        }
                    ],
                    "Members": [],
                }
            ],
            "meta": {"type": "groups", "count": 1},
        },
    }
    archive = tmp_path / "collection.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        for name, payload in payloads.items():
            zf.writestr(name, json.dumps(payload))
        zf.writestr("notes.txt", "not a collection file")
    from_zip = parse_collection([archive], "Zip")
    assert Edge(ALICE_SID, DA_SID, "GenericAll") in from_zip.edges

    folder = tmp_path / "folder"
    folder.mkdir()
    folder.joinpath("collection.zip").write_bytes(archive.read_bytes())
    from_folder = parse_collection([folder], "ZipFolder")
    assert Edge(ALICE_SID, DA_SID, "GenericAll") in from_folder.edges


def test_malformed_zip_is_a_warning_not_a_traceback(tmp_path):
    bad = tmp_path / "bad.zip"
    bad.write_bytes(b"this is not a zip archive")
    with pytest.raises(CollectionError):
        parse_collection([bad], "Bad")


def test_addchild_is_canonical_and_high():
    assert canonical_right("addchild") == "AddChild"
    assert canonical_right("AddChild") == "AddChild"
    assert severity_for(("AddChild",)) == "HIGH"


def test_ce_ace_rights_laps_sync_and_account_restrictions_are_high():
    # SharpHound CE emits SyncLAPSPassword and WriteAccountRestrictions as
    # ACE right names; both lead to control of the target.
    for right in ("SyncLAPSPassword", "WriteAccountRestrictions"):
        assert canonical_right(right.lower()) == right
        assert severity_for((right,)) == "HIGH"
    # HasLAPSPassword is not an ACE right; it stays a generic label.
    assert severity_for(("HasLAPSPassword",)) in {"MEDIUM", "LOW"}


def test_unknown_type_da_stub_is_still_a_target():
    stub = Node(DA_SID, "DOMAIN ADMINS@EXAMPLE.LOCAL", "Unknown")
    assert is_high_value(stub)


def test_ambiguous_member_name_is_not_resolved_to_either_user(tmp_path):
    users = _write_json(
        tmp_path / "x_users.json",
        {
            "data": [
                {
                    "ObjectIdentifier": "S-1-5-21-1-2-3-1101",
                    "Properties": {"name": "SAME@EXAMPLE.LOCAL"},
                },
                {
                    "ObjectIdentifier": "S-1-5-21-1-2-3-1102",
                    "Properties": {"name": "SAME@EXAMPLE.LOCAL"},
                },
            ],
            "meta": {"type": "users"},
        },
    )
    groups = _write_json(
        tmp_path / "x_groups.json",
        {
            "data": [
                {
                    "ObjectIdentifier": "S-1-5-21-1-2-3-1201",
                    "Properties": {"name": "TEAM@EXAMPLE.LOCAL"},
                    "Members": ["SAME@EXAMPLE.LOCAL"],
                }
            ],
            "meta": {"type": "groups"},
        },
    )
    collection = parse_collection([users, groups], "Test")
    member_edges = [
        edge for edge in collection.edges if edge.label == "MemberOf"
    ]
    assert member_edges == [
        Edge("NAME:SAME@EXAMPLE.LOCAL", "S-1-5-21-1-2-3-1201", "MemberOf")
    ]


def test_unlistable_folder_is_an_input_error(tmp_path, monkeypatch):
    folder = tmp_path / "blocked"
    folder.mkdir()

    def broken_iterdir(self):
        raise PermissionError("denied for this test")

    monkeypatch.setattr(Path, "iterdir", broken_iterdir)
    with pytest.raises(CollectionError):
        parse_collection([folder], "Blocked")


def test_binary_and_empty_inputs_exit2_without_traceback(tmp_path, capsys):
    binary = tmp_path / "binary.json"
    binary.write_bytes(b"\x00\xff\xfe not json at all")
    empty = tmp_path / "empty.json"
    empty.write_bytes(b"")
    assert main([str(binary), str(binary)]) == 2
    assert main([str(empty), str(empty)]) == 2
    captured = capsys.readouterr()
    assert "Traceback" not in captured.err
    assert "Traceback" not in captured.out


def test_unicode_names_render_without_error(tmp_path, capsys):
    name = "\u7528\u6237@EXAMPLE.LOCAL"

    def folder_for(label, with_ace):
        folder = tmp_path / label
        folder.mkdir()
        _write_json(
            folder / "collection_users.json",
            {
                "data": [
                    {
                        "ObjectIdentifier": ALICE_SID,
                        "Properties": {"name": name, "enabled": True},
                    }
                ],
                "meta": {"type": "users", "count": 1},
            },
        )
        aces = (
            [
                {
                    "PrincipalSID": ALICE_SID,
                    "PrincipalType": "User",
                    "RightName": "GenericAll",
                }
            ]
            if with_ace
            else []
        )
        _write_json(
            folder / "collection_groups.json",
            {
                "data": [
                    {
                        "ObjectIdentifier": DA_SID,
                        "Properties": {
                            "name": "DOMAIN ADMINS@EXAMPLE.LOCAL",
                            "highvalue": True,
                        },
                        "Aces": aces,
                        "Members": [],
                    }
                ],
                "meta": {"type": "groups", "count": 1},
            },
        )
        return folder

    before = folder_for("before", True)
    after = folder_for("after", False)
    # Fixed-only run: exit 0, and the unicode name renders on stdout.
    assert main([str(before), str(after)]) == 0
    assert name in capsys.readouterr().out


def test_oversized_file_is_skipped_with_a_warning(tmp_path, monkeypatch):
    import hound_delta.parser as parser_module

    monkeypatch.setattr(parser_module, "MAX_FILE_BYTES", 10)
    big = _write_json(
        tmp_path / "x_users.json",
        {
            "data": [
                {
                    "ObjectIdentifier": ALICE_SID,
                    "Properties": {"name": "ALICE@EXAMPLE.LOCAL"},
                }
            ],
            "meta": {"type": "users"},
        },
    )
    with pytest.raises(CollectionError):
        parse_collection([big], "Big")


def test_graph_export_camelcase_edge_kinds_are_normalised(tmp_path):
    path = _write_json(
        tmp_path / "graph.json",
        {
            "nodes": [
                {"id": ALICE_SID, "name": "ALICE@EXAMPLE.LOCAL", "kind": "User"},
                {
                    "id": DA_SID,
                    "name": "DOMAIN ADMINS@EXAMPLE.LOCAL",
                    "kind": "Group",
                    "properties": {"highvalue": True},
                },
            ],
            "edges": [
                {"source": ALICE_SID, "target": DA_SID, "kind": "memberOf"}
            ],
        },
    )
    collection = parse_collection([path], "Graph")
    assert Edge(ALICE_SID, DA_SID, "MemberOf") in collection.edges


def test_broken_pipe_on_stdout_still_returns_the_finding_code(
    tmp_path, monkeypatch, capsys
):
    from conftest import AFTER_DIR, BEFORE_DIR

    class BrokenStdout:
        def reconfigure(self, **kwargs):
            return None

        def write(self, text):
            raise BrokenPipeError("pipe closed")

        def fileno(self):
            raise OSError("no fileno")

    monkeypatch.setattr(sys, "stdout", BrokenStdout())
    code = main([str(BEFORE_DIR), str(AFTER_DIR)])
    assert code == 1
    captured = capsys.readouterr()
    assert "Traceback" not in captured.err
