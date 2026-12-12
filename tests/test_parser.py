"""Parser tests: legacy and CE shapes, tolerance, malformed input."""

import json
import zipfile

import pytest
from conftest import (
    AFTER_DIR,
    ALICE_SID,
    BOB_SID,
    DA_SID,
    HELPDESK_SID,
    LEGACYOPS_SID,
    SERVICEDESK_SID,
)

from hound_delta.parser import (
    CollectionError,
    Edge,
    Node,
    is_high_value,
    parse_collection,
)


def _write_json(path, payload):
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def test_parses_legacy_fixture_counts_and_edges(before_collection):
    assert len(before_collection.files) == 4
    assert len(before_collection.nodes) == 13
    assert len(before_collection.edges) == 7
    by_type = before_collection.stats()["nodes_by_type"]
    assert by_type == {"Computer": 2, "Domain": 1, "Group": 5, "User": 5}
    assert Edge(ALICE_SID, SERVICEDESK_SID, "MemberOf") in before_collection.edges
    assert Edge(SERVICEDESK_SID, HELPDESK_SID, "GenericAll") in before_collection.edges
    assert Edge(HELPDESK_SID, DA_SID, "AddMember") in before_collection.edges
    assert before_collection.node_name(LEGACYOPS_SID) == "LEGACYOPS@EXAMPLE.LOCAL"
    assert before_collection.warnings == []


def test_parses_ce_style_after_fixture(after_collection):
    # camelCase keys, objectId variant on some entries, renamed LegacyOps group.
    assert len(after_collection.nodes) == 13
    assert len(after_collection.edges) == 9
    assert SERVICEDESK_SID in after_collection.nodes
    assert after_collection.node_name(LEGACYOPS_SID) == "LEGACY OPERATIONS@EXAMPLE.LOCAL"
    assert Edge(BOB_SID, LEGACYOPS_SID, "MemberOf") in after_collection.edges
    labels = {edge.label for edge in after_collection.edges}
    assert "WriteDacl" in labels
    assert "GenericAll" not in labels


def test_high_value_detection_is_anchored():
    assert is_high_value(Node(DA_SID, "DOMAIN ADMINS@EXAMPLE.LOCAL", "Group"))
    assert is_high_value(
        Node("S-1-5-21-1-2-3-512", "SOMETHING ELSE@EXAMPLE.LOCAL", "Group")
    )
    assert not is_high_value(
        Node("S-1-5-21-1-2-3-9999", "NOTDOMAIN ADMINS@EXAMPLE.LOCAL", "Group")
    )
    assert not is_high_value(
        Node("S-1-5-21-1-2-3-9998", "DOMAIN ADMINS BACKUP@EXAMPLE.LOCAL", "Group")
    )
    assert is_high_value(
        Node("S-1-5-21-1-2-3-8888", "SRV01@EXAMPLE.LOCAL", "Computer",
             properties={"highvalue": True})
    )


def test_bare_list_top_level_and_name_only_member(tmp_path):
    users = _write_json(
        tmp_path / "x_users.json",
        [
            {
                "ObjectIdentifier": "S-1-5-21-1-2-3-1101",
                "Properties": {"name": "ALICE@EXAMPLE.LOCAL"},
            }
        ],
    )
    groups = _write_json(
        tmp_path / "x_groups.json",
        {
            "data": [
                {
                    "ObjectIdentifier": "S-1-5-21-1-2-3-1201",
                    "Properties": {"name": "TEAM@EXAMPLE.LOCAL"},
                    "Members": [{"name": "ALICE@EXAMPLE.LOCAL"}],
                }
            ],
            "meta": {"type": "groups"},
        },
    )
    collection = parse_collection([users, groups], "Test")
    assert "S-1-5-21-1-2-3-1201" in collection.nodes
    assert Edge(
        "S-1-5-21-1-2-3-1101", "S-1-5-21-1-2-3-1201", "MemberOf"
    ) in collection.edges


def test_malformed_file_skipped_with_single_warning(tmp_path):
    good = _write_json(
        tmp_path / "x_users.json",
        {
            "data": [
                {
                    "ObjectIdentifier": "S-1-5-21-1-2-3-1101",
                    "Properties": {"name": "ALICE@EXAMPLE.LOCAL"},
                }
            ],
            "meta": {"type": "users"},
        },
    )
    broken = tmp_path / "x_groups.json"
    broken.write_text("{not json", encoding="utf-8")
    collection = parse_collection([good, broken], "Test")
    assert "ALICE@EXAMPLE.LOCAL" in {
        node.name for node in collection.nodes.values()
    }
    assert len([w for w in collection.warnings if "x_groups.json" in w]) == 1


_ALICE_USERS = {
    "data": [
        {
            "ObjectIdentifier": "S-1-5-21-1-2-3-1101",
            "Properties": {"name": "ALICE@EXAMPLE.LOCAL"},
        }
    ],
    "meta": {"type": "users"},
}
_OVERLONG_INT_DOC = '{"data": [], "n": ' + "1" * 5000 + "}"


def test_overlong_integer_file_skipped_not_a_crash(tmp_path):
    # json raises a bare ValueError for integers over sys.get_int_max_str_digits().
    good = _write_json(tmp_path / "x_users.json", _ALICE_USERS)
    broken = tmp_path / "x_groups.json"
    broken.write_text(_OVERLONG_INT_DOC, encoding="utf-8")
    collection = parse_collection([good, broken], "Test")
    assert "ALICE@EXAMPLE.LOCAL" in {
        node.name for node in collection.nodes.values()
    }
    assert len([w for w in collection.warnings if "x_groups.json" in w]) == 1


def test_overlong_integer_zip_member_skipped_not_a_crash(tmp_path):
    archive = tmp_path / "collection.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("x_users.json", json.dumps(_ALICE_USERS))
        zf.writestr("x_groups.json", _OVERLONG_INT_DOC)
    collection = parse_collection([archive], "Zip")
    assert "ALICE@EXAMPLE.LOCAL" in {
        node.name for node in collection.nodes.values()
    }
    assert len([w for w in collection.warnings if "x_groups.json" in w]) == 1


def test_only_malformed_input_is_fatal(tmp_path):
    broken = tmp_path / "x_users.json"
    broken.write_text("][", encoding="utf-8")
    with pytest.raises(CollectionError):
        parse_collection([broken], "Test")


def test_entries_without_identity_skipped_and_counted_once(tmp_path):
    path = _write_json(
        tmp_path / "x_users.json",
        {
            "data": [
                {"Properties": {"name": "GHOST@EXAMPLE.LOCAL"}},
                {"SomethingElse": 1},
                "not-an-object",
                {
                    "ObjectIdentifier": "S-1-5-21-1-2-3-1101",
                    "Properties": {"name": "ALICE@EXAMPLE.LOCAL"},
                },
            ],
            "meta": {"type": "users"},
        },
    )
    collection = parse_collection([path], "Test")
    # The name-only entry still yields a node; the other two are skipped.
    assert collection.skipped_entries == 2
    assert any("2 entries skipped" in warning for warning in collection.warnings)


def test_unsupported_meta_type_file_skipped(tmp_path):
    # meta.type is authoritative over the file name: a gpolocalgroup file
    # named like a groups file must be skipped, not parsed as groups.
    users = _write_json(
        tmp_path / "x_users.json",
        {
            "data": [
                {
                    "ObjectIdentifier": "S-1-5-21-1-2-3-1101",
                    "Properties": {"name": "ALICE@EXAMPLE.LOCAL"},
                }
            ],
            "meta": {"type": "users"},
        },
    )
    gpo = _write_json(
        tmp_path / "x_groups.json",
        {
            "data": [
                {
                    "ObjectIdentifier": "S-1-5-21-1-2-3-9999",
                    "Properties": {"name": "POLICY@EXAMPLE.LOCAL"},
                }
            ],
            "meta": {"type": "gpolocalgroup"},
        },
    )
    collection = parse_collection([users, gpo], "Test")
    assert len(collection.nodes) == 1
    assert any("x_groups.json" in warning for warning in collection.warnings)
    assert any("gpolocalgroup" in warning for warning in collection.warnings)


def test_graph_export_nodes_and_edges(tmp_path):
    path = _write_json(
        tmp_path / "graph.json",
        {
            "nodes": [
                {
                    "id": "S-1-5-21-1-2-3-1101",
                    "name": "ALICE@EXAMPLE.LOCAL",
                    "kind": "User",
                },
                {
                    "id": "S-1-5-21-1-2-3-512",
                    "name": "DOMAIN ADMINS@EXAMPLE.LOCAL",
                    "kind": "Group",
                    "properties": {"highvalue": True},
                },
            ],
            "edges": [
                {
                    "source": "S-1-5-21-1-2-3-1101",
                    "target": "S-1-5-21-1-2-3-512",
                    "label": "GenericAll",
                }
            ],
        },
    )
    collection = parse_collection([path], "Test")
    assert Edge(
        "S-1-5-21-1-2-3-1101", "S-1-5-21-1-2-3-512", "GenericAll"
    ) in collection.edges


def test_primary_group_allowed_to_act_and_self_loop(tmp_path):
    user_sid = "S-1-5-21-1-2-3-1101"
    group_sid = "S-1-5-21-1-2-3-1513"
    computer_sid = "S-1-5-21-1-2-3-2101"
    users = _write_json(
        tmp_path / "x_users.json",
        {
            "data": [
                {
                    "ObjectIdentifier": user_sid,
                    "Properties": {"name": "ALICE@EXAMPLE.LOCAL"},
                    "PrimaryGroupSID": group_sid,
                    "Aces": [
                        {
                            "PrincipalSID": user_sid,
                            "PrincipalType": "User",
                            "RightName": "GenericAll",
                        }
                    ],
                }
            ],
            "meta": {"type": "users"},
        },
    )
    computers = _write_json(
        tmp_path / "x_computers.json",
        {
            "data": [
                {
                    "ObjectIdentifier": computer_sid,
                    "Properties": {"name": "WS01@EXAMPLE.LOCAL"},
                    "AllowedToAct": [
                        {"ObjectIdentifier": user_sid, "ObjectType": "User"}
                    ],
                }
            ],
            "meta": {"type": "computers"},
        },
    )
    collection = parse_collection([users, computers], "Test")
    assert Edge(user_sid, group_sid, "MemberOf") in collection.edges
    assert Edge(user_sid, computer_sid, "AllowedToAct") in collection.edges
    assert all(edge.source != edge.target for edge in collection.edges)
    assert collection.self_loop_edges == 1


def test_duplicate_node_entries_merged(tmp_path):
    sid = "S-1-5-21-1-2-3-1201"
    path = _write_json(
        tmp_path / "x_groups.json",
        {
            "data": [
                {
                    "ObjectIdentifier": sid,
                    "Properties": {"name": "TEAM@EXAMPLE.LOCAL"},
                    "Members": ["S-1-5-21-1-2-3-1101"],
                },
                {
                    "ObjectIdentifier": sid,
                    "Properties": {"name": "TEAM@EXAMPLE.LOCAL"},
                    "Members": ["S-1-5-21-1-2-3-1102"],
                },
            ],
            "meta": {"type": "groups"},
        },
    )
    collection = parse_collection([path], "Test")
    assert len([n for n in collection.nodes.values() if n.object_id == sid]) == 1
    member_edges = {e.source for e in collection.edges if e.target == sid}
    assert member_edges == {"S-1-5-21-1-2-3-1101", "S-1-5-21-1-2-3-1102"}
    assert collection.duplicate_entries == 1


def test_folder_fixture_dirs_match(tmp_path):
    # The shipped fixtures load as folders (covered by other tests), and a
    # single-file input from the same folder loads too.
    single = parse_collection(
        [AFTER_DIR / "collection_groups.json"], "AfterGroups"
    )
    assert single.node_name(LEGACYOPS_SID) == "LEGACY OPERATIONS@EXAMPLE.LOCAL"


def test_local_groups_sessions_and_delegation_directions(tmp_path):
    user_sid = "S-1-5-21-1-2-3-1101"
    computer_sid = "S-1-5-21-1-2-3-2101"
    ref = {"ObjectIdentifier": user_sid, "ObjectType": "User"}
    users = _write_json(
        tmp_path / "x_users.json",
        {
            "data": [
                {
                    "ObjectIdentifier": user_sid,
                    "Properties": {"name": "ALICE@EXAMPLE.LOCAL"},
                    "AllowedToDelegate": [
                        {"ObjectIdentifier": computer_sid, "ObjectType": "Computer"}
                    ],
                    "Aces": [],
                }
            ],
            "meta": {"type": "users", "count": 1, "version": 3},
        },
    )
    computers = _write_json(
        tmp_path / "x_computers.json",
        {
            "data": [
                {
                    "ObjectIdentifier": computer_sid,
                    "Properties": {"name": "WS01@EXAMPLE.LOCAL"},
                    "LocalAdmins": [ref],
                    "RemoteDesktopUsers": [ref],
                    "PSRemoteUsers": [ref],
                    "DCOMUsers": [ref],
                    "AllowedToAct": [ref],
                    "Sessions": {
                        "Collected": True,
                        "Results": [
                            {
                                "ComputerSID": computer_sid,
                                "ComputerName": "WS01@EXAMPLE.LOCAL",
                                "UserSID": user_sid,
                                "UserName": "ALICE@EXAMPLE.LOCAL",
                                "LastLogon": "2024-01-01T00:00:00Z",
                            }
                        ],
                    },
                    "Aces": [
                        {
                            "PrincipalSID": user_sid,
                            "PrincipalType": "User",
                            "RightName": "GenericWrite",
                            "IsInherited": True,
                        }
                    ],
                }
            ],
            "meta": {"type": "computers", "count": 1, "version": 3},
        },
    )
    collection = parse_collection([users, computers], "Test")
    # Principal -> computer for local groups and delegation entries.
    assert Edge(user_sid, computer_sid, "AdminTo") in collection.edges
    assert Edge(user_sid, computer_sid, "CanRDP") in collection.edges
    assert Edge(user_sid, computer_sid, "CanPSRemote") in collection.edges
    assert Edge(user_sid, computer_sid, "ExecuteDCOM") in collection.edges
    assert Edge(user_sid, computer_sid, "AllowedToDelegate") in collection.edges
    assert Edge(user_sid, computer_sid, "AllowedToAct") in collection.edges
    assert Edge(user_sid, computer_sid, "GenericWrite") in collection.edges
    # Session runs the other way: computer -> signed-on user.
    assert Edge(computer_sid, user_sid, "HasSession") in collection.edges
    assert collection.warnings == []


def test_standalone_sessions_file_builds_hassession_edges(tmp_path):
    computer_sid = "S-1-5-21-1-2-3-2101"
    user_sid = "S-1-5-21-1-2-3-1101"
    sessions = _write_json(
        tmp_path / "x_sessions.json",
        {
            "data": [
                {
                    "ComputerSID": computer_sid,
                    "ComputerName": "WS01@EXAMPLE.LOCAL",
                    "UserSID": user_sid,
                    "UserName": "ALICE@EXAMPLE.LOCAL",
                },
                {"computer": "WS02@EXAMPLE.LOCAL"},
                "junk",
            ],
            "meta": {"type": "sessions", "count": 3, "version": 3},
        },
    )
    collection = parse_collection([sessions], "Test")
    assert Edge(computer_sid, user_sid, "HasSession") in collection.edges
    assert collection.node_type(computer_sid) == "Computer"
    assert collection.node_type(user_sid) == "User"
    # The two unusable records surface as one aggregated warning.
    assert collection.skipped_session_entries == 2
    assert sum("session record(s) skipped" in w for w in collection.warnings) == 1


def test_trust_directions_and_unknown_skipped(tmp_path):
    domain_sid = "S-1-5-21-1-2-3"
    outbound = "S-1-5-21-9-9-9"
    inbound = "S-1-5-21-8-8-8"
    both = "S-1-5-21-7-7-7"
    numeric_out = "S-1-5-21-6-6-6"
    unknown = "S-1-5-21-5-5-5"
    domains = _write_json(
        tmp_path / "x_domains.json",
        {
            "data": [
                {
                    "ObjectIdentifier": domain_sid,
                    "Properties": {"name": "EXAMPLE.LOCAL"},
                    "Trusts": [
                        {
                            "TargetDomainSid": outbound,
                            "TargetDomainName": "OUT.LOCAL",
                            "TrustDirection": "Outbound",
                            "TrustType": "External",
                            "IsTransitive": False,
                        },
                        {
                            "TargetDomainSid": inbound,
                            "TrustDirection": "Inbound",
                        },
                        {
                            "TargetDomainSid": both,
                            "TrustDirection": "Bidirectional",
                        },
                        {"TargetDomainSid": numeric_out, "TrustDirection": 2},
                        {"TargetDomainSid": unknown},
                    ],
                    "Aces": [],
                }
            ],
            "meta": {"type": "domains", "count": 1, "version": 3},
        },
    )
    collection = parse_collection([domains], "Test")
    # Trusted -> trusting: this domain trusts `outbound`, so the edge runs
    # from the listed domain into this one.
    assert Edge(outbound, domain_sid, "Trust:Outbound") in collection.edges
    # Numeric directions are not guessed: collectors disagree on the base
    # (LDAP 1/2/3 versus a 0-based enum), so a number is skipped, not
    # silently read the wrong way round.
    assert all(
        edge.source != numeric_out and edge.target != numeric_out
        for edge in collection.edges
    )
    assert Edge(domain_sid, inbound, "Trust:Inbound") in collection.edges
    assert Edge(domain_sid, both, "Trust:Bidirectional") in collection.edges
    assert Edge(both, domain_sid, "Trust:Bidirectional") in collection.edges
    assert all(edge.target != unknown and edge.source != unknown for edge in collection.edges)
    assert collection.skipped_trust_edges == 2
    assert sum("trust edge(s) skipped" in w for w in collection.warnings) == 1


def test_kind_matching_uses_exact_tokens():
    from hound_delta.parser import kind_from_text

    assert kind_from_text("collection_users") == "User"
    assert kind_from_text("domain_users") == "User"
    assert kind_from_text("gpolocalgroup") == ""
    assert kind_from_text("GPOLocalGroup") == ""
    assert kind_from_text("superusers") == ""


def test_wrapped_collected_results_lists_are_unwrapped(tmp_path):
    # Some collectors wrap local-group and membership lists as
    # {"Collected": ..., "Results": [...]} instead of a bare list.
    user_sid = "S-1-5-21-1-2-3-1101"
    group_sid = "S-1-5-21-1-2-3-1201"
    computer_sid = "S-1-5-21-1-2-3-2101"
    ref = {"ObjectIdentifier": user_sid, "ObjectType": "User"}
    wrapped = {"Collected": True, "Results": [ref]}
    users = _write_json(
        tmp_path / "x_users.json",
        {
            "data": [
                {
                    "ObjectIdentifier": user_sid,
                    "Properties": {"name": "ALICE@EXAMPLE.LOCAL"},
                }
            ],
            "meta": {"type": "users", "count": 1},
        },
    )
    groups = _write_json(
        tmp_path / "x_groups.json",
        {
            "data": [
                {
                    "ObjectIdentifier": group_sid,
                    "Properties": {"name": "TEAM@EXAMPLE.LOCAL"},
                    "Members": wrapped,
                }
            ],
            "meta": {"type": "groups", "count": 1},
        },
    )
    computers = _write_json(
        tmp_path / "x_computers.json",
        {
            "data": [
                {
                    "ObjectIdentifier": computer_sid,
                    "Properties": {"name": "WS01@EXAMPLE.LOCAL"},
                    "LocalAdmins": wrapped,
                    "RemoteDesktopUsers": {"Collected": False, "Results": []},
                    "AllowedToAct": wrapped,
                }
            ],
            "meta": {"type": "computers", "count": 1},
        },
    )
    collection = parse_collection([users, groups, computers], "Test")
    assert Edge(user_sid, group_sid, "MemberOf") in collection.edges
    assert Edge(user_sid, computer_sid, "AdminTo") in collection.edges
    assert Edge(user_sid, computer_sid, "AllowedToAct") in collection.edges
    assert all(edge.label != "CanRDP" for edge in collection.edges)


def test_bare_hexish_name_resolves_by_name_not_as_id(tmp_path):
    # A bare member string that happens to contain only hex letters and a
    # dash ("DEAD-BEEF") is a name, not a bare id.
    user_sid = "S-1-5-21-1-2-3-1101"
    group_sid = "S-1-5-21-1-2-3-1201"
    users = _write_json(
        tmp_path / "x_users.json",
        {
            "data": [
                {
                    "ObjectIdentifier": user_sid,
                    "Properties": {"name": "DEAD-BEEF"},
                }
            ],
            "meta": {"type": "users"},
        },
    )
    groups = _write_json(
        tmp_path / "x_groups.json",
        {
            "data": [
                {
                    "ObjectIdentifier": group_sid,
                    "Properties": {"name": "TEAM@EXAMPLE.LOCAL"},
                    "Members": ["DEAD-BEEF"],
                }
            ],
            "meta": {"type": "groups"},
        },
    )
    collection = parse_collection([users, groups], "Test")
    assert Edge(user_sid, group_sid, "MemberOf") in collection.edges


def test_graph_export_integer_ids(tmp_path):
    path = _write_json(
        tmp_path / "graph.json",
        {
            "nodes": [
                {"id": 111, "name": "ALICE@EXAMPLE.LOCAL", "kind": "User"},
                {
                    "id": 512,
                    "name": "DOMAIN ADMINS@EXAMPLE.LOCAL",
                    "kind": "Group",
                    "highvalue": True,
                },
            ],
            "edges": [{"source": 111, "target": 512, "kind": "GenericAll"}],
        },
    )
    collection = parse_collection([path], "Test")
    assert Edge("111", "512", "GenericAll") in collection.edges
    assert is_high_value(collection.nodes["512"])


def test_ace_single_dict_and_principal_name(tmp_path):
    user_sid = "S-1-5-21-1-2-3-1101"
    group_sid = "S-1-5-21-1-2-3-512"
    users = _write_json(
        tmp_path / "x_users.json",
        {
            "data": [
                {
                    "ObjectIdentifier": user_sid,
                    "Properties": {"name": "ALICE@EXAMPLE.LOCAL"},
                }
            ],
            "meta": {"type": "users"},
        },
    )
    groups = _write_json(
        tmp_path / "x_groups.json",
        {
            "data": [
                {
                    "ObjectIdentifier": group_sid,
                    "Properties": {
                        "name": "DOMAIN ADMINS@EXAMPLE.LOCAL",
                        "highvalue": True,
                    },
                    # A lone ACE object instead of a list, name-only principal.
                    "Aces": {
                        "PrincipalName": "ALICE@EXAMPLE.LOCAL",
                        "RightName": ["AddMember"],
                    },
                }
            ],
            "meta": {"type": "groups"},
        },
    )
    collection = parse_collection([users, groups], "Test")
    assert Edge(user_sid, group_sid, "AddMember") in collection.edges


def test_wrong_types_do_not_traceback(tmp_path):
    path = _write_json(
        tmp_path / "x_users.json",
        {
            "data": [
                {"ObjectIdentifier": 12345, "Properties": {"name": "NUM@EXAMPLE.LOCAL"}},
                {"ObjectIdentifier": ["x"], "Properties": "oops"},
                {
                    "ObjectIdentifier": "S-1-5-21-1-2-3-1102",
                    "Properties": {"name": 123, "highvalue": "false"},
                    "Aces": [{"PrincipalSID": 999, "RightName": 42}],
                },
                42,
                None,
                {"ObjectIdentifier": "S-1-5-21-1-2-3-1103",
                 "Properties": {"name": "OK@EXAMPLE.LOCAL"}},
            ],
            "meta": {"type": "users"},
        },
    )
    collection = parse_collection([path], "Test")
    assert "12345" in collection.nodes
    assert "S-1-5-21-1-2-3-1103" in collection.nodes
    assert collection.skipped_entries >= 3
    # "false" as a string is not a truthy high-value flag.
    assert not is_high_value(collection.nodes["S-1-5-21-1-2-3-1102"])


def test_deeply_nested_and_control_char_names_do_not_traceback(tmp_path):
    good = _write_json(
        tmp_path / "x_users.json",
        {
            "data": [
                {
                    "ObjectIdentifier": "S-1-5-21-1-2-3-1101",
                    "Properties": {"name": "ALICE\nVerdict: FIXED@EXAMPLE.LOCAL"},
                }
            ],
            "meta": {"type": "users"},
        },
    )
    deep = tmp_path / "y_groups.json"
    deep.write_text('{"data":' + "[" * 3000 + "]" * 3000 + "}", encoding="utf-8")
    surrogate = tmp_path / "z_users.json"
    surrogate.write_text(
        '{"data":[{"ObjectIdentifier":"S-1-5-21-1-2-3-1102",'
        '"Properties":{"name":"BO\\ud800B@EXAMPLE.LOCAL"}}],'
        '"meta":{"type":"users"}}',
        encoding="utf-8",
    )
    collection = parse_collection([good, deep, surrogate], "Test")
    name = collection.node_name("S-1-5-21-1-2-3-1101")
    assert "\n" not in name
    assert "ALICE" in name
    assert len([w for w in collection.warnings if "y_groups.json" in w]) == 1
    other = collection.node_name("S-1-5-21-1-2-3-1102")
    other.encode("utf-8")  # lone surrogates must not survive to output
    assert "\ufffd" in other


def test_bom_crlf_and_meta_count_mismatch(tmp_path):
    payload = {
        "data": [
            {
                "ObjectIdentifier": "S-1-5-21-1-2-3-1101",
                "Properties": {"name": "ALICE@EXAMPLE.LOCAL"},
            }
        ],
        "meta": {"type": "users", "count": 7, "version": 3},
    }
    path = tmp_path / "x_users.json"
    text = json.dumps(payload).replace("\n", "\r\n")
    path.write_bytes(b"\xef\xbb\xbf" + text.encode("utf-8"))
    collection = parse_collection([path], "Test")
    assert collection.node_name("S-1-5-21-1-2-3-1101") == "ALICE@EXAMPLE.LOCAL"
    assert any("meta.count is 7" in w for w in collection.warnings)
