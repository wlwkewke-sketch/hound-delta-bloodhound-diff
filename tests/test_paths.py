"""Path computation and diff classification tests."""

from conftest import (
    ALICE_SID,
    BOB_SID,
    CAROL_SID,
    DA_SID,
    DAVE_SID,
    LEGACYOPS_SID,
    SRV01_SID,
)

from hound_delta.parser import Collection, Edge, Node
from hound_delta.paths import (
    STATUS_FIXED,
    STATUS_NEW,
    STATUS_REROUTED,
    STATUS_STILL,
    diff_collections,
    severity_for,
)


def _by_source(result):
    return {record.source_id: record for record in result.paths}


def test_diff_buckets_exact_on_fixtures(before_collection, after_collection):
    result = diff_collections(before_collection, after_collection)
    by_source = _by_source(result)
    assert set(by_source) == {ALICE_SID, BOB_SID, CAROL_SID, DAVE_SID}
    assert by_source[ALICE_SID].status == STATUS_FIXED
    assert by_source[BOB_SID].status == STATUS_STILL
    assert by_source[CAROL_SID].status == STATUS_NEW
    assert by_source[DAVE_SID].status == STATUS_REROUTED
    assert result.summary[STATUS_FIXED] == 1
    assert result.summary[STATUS_STILL] == 1
    assert result.summary[STATUS_REROUTED] == 1
    assert result.summary[STATUS_NEW] == 1
    assert result.summary["before_paths"] == 3
    assert result.summary["after_paths"] == 3


def test_fixed_path_chain_is_the_old_route(before_collection, after_collection):
    result = diff_collections(before_collection, after_collection)
    record = _by_source(result)[ALICE_SID]
    assert record.edge_labels == ("MemberOf", "GenericAll", "AddMember")
    assert record.length == 3
    assert before_collection.node_name(record.nodes[-1]) == "DOMAIN ADMINS@EXAMPLE.LOCAL"


def test_renamed_group_same_sid_stays_still_present(before_collection, after_collection):
    result = diff_collections(before_collection, after_collection)
    record = _by_source(result)[BOB_SID]
    assert record.status == STATUS_STILL
    assert LEGACYOPS_SID in record.nodes
    assert result.nodes_renamed == [
        {
            "id": LEGACYOPS_SID,
            "before_name": "LEGACYOPS@EXAMPLE.LOCAL",
            "after_name": "LEGACY OPERATIONS@EXAMPLE.LOCAL",
        }
    ]


def test_edge_diff_counts(before_collection, after_collection):
    result = diff_collections(before_collection, after_collection)
    assert len(result.edges_added) == 3
    assert len(result.edges_removed) == 1
    assert result.edges_removed[0].label == "GenericAll"
    added_labels = {(e.source, e.target, e.label) for e in result.edges_added}
    assert (CAROL_SID, "S-1-5-21-1111111111-2222222222-3333333333-1204", "MemberOf") in added_labels
    assert result.nodes_added == []
    assert result.nodes_removed == []


def test_max_length_two_excludes_three_hop_routes(before_collection, after_collection):
    result = diff_collections(before_collection, after_collection, max_length=2)
    by_source = _by_source(result)
    # Alice's only route is 3 hops before and absent after, so no
    # within-cap path exists on either side and she is out of scope here.
    assert ALICE_SID not in by_source
    assert by_source[BOB_SID].status == STATUS_STILL
    assert by_source[CAROL_SID].status == STATUS_NEW
    # Dave's old 3-hop route is beyond the cap but still existed, so his
    # 2-hop route is a reroute, not a new path.
    assert by_source[DAVE_SID].status == STATUS_REROUTED
    assert by_source[DAVE_SID].before_beyond_max_length is True
    assert by_source[DAVE_SID].after_beyond_max_length is False
    assert len(by_source[DAVE_SID].before_edges) == 3
    assert len(by_source[DAVE_SID].after_edges) == 2


def test_from_restriction_limits_sources(before_collection, after_collection):
    result = diff_collections(
        before_collection, after_collection, sources=["ALICE@EXAMPLE.LOCAL"]
    )
    assert [record.source_id for record in result.paths] == [ALICE_SID]
    assert result.paths[0].status == STATUS_FIXED


def test_target_override_to_srv01(before_collection, after_collection):
    result = diff_collections(
        before_collection, after_collection, targets=[SRV01_SID]
    )
    by_source = _by_source(result)
    # Bob reaches SRV01 via LegacyOps in both collections; Dave only joins
    # LegacyOps in the later one, so his SRV01 path is NEW.
    assert set(by_source) == {BOB_SID, DAVE_SID}
    assert by_source[BOB_SID].status == STATUS_STILL
    assert by_source[BOB_SID].target_id == SRV01_SID
    assert by_source[DAVE_SID].status == STATUS_NEW


def test_severity_calibration():
    assert severity_for(("GenericAll",)) == "CRITICAL"
    assert severity_for(("WriteDacl",)) == "CRITICAL"
    # Direct takeover rights on the target itself are CRITICAL.
    assert severity_for(("Owns",)) == "CRITICAL"
    assert severity_for(("AddMember",)) == "CRITICAL"
    assert severity_for(("AddSelf",)) == "CRITICAL"
    assert severity_for(("AddKeyCredentialLink",)) == "CRITICAL"
    assert severity_for(("AllExtendedRights",)) == "CRITICAL"
    assert severity_for(("MemberOf", "GenericAll")) == "HIGH"
    assert severity_for(("MemberOf", "GenericWrite")) == "HIGH"
    assert severity_for(("MemberOf", "MemberOf", "AddMember")) == "HIGH"
    # A single replication right is only half of the DCSync pair: on its
    # own it replicates nothing and is not a privilege step.
    assert severity_for(("GetChangesAll",)) == "LOW"
    assert severity_for(("GetChanges",)) == "LOW"
    assert severity_for(("GetChanges", "GetChangesAll")) == "LOW"
    # The pair itself, presented as one DCSync hop, is a direct takeover.
    assert severity_for(("DCSync",)) == "CRITICAL"
    assert severity_for(("MemberOf", "DCSync")) == "HIGH"
    assert severity_for(("AddChild",)) == "HIGH"
    assert severity_for(("WriteSPN",)) == "HIGH"
    assert severity_for(("ReadLAPSPassword",)) == "HIGH"
    assert severity_for(("SyncLAPSPassword",)) == "HIGH"
    assert severity_for(("WriteAccountRestrictions",)) == "HIGH"
    assert severity_for(("ReadGMSAPassword",)) == "HIGH"
    assert severity_for(("GenericRead",)) == "MEDIUM"
    assert severity_for(("MemberOf", "MemberOf", "MemberOf", "MemberOf")) == "LOW"


def test_direct_genericall_diff_is_critical():
    user = Node(ALICE_SID, "ALICE@EXAMPLE.LOCAL", "User")
    da = Node(
        DA_SID,
        "DOMAIN ADMINS@EXAMPLE.LOCAL",
        "Group",
        properties={"highvalue": True},
    )
    before = Collection(
        label="Before",
        nodes={ALICE_SID: user, DA_SID: da},
        edges={Edge(ALICE_SID, DA_SID, "GenericAll")},
    )
    after = Collection(
        label="After",
        nodes={
            ALICE_SID: Node(ALICE_SID, "ALICE@EXAMPLE.LOCAL", "User"),
            DA_SID: Node(
                DA_SID,
                "DOMAIN ADMINS@EXAMPLE.LOCAL",
                "Group",
                properties={"highvalue": True},
            ),
        },
        edges=set(),
    )
    result = diff_collections(before, after)
    assert len(result.paths) == 1
    assert result.paths[0].status == STATUS_FIXED
    assert result.paths[0].severity == "CRITICAL"


def test_no_path_for_unprivileged_user(before_collection, after_collection):
    result = diff_collections(
        before_collection, after_collection, sources=["ERIN@EXAMPLE.LOCAL"]
    )
    assert result.paths == []


def _synthetic(before_edges, after_edges, extra_nodes=()):
    def build(label, edges):
        nodes = {
            ALICE_SID: Node(ALICE_SID, "ALICE@EXAMPLE.LOCAL", "User"),
            DA_SID: Node(
                DA_SID,
                "DOMAIN ADMINS@EXAMPLE.LOCAL",
                "Group",
                properties={"highvalue": True},
            ),
        }
        for node in extra_nodes:
            nodes[node.object_id] = node
        return Collection(label=label, nodes=nodes, edges=set(edges))

    return build("Before", before_edges), build("After", after_edges)


def test_reroute_beyond_max_length_is_not_fixed():
    g1 = "S-1-5-21-1-2-3-1201"
    g2 = "S-1-5-21-1-2-3-1202"
    g3 = "S-1-5-21-1-2-3-1203"
    groups = [
        Node(g1, "G1@EXAMPLE.LOCAL", "Group"),
        Node(g2, "G2@EXAMPLE.LOCAL", "Group"),
        Node(g3, "G3@EXAMPLE.LOCAL", "Group"),
    ]
    before, after = _synthetic(
        [Edge(ALICE_SID, g1, "MemberOf"), Edge(g1, DA_SID, "GenericAll")],
        [
            Edge(ALICE_SID, g1, "MemberOf"),
            Edge(g1, g2, "MemberOf"),
            Edge(g2, g3, "MemberOf"),
            Edge(g3, DA_SID, "GenericAll"),
        ],
        groups,
    )
    result = diff_collections(before, after, max_length=2)
    assert len(result.paths) == 1
    record = result.paths[0]
    # The 2-hop route was replaced by a 4-hop route: rerouted, not fixed.
    assert record.status == STATUS_REROUTED
    assert record.after_beyond_max_length is True
    assert record.before_beyond_max_length is False
    assert len(record.after_edges) == 4
    assert result.summary[STATUS_FIXED] == 0
    assert result.summary[STATUS_REROUTED] == 1


def test_new_beyond_max_length_before_side_is_rerouted():
    g1 = "S-1-5-21-1-2-3-1201"
    g2 = "S-1-5-21-1-2-3-1202"
    g3 = "S-1-5-21-1-2-3-1203"
    groups = [
        Node(g1, "G1@EXAMPLE.LOCAL", "Group"),
        Node(g2, "G2@EXAMPLE.LOCAL", "Group"),
        Node(g3, "G3@EXAMPLE.LOCAL", "Group"),
    ]
    before, after = _synthetic(
        [
            Edge(ALICE_SID, g1, "MemberOf"),
            Edge(g1, g2, "MemberOf"),
            Edge(g2, g3, "MemberOf"),
            Edge(g3, DA_SID, "GenericAll"),
        ],
        [Edge(ALICE_SID, g1, "MemberOf"), Edge(g1, DA_SID, "GenericAll")],
        groups,
    )
    result = diff_collections(before, after, max_length=2)
    assert len(result.paths) == 1
    record = result.paths[0]
    assert record.status == STATUS_REROUTED
    assert record.before_beyond_max_length is True
    assert result.summary[STATUS_NEW] == 0


def test_summary_counts_survive_path_truncation():
    bob = Node(BOB_SID, "BOB@EXAMPLE.LOCAL", "User")
    before, after = _synthetic(
        [Edge(ALICE_SID, DA_SID, "MemberOf")],
        [Edge(BOB_SID, DA_SID, "GenericAll")],
    )
    before.nodes[BOB_SID] = bob
    after.nodes[BOB_SID] = bob
    result = diff_collections(before, after, max_paths=1)
    assert result.paths_truncated is True
    assert len(result.paths) == 1
    # Both records exist even though only one is emitted.
    assert result.summary[STATUS_FIXED] == 1
    assert result.summary[STATUS_NEW] == 1


def test_direct_memberof_and_admin_severity():
    assert severity_for(("MemberOf",)) == "CRITICAL"
    assert severity_for(("AdminTo",)) == "HIGH"
    assert severity_for(("AllowedToDelegate",)) == "HIGH"
    assert severity_for(("HasSession",)) == "MEDIUM"


def test_parallel_edges_show_strongest_right():
    # Both rights exist between the same pair; the path must name the
    # takeover right, not whichever label sorts first alphabetically.
    before, after = _synthetic(
        [Edge(ALICE_SID, DA_SID, "GenericRead"), Edge(ALICE_SID, DA_SID, "WriteDacl")],
        [],
    )
    result = diff_collections(before, after)
    assert result.paths[0].edge_labels == ("WriteDacl",)
    assert result.paths[0].severity == "CRITICAL"

    before, after = _synthetic(
        [Edge(ALICE_SID, DA_SID, "AddMember"), Edge(ALICE_SID, DA_SID, "GenericAll")],
        [],
    )
    result = diff_collections(before, after)
    assert result.paths[0].edge_labels == ("GenericAll",)
    assert result.paths[0].severity == "CRITICAL"


def test_ambiguous_name_is_not_silently_picked():
    from hound_delta.paths import resolve_node_ids

    coll = Collection(
        label="T",
        nodes={
            "S-1": Node("S-1", "SAME@EXAMPLE.LOCAL", "User"),
            "S-2": Node("S-2", "SAME@EXAMPLE.LOCAL", "User"),
        },
    )
    resolved, unresolved = resolve_node_ids(coll, ["SAME@EXAMPLE.LOCAL", "S-1"])
    assert resolved == ["S-1"]
    assert unresolved == ["SAME@EXAMPLE.LOCAL"]


def test_from_a_target_warns_and_yields_no_source(before_collection, after_collection):
    result = diff_collections(
        before_collection, after_collection, sources=["DOMAIN ADMINS@EXAMPLE.LOCAL"]
    )
    assert result.paths == []
    assert result.before_sources == []
    assert any("is a target" in w for w in result.warnings)


def test_sid_case_difference_and_rename_stay_still_present(tmp_path):
    import json

    from hound_delta.parser import parse_collection

    def write(label, user_sid, group_name):
        folder = tmp_path / label
        folder.mkdir()
        users = {
            "data": [
                {
                    "ObjectIdentifier": user_sid,
                    "Properties": {"name": "ALICE@EXAMPLE.LOCAL"},
                }
            ],
            "meta": {"type": "users", "count": 1, "version": 3},
        }
        groups = {
            "data": [
                {
                    "ObjectIdentifier": "S-1-5-21-1-2-3-1201",
                    "Properties": {"name": group_name},
                    "Members": [
                        {
                            "ObjectIdentifier": user_sid.lower(),
                            "ObjectType": "User",
                        }
                    ],
                    "Aces": [],
                },
                {
                    "ObjectIdentifier": DA_SID,
                    "Properties": {
                        "name": "DOMAIN ADMINS@EXAMPLE.LOCAL",
                        "highvalue": True,
                    },
                    "Aces": [
                        {
                            "PrincipalSID": "s-1-5-21-1-2-3-1201",
                            "PrincipalType": "Group",
                            "RightName": "GenericAll",
                        }
                    ],
                    "Members": [],
                },
            ],
            "meta": {"type": "groups", "count": 2, "version": 3},
        }
        (folder / "collection_users.json").write_text(
            json.dumps(users), encoding="utf-8"
        )
        (folder / "collection_groups.json").write_text(
            json.dumps(groups), encoding="utf-8"
        )
        return parse_collection([folder], label)

    before = write("before", "s-1-5-21-1-2-3-1101", "TEAM@EXAMPLE.LOCAL")
    after = write("after", "S-1-5-21-1-2-3-1101", "TEAM RENAMED@EXAMPLE.LOCAL")
    result = diff_collections(before, after)
    assert [record.status for record in result.paths] == [STATUS_STILL]
    assert result.nodes_renamed == [
        {
            "id": "S-1-5-21-1-2-3-1201",
            "before_name": "TEAM@EXAMPLE.LOCAL",
            "after_name": "TEAM RENAMED@EXAMPLE.LOCAL",
        }
    ]

    # A change in name casing alone is not a rename.
    cased = write("cased", "S-1-5-21-1-2-3-1101", "team@EXAMPLE.LOCAL")
    result = diff_collections(before, cased)
    assert result.nodes_renamed == []
    assert [record.status for record in result.paths] == [STATUS_STILL]
