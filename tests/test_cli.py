"""CLI tests: banner placement, exit codes, JSON shape."""

import json

import pytest
from conftest import AFTER_DIR, BEFORE_DIR

from hound_delta import __version__
from hound_delta.cli import main


def test_help_and_version(capsys):
    with pytest.raises(SystemExit) as excinfo:
        main(["--help"])
    assert excinfo.value.code == 0
    out = capsys.readouterr().out
    for flag in ("--target", "--from", "--max-length", "--json", "--version"):
        assert flag in out
    with pytest.raises(SystemExit) as excinfo:
        main(["--version"])
    assert excinfo.value.code == 0
    assert __version__ in capsys.readouterr().out


def test_human_report_exit1_and_no_banner_offline(capsys):
    # Offline file parser: no authorized-use banner (that is for tools
    # that touch the network), and nothing but the report on stdout.
    code = main([str(BEFORE_DIR), str(AFTER_DIR)])
    captured = capsys.readouterr()
    assert code == 1
    assert "Authorized use only" not in captured.err
    assert "Authorized use only" not in captured.out
    assert "Verdict: NOT FIXED" in captured.out
    assert "CAROL@EXAMPLE.LOCAL" in captured.out
    assert "LEGACYOPS@EXAMPLE.LOCAL -> LEGACY OPERATIONS@EXAMPLE.LOCAL" in captured.out
    assert "NEW (regression)" in captured.out


def test_json_output_summary_and_paths(capsys):
    code = main([str(BEFORE_DIR), str(AFTER_DIR), "--json"])
    captured = capsys.readouterr()
    assert code == 1
    payload = json.loads(captured.out)
    assert payload["tool"] == "hound-delta"
    assert payload["version"] == __version__
    assert payload["summary"]["FIXED"] == 1
    assert payload["summary"]["STILL PRESENT"] == 1
    assert payload["summary"]["REROUTED"] == 1
    assert payload["summary"]["NEW"] == 1
    statuses = {path["status"] for path in payload["paths"]}
    assert statuses == {"FIXED", "STILL PRESENT", "REROUTED", "NEW"}
    new_path = [p for p in payload["paths"] if p["status"] == "NEW"][0]
    assert new_path["source"]["name"] == "CAROL@EXAMPLE.LOCAL"
    assert new_path["target"]["name"] == "DOMAIN ADMINS@EXAMPLE.LOCAL"
    assert new_path["length"] == 2
    assert new_path["remediation"]
    renamed = payload["node_diff"]["renamed"]
    assert len(renamed) == 1
    assert renamed[0]["before_name"] == "LEGACYOPS@EXAMPLE.LOCAL"
    assert payload["edge_diff"]["removed"][0]["label"] == "GenericAll"


def test_fixed_only_run_exits_zero(capsys):
    code = main(
        [
            str(BEFORE_DIR),
            str(AFTER_DIR),
            "--from",
            "ALICE@EXAMPLE.LOCAL",
        ]
    )
    captured = capsys.readouterr()
    assert code == 0
    assert "Verdict: FIXED" in captured.out


def test_clean_collections_exit_zero(tmp_path, capsys):
    clean = tmp_path / "clean"
    clean.mkdir()
    payload = {
        "data": [
            {
                "ObjectIdentifier": "S-1-5-21-1-2-3-512",
                "Properties": {
                    "name": "DOMAIN ADMINS@EXAMPLE.LOCAL",
                    "highvalue": True,
                },
            },
            {
                "ObjectIdentifier": "S-1-5-21-1-2-3-1101",
                "Properties": {"name": "ALICE@EXAMPLE.LOCAL"},
            },
        ],
        "meta": {"type": "groups"},
    }
    (clean / "collection_groups.json").write_text(
        json.dumps(payload), encoding="utf-8"
    )
    # User-typed node inside a groups file still parses, but has no edges.
    code = main([str(clean), str(clean)])
    captured = capsys.readouterr()
    assert code == 0
    assert "No attack paths" in captured.out


def test_missing_input_exit2(capsys):
    assert main(["does-not-exist-before", "does-not-exist-after"]) == 2
    assert "error" in capsys.readouterr().err


def test_malformed_only_collection_exit2(tmp_path, capsys):
    bad = tmp_path / "bad.json"
    bad.write_text("{oops", encoding="utf-8")
    assert main([str(bad), str(AFTER_DIR)]) == 2


def test_no_targets_refused_unless_allowed(tmp_path, capsys):
    folder = tmp_path / "plain"
    folder.mkdir()
    payload = {
        "data": [
            {
                "ObjectIdentifier": "S-1-5-21-1-2-3-1101",
                "Properties": {"name": "ALICE@EXAMPLE.LOCAL"},
            }
        ],
        "meta": {"type": "users"},
    }
    (folder / "collection_users.json").write_text(
        json.dumps(payload), encoding="utf-8"
    )
    assert main([str(folder), str(folder)]) == 2
    capsys.readouterr()
    assert main([str(folder), str(folder), "--allow-empty-targets"]) == 0


def test_beyond_max_length_reroute_is_not_reported_fixed(capsys):
    # Dave's before-route is 3 hops, his after-route is 2 hops. Capping at
    # 2 must not read as NEW (or, mirrored, a longer after-route as FIXED).
    code = main(
        [
            str(BEFORE_DIR),
            str(AFTER_DIR),
            "--from",
            "DAVE@EXAMPLE.LOCAL",
            "--max-length",
            "2",
        ]
    )
    captured = capsys.readouterr()
    assert code == 1
    assert "REROUTED" in captured.out
    assert "beyond --max-length" in captured.out
    assert "Verdict: NOT FIXED" in captured.out


def test_beyond_max_length_json_flags(capsys):
    code = main(
        [
            str(BEFORE_DIR),
            str(AFTER_DIR),
            "--from",
            "DAVE@EXAMPLE.LOCAL",
            "--max-length",
            "2",
            "--json",
        ]
    )
    captured = capsys.readouterr()
    assert code == 1
    payload = json.loads(captured.out)
    (path,) = payload["paths"]
    assert path["status"] == "REROUTED"
    assert path["before_found_beyond_max_length"] is True
    assert "after_found_beyond_max_length" not in path


def test_invalid_max_length_exit2(capsys):
    assert main([str(BEFORE_DIR), str(AFTER_DIR), "--max-length", "99"]) == 2
    assert "--max-length" in capsys.readouterr().err


def test_json_warnings_include_parse_warnings(tmp_path, capsys):
    folder = tmp_path / "mixed"
    folder.mkdir()
    payload = {
        "data": [
            {
                "ObjectIdentifier": "S-1-5-21-1-2-3-512",
                "Properties": {
                    "name": "DOMAIN ADMINS@EXAMPLE.LOCAL",
                    "highvalue": True,
                },
            }
        ],
        "meta": {"type": "groups", "count": 9},
    }
    (folder / "collection_groups.json").write_text(
        json.dumps(payload), encoding="utf-8"
    )
    code = main([str(folder), str(folder), "--json"])
    captured = capsys.readouterr()
    assert code == 0
    warnings = json.loads(captured.out)["warnings"]
    assert any("meta.count is 9" in w for w in warnings)


def test_unknown_from_is_usage_error_not_fixed(capsys):
    # A typo'd --from must not exit 0 looking like "everything fixed".
    code = main(
        [str(BEFORE_DIR), str(AFTER_DIR), "--from", "NOPE@EXAMPLE.LOCAL"]
    )
    captured = capsys.readouterr()
    assert code == 2
    assert "no --from value was found" in captured.err
    assert "Verdict" not in captured.out


def test_unknown_target_is_usage_error(capsys):
    code = main(
        [str(BEFORE_DIR), str(AFTER_DIR), "--target", "NOPE@EXAMPLE.LOCAL", "--json"]
    )
    captured = capsys.readouterr()
    assert code == 2
    assert "no --target value was found" in captured.err
    assert captured.out.strip() == ""


def test_from_target_itself_is_usage_error(capsys):
    code = main(
        [
            str(BEFORE_DIR),
            str(AFTER_DIR),
            "--from",
            "DOMAIN ADMINS@EXAMPLE.LOCAL",
        ]
    )
    captured = capsys.readouterr()
    assert code == 2
    assert "no --from value was found" in captured.err


@pytest.mark.parametrize("value", ["", "  ", ","])
def test_empty_from_value_is_usage_error_not_everyone(capsys, value):
    # An explicitly empty --from must not widen to every enabled user.
    code = main([str(BEFORE_DIR), str(AFTER_DIR), "--from", value])
    captured = capsys.readouterr()
    assert code == 2
    assert "empty" in captured.err
    assert "Verdict" not in captured.out


@pytest.mark.parametrize("value", ["", ","])
def test_empty_target_value_is_usage_error_not_default(capsys, value):
    code = main([str(BEFORE_DIR), str(AFTER_DIR), "--target", value])
    captured = capsys.readouterr()
    assert code == 2
    assert "empty" in captured.err
    assert "Verdict" not in captured.out


def _write_collection(folder, users, groups):
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "collection_users.json").write_text(
        json.dumps({"data": users, "meta": {"type": "users"}}),
        encoding="utf-8",
    )
    (folder / "collection_groups.json").write_text(
        json.dumps({"data": groups, "meta": {"type": "groups"}}),
        encoding="utf-8",
    )


def test_edge_diff_count_is_the_true_total_when_truncated(tmp_path, capsys):
    sid = "S-1-5-21-1-2-3"
    user = {
        "ObjectIdentifier": f"{sid}-1101",
        "Properties": {"name": "ALICE@EXAMPLE.LOCAL", "enabled": True},
        "Aces": [],
    }
    domain_admins = {
        "ObjectIdentifier": f"{sid}-512",
        "Properties": {
            "name": "DOMAIN ADMINS@EXAMPLE.LOCAL",
            "highvalue": True,
        },
        "Members": [],
        "Aces": [],
    }
    before = tmp_path / "before"
    after = tmp_path / "after"
    _write_collection(before, [user], [domain_admins])
    extra_groups = [domain_admins]
    for index in range(1005):
        extra_groups.append(
            {
                "ObjectIdentifier": f"{sid}-{9000 + index}",
                "Properties": {"name": f"EXTRA{index}@EXAMPLE.LOCAL"},
                "Members": [],
                "Aces": [
                    {
                        "PrincipalSID": f"{sid}-1101",
                        "PrincipalType": "User",
                        "RightName": "GenericRead",
                    }
                ],
            }
        )
    _write_collection(after, [user], extra_groups)

    code = main([str(before), str(after)])
    captured = capsys.readouterr()
    assert code == 0
    assert "Edges: 1005 added, 0 removed (list truncated)" in captured.out

    code = main([str(before), str(after), "--json"])
    captured = capsys.readouterr()
    assert code == 0
    edge_diff = json.loads(captured.out)["edge_diff"]
    assert edge_diff["added_count"] == 1005
    assert edge_diff["removed_count"] == 0
    assert len(edge_diff["added"]) == 1000
    assert edge_diff["truncated"] is True


def test_beyond_cap_count_survives_path_truncation(tmp_path, capsys):
    sid = "S-1-5-21-1-2-3"

    def entry(rid, name, **extra):
        base = {
            "ObjectIdentifier": f"{sid}-{rid}",
            "Properties": {"name": name},
        }
        base.update(extra)
        return base

    def build(folder, direct):
        users = [
            entry(1101, "ALICE@EXAMPLE.LOCAL", Aces=[]),
            entry(1102, "BOB@EXAMPLE.LOCAL", Aces=[]),
        ]
        for user in users:
            user["Properties"]["enabled"] = True
        groups = [
            entry(
                1201,
                "G1@EXAMPLE.LOCAL",
                Members=[{"ObjectIdentifier": f"{sid}-1101"}],
                Aces=[],
            ),
            entry(
                1202,
                "G2@EXAMPLE.LOCAL",
                Members=[{"ObjectIdentifier": f"{sid}-1102"}],
                Aces=[],
            ),
        ]
        domain_admins = entry(
            512, "DOMAIN ADMINS@EXAMPLE.LOCAL", Members=[], Aces=[]
        )
        domain_admins["Properties"]["highvalue"] = True
        if direct:
            # Two-hop routes: Alice -> G1 -GenericWrite-> DA (the ACE is
            # listed on DA, held by G1).
            domain_admins["Aces"] = [
                {
                    "PrincipalSID": f"{sid}-1201",
                    "PrincipalType": "Group",
                    "RightName": "GenericWrite",
                },
                {
                    "PrincipalSID": f"{sid}-1202",
                    "PrincipalType": "Group",
                    "RightName": "GenericWrite",
                },
            ]
        else:
            # Three-hop routes via a shared middle group:
            # user -> G1/G2 -GenericAll-> MIDDLE -AddMember-> DA.
            middle = entry(
                1203,
                "MIDDLE@EXAMPLE.LOCAL",
                Members=[],
                Aces=[
                    {
                        "PrincipalSID": f"{sid}-1201",
                        "PrincipalType": "Group",
                        "RightName": "GenericAll",
                    },
                    {
                        "PrincipalSID": f"{sid}-1202",
                        "PrincipalType": "Group",
                        "RightName": "GenericAll",
                    },
                ],
            )
            groups.append(middle)
            domain_admins["Aces"] = [
                {
                    "PrincipalSID": f"{sid}-1203",
                    "PrincipalType": "Group",
                    "RightName": "AddMember",
                }
            ]
        _write_collection(folder, users, groups + [domain_admins])

    before = tmp_path / "before"
    after = tmp_path / "after"
    build(before, direct=False)
    build(after, direct=True)
    code = main(
        [
            str(before),
            str(after),
            "--max-length",
            "2",
            "--max-paths",
            "1",
        ]
    )
    captured = capsys.readouterr()
    assert code == 1
    assert "2 path(s) were found only beyond --max-length" in captured.out
