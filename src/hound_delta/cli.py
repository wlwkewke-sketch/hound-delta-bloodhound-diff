"""Command line for hound-delta: compare two BloodHound collections."""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Sequence
from pathlib import Path

from hound_delta import __version__
from hound_delta.output import build_payload, format_json, render_report
from hound_delta.parser import CollectionError, parse_collection
from hound_delta.paths import diff_collections


def _relax_stream_errors() -> None:
    # Collection names are directory data and can carry characters the
    # console encoding cannot represent (cp1252 on Windows). Writing the
    # report must degrade to replacement characters, not a traceback.
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="backslashreplace")
        except (AttributeError, ValueError, OSError):
            pass


def _silence_stdout() -> None:
    try:
        devnull = os.open(os.devnull, os.O_WRONLY)
        os.dup2(devnull, sys.stdout.fileno())
    except (AttributeError, OSError, ValueError):
        pass


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hound-delta",
        description=(
            "Diff two SharpHound/BloodHound collections at the attack-path level. "
            "Answers the retest question: which paths to high-value targets are "
            "fixed, still present, rerouted, or newly introduced?"
        ),
        epilog=(
            "Inputs: a folder of *_users.json / *_groups.json / *_computers.json / "
            "*_domains.json files, a single such file, or a zip archive of "
            "them, each shaped as "
            "a data array plus a meta object. Legacy PascalCase and "
            "camelCase/lowercase keys are both accepted; unknown fields are "
            "ignored. Identity is the object SID, so a renamed group with the "
            "same SID is reported as renamed, not as a new path. A path is only "
            "reported fixed when no route to the target remains at any length; "
            "one that survives by a longer route is reported rerouted. "
            "Default targets "
            "are high-value objects (Domain/Enterprise/Schema Admins and "
            "objects flagged high-value); default sources are all enabled "
            "user accounts. "
            "Exit codes: 0 = no new or still-present path, 1 = at least one NEW, "
            "STILL PRESENT or REROUTED path, 2 = usage or parse error."
        ),
    )
    parser.add_argument(
        "before",
        metavar="BEFORE",
        help="Earlier collection: folder or single collection JSON file",
    )
    parser.add_argument(
        "after",
        metavar="AFTER",
        help="Later collection: folder or single collection JSON file",
    )
    parser.add_argument(
        "--target",
        action="append",
        default=[],
        metavar="SID_OR_NAME",
        help=(
            "Restrict targets to this object (SID or full name, e.g. "
            "'DOMAIN ADMINS@EXAMPLE.LOCAL'). May be repeated. "
            "Default: high-value objects in each collection."
        ),
    )
    parser.add_argument(
        "--from",
        dest="sources",
        action="append",
        default=[],
        metavar="SID_OR_NAME",
        help=(
            "Restrict sources to this principal (SID or full name). "
            "May be repeated. Default: every enabled user account "
            "(an account the export marks disabled is included only when "
            "named here)."
        ),
    )
    parser.add_argument(
        "--max-length",
        type=int,
        default=5,
        metavar="N",
        help=(
            "Longest path to report, in hops (default: 5, range 1-10). "
            "A path that survives only by a longer route is still "
            "reported as rerouted, not fixed."
        ),
    )
    parser.add_argument(
        "--max-paths",
        type=int,
        default=2000,
        metavar="N",
        help="Maximum path records to emit (default: 2000)",
    )
    parser.add_argument(
        "--allow-empty-targets",
        action="store_true",
        help=(
            "Do not fail when a collection has no high-value targets. "
            "Without this flag an empty target set is a usage error, so an "
            "incomplete collection cannot masquerade as 'everything fixed'."
        ),
    )
    parser.add_argument(
        "--json",
        dest="json_output",
        action="store_true",
        help="Emit JSON on stdout instead of the human-readable report",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
        help="Show the tool version and exit",
    )
    return parser


def _flatten(values: Sequence[str]) -> list[str]:
    flattened: list[str] = []
    for value in values:
        for part in str(value).split(","):
            part = part.strip()
            if part:
                flattened.append(part)
    return flattened


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    _relax_stream_errors()

    if not 1 <= args.max_length <= 10:
        print("error: --max-length must be between 1 and 10", file=sys.stderr)
        return 2
    if args.max_paths < 1:
        print("error: --max-paths must be at least 1", file=sys.stderr)
        return 2

    before_path = Path(args.before)
    after_path = Path(args.after)
    try:
        same_input = before_path.resolve() == after_path.resolve()
    except (OSError, RuntimeError):
        same_input = False
    try:
        if same_input:
            print(
                "warning: BEFORE and AFTER are the same input; "
                "every path will show as still present",
                file=sys.stderr,
            )
        before = parse_collection([before_path], "Before")
        after = parse_collection([after_path], "After")
    except CollectionError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    for warning in before.warnings + after.warnings:
        print(f"warning: {warning}", file=sys.stderr)

    targets = _flatten(args.target) or None
    sources = _flatten(args.sources) or None
    # An explicitly passed but empty --from/--target ("" or "," only) must
    # not silently widen the run to every source or every high-value
    # target: that reads as a deliberate restriction the user never made.
    if args.target and not targets:
        print("error: --target was given an empty value; pass a SID or "
              "exact name, or omit the flag", file=sys.stderr)
        return 2
    if args.sources and not sources:
        print("error: --from was given an empty value; pass a SID or "
              "exact name, or omit the flag", file=sys.stderr)
        return 2
    result = diff_collections(
        before,
        after,
        targets=targets,
        sources=sources,
        max_length=args.max_length,
        max_paths=args.max_paths,
    )
    for warning in result.warnings:
        print(f"warning: {warning}", file=sys.stderr)

    # An explicit name that resolves on neither side is a typo, not an
    # empty result: reporting it as "nothing to roll back" would read as
    # fixed. (Resolving on one side only is the normal renamed/deleted
    # retest case and proceeds.)
    if targets and not result.before_targets and not result.after_targets:
        print(
            "error: no --target value was found in either collection "
            "(check the SID or exact name spelling)",
            file=sys.stderr,
        )
        return 2
    if sources and not result.before_sources and not result.after_sources:
        print(
            "error: no --from value was found in either collection "
            "(check the SID or exact name spelling)",
            file=sys.stderr,
        )
        return 2

    if not args.allow_empty_targets:
        empty = []
        if not result.before_targets:
            empty.append("Before")
        if not result.after_targets:
            empty.append("After")
        if empty:
            hint = (
                "the given --target matched nothing in that collection"
                if targets
                else "pass --target or --allow-empty-targets"
            )
            print(
                "error: no high-value targets found in "
                + " and ".join(empty)
                + f" collection(s); {hint} "
                "(refusing to report an incomplete collection as fixed)",
                file=sys.stderr,
            )
            return 2

    remaining = (
        result.summary["NEW"]
        + result.summary["STILL PRESENT"]
        + result.summary["REROUTED"]
    )
    if args.json_output:
        text = format_json(build_payload(result)) + "\n"
    else:
        text = render_report(result)
    try:
        sys.stdout.write(text)
    except BrokenPipeError:
        _silence_stdout()
    return 1 if remaining else 0


if __name__ == "__main__":
    raise SystemExit(main())
