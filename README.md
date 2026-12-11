# hound-delta

[![CI](https://github.com/kayal-cyber/hound-delta-bloodhound-diff/actions/workflows/ci.yml/badge.svg)](https://github.com/kayal-cyber/hound-delta-bloodhound-diff/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![Made by KAYAL](https://img.shields.io/badge/made%20by-KAYAL-0b7285)](https://github.com/kayal-cyber)
[![GitHub stars](https://img.shields.io/github/stars/kayal-cyber/hound-delta-bloodhound-diff?style=social)](https://github.com/kayal-cyber/hound-delta-bloodhound-diff)

> Diff two BloodHound collections at the attack-path level and prove which
> paths a remediation actually removed.

After a client fixes the findings from an internal test, you re-run
SharpHound and have to answer one question: which paths to Domain Admins
that existed before are gone, which are still there, and which are new?
Counting nodes or edges does not answer it. `hound-delta` normalizes both
collections, finds the shortest path from each user account to each
high-value target in each one, and diffs the paths themselves, with the
edge chain as evidence for every line.

## Why another tool?

BloodHound shows one collection at a time; there is no built-in way to ask
"is this exact path still present in the new collection?".
`hound-delta` does that diff by object SID, so a renamed group reports as a
rename instead of a false fixed-plus-new pair, and a path that survives by
a different route reports as rerouted instead of fixed. The output is a
line-by-line retest table a client can sign off.

## Features

- Path-level diff between two collections: `FIXED`, `STILL PRESENT`,
  `REROUTED` (reachable in both, different route), and `NEW`, per
  (source, target) pair, with the full edge chain for each. A path that
  survives only by a longer route than `--max-length` reads as
  `REROUTED` (flagged as found beyond the cap), never `FIXED`: fixed
  means no route to the target remains at any length.
- Node and edge diff alongside: added/removed nodes, renamed nodes (same
  SID, new name), added/removed edges.
- Per-hop change annotation on surviving paths: each hop of the before
  chain is marked `kept`, `replaced` (same SID pair, different right), or
  `removed`, matched by SID so a rename does not count as a change. The
  retest table shows which hop the client actually changed.
- Shared-hop ranking scoped to the retest: before-collection hops ranked
  by how many STILL PRESENT and REROUTED before-paths use them. Counts
  cover every record before the `--max-paths` emit cap; the full ranking
  is in the `--json` output under `surviving_hops`.
- Severity per path (a direct takeover right on the target, such as
  `GenericAll`, `WriteDacl`, `Owns`, `AddMember` or `AddKeyCredentialLink`,
  is CRITICAL; the same rights over a longer chain are HIGH), plus a
  plain-language explanation and a fix for every hop. A principal holding
  both `GetChanges` and `GetChangesAll` on the same object shows as one
  `DCSync` hop (CRITICAL direct); a lone replication half, or `GenericRead`
  alone, is not treated as a privilege step toward a target, since neither
  grants control of the target object. The underlying ACEs still appear in
  the edge diff.
- Restrict the question with `--from` (one principal) or `--target` (one
  high-value object), and cap the search with `--max-length`. A `--from` or
  `--target` value that resolves on neither side is a usage error, so a
  typo cannot read as "fixed". Default sources are enabled user accounts;
  an account the export marks `enabled: false` is used only when named
  with `--from`.
- Refuses to call an incomplete collection "fixed": if either side has no
  high-value targets, that is a usage error unless
  `--allow-empty-targets` is passed.
- Human-readable report or `--json`; warnings on stderr, data on stdout.
  No network access, standard library only.

## Installation

With [pipx](https://pipx.pypa.io/) (recommended for CLI tools):

```bash
pipx install git+https://github.com/kayal-cyber/hound-delta-bloodhound-diff
```

Or from a clone:

```bash
git clone https://github.com/kayal-cyber/hound-delta-bloodhound-diff
cd hound-delta-bloodhound-diff
pip install .
```

## Usage

Each argument is a folder of collection files, a single collection file, or
a zip archive of collection files:

```bash
# Full retest: January collection vs the new one
hound-delta ./january ./retest

# One account, one target
hound-delta ./january ./retest \
  --from ALICE@EXAMPLE.LOCAL \
  --target "DOMAIN ADMINS@EXAMPLE.LOCAL"

# Shorter paths only, JSON for a tracker or script
hound-delta ./january ./retest --max-length 3 --json > retest.json

hound-delta --help     # full option list
hound-delta --version
```

Exit codes: `0` when no path in the later collection reaches a target,
`1` when at least one path is NEW, STILL PRESENT or REROUTED, `2` on usage
or parse errors (missing input, unreadable collection, no targets).

### Input format

A collection is a folder, a single file, or a `.zip` archive (as downloaded
from BloodHound CE) of SharpHound/BloodHound JSON:
`_users.json`, `_groups.json`, `_computers.json`, `_domains.json`, each an
object with a `data` array and a `meta` object carrying `type`. A bare JSON
array per file, and a graph export with `nodes`/`edges` arrays, are also
accepted. Files over 250 MB are skipped with a warning. Other collection
kinds (GPOs, OUs, containers) are not modelled and are skipped with a
warning, so a path that exists only through those objects is not reported.

Both field dialects are supported; key lookup is case-insensitive and
unknown fields are ignored:

| Meaning | Legacy keys | camelCase keys |
|---|---|---|
| Object id | `ObjectIdentifier` | `objectIdentifier`, `objectId`, `id` |
| Properties | `Properties` (`name`, `domain`, `highvalue`, `sid`) | `properties` (`name`, `displayName`, `domain`) |
| ACE principal | `PrincipalSID` | `principalSid`, `principalId` |
| ACE type / right | `PrincipalType`, `RightName` | `principalType`, `rightName` |
| Membership | `Members` on the group, `PrimaryGroupSID` | `members`, `memberOf`, `primaryGroupSid` |
| Other edges | `AllowedToAct`, `AllowedToDelegate`, `LocalAdmins`, `Sessions`, `HasSIDHistory`, `Trusts` | `allowedToAct`, `allowedToDelegate`, `localAdmins`, `sessions`, `trusts` |

Ref lists may be bare arrays or wrapped as
`{"Collected": ..., "Results": [...]}`; both shapes are unwrapped.

Edges built: membership (member -> group), ACE rights (principal ->
object), local group rights on computers (`LocalAdmins` -> `AdminTo`,
`RemoteDesktopUsers` -> `CanRDP`, `PSRemoteUsers` -> `CanPSRemote`,
`DCOMUsers` -> `ExecuteDCOM`; principal -> computer), `AllowedToAct`
(listed principal -> computer), `AllowedToDelegate` (principal ->
computer), sessions (computer -> signed-on user, from a computer's
`Sessions.Results` or a standalone sessions file), SID history (old SID
-> object), and domain trusts (trusted domain -> trusting domain, taken
from each trust's direction; a trust with no recognisable direction is
skipped with a warning). `SPNTargets` are not traversed; they record
where a service sits, not a privilege step. Standalone trusts files are
skipped with a warning (trust edges come from the domains file). Accounts
are also linked to Everyone and Authenticated Users (and domain users to
their Domain Users group) when an edge from such an implicit principal is
present, since that membership is never listed in an export. If
`meta.count` disagrees with the number of entries in `data`, the file
still parses but a warning says the export may be incomplete.

Default targets are high-value objects: Domain/Enterprise/Schema Admins
(by exact group name before the `@`, or RIDs 512/518/519) and objects
flagged `highvalue`/`IsDA`. Default sources are all enabled user accounts.

## Example output

Real output on the synthetic fixtures in `tests/fixtures/` (this is stdout;
warnings go to stderr). Exit code 1:

```text
hound-delta: BloodHound collection diff
Verdict: NOT FIXED - 3 path(s) still reach a high-value target.

Before: 4 file(s), 13 node(s), 7 edge(s), 1 high-value target(s)
After: 4 file(s), 13 node(s), 9 edge(s), 1 high-value target(s)

Summary
STATUS                      COUNT
--------------------------  -----
NEW (regression)            1
STILL PRESENT               1
REROUTED (still reachable)  1
FIXED                       1

Nodes: 0 added, 0 removed, 1 renamed (same SID, new name)
  RENAMED S-1-5-21-1111111111-2222222222-3333333333-1203: LEGACYOPS@EXAMPLE.LOCAL -> LEGACY OPERATIONS@EXAMPLE.LOCAL
Edges: 3 added, 1 removed

Shared hops on surviving paths (before collection)
Counts are the STILL PRESENT and REROUTED before-paths that use each hop.
  1 path(s): BOB@EXAMPLE.LOCAL -MemberOf-> LEGACYOPS@EXAMPLE.LOCAL
  1 path(s): DAVE@EXAMPLE.LOCAL -MemberOf-> SERVICEDESK@EXAMPLE.LOCAL
  1 path(s): SERVICEDESK@EXAMPLE.LOCAL -GenericAll-> HELPDESKADMINS@EXAMPLE.LOCAL
  1 path(s): HELPDESKADMINS@EXAMPLE.LOCAL -AddMember-> DOMAIN ADMINS@EXAMPLE.LOCAL
  1 path(s): LEGACYOPS@EXAMPLE.LOCAL -GenericWrite-> DOMAIN ADMINS@EXAMPLE.LOCAL

--- NEW ---

[HIGH] NEW: CAROL@EXAMPLE.LOCAL -MemberOf-> PROJECTGROUP@EXAMPLE.LOCAL -WriteDacl-> DOMAIN ADMINS@EXAMPLE.LOCAL
  Why: CAROL@EXAMPLE.LOCAL is a member of PROJECTGROUP@EXAMPLE.LOCAL; PROJECTGROUP@EXAMPLE.LOCAL holds WriteDacl over DOMAIN ADMINS@EXAMPLE.LOCAL (the ability to rewrite the ACL on it).
  Fix: Remove CAROL@EXAMPLE.LOCAL from group PROJECTGROUP@EXAMPLE.LOCAL (or move the account out of it); then remove the WriteDacl ACE held by PROJECTGROUP@EXAMPLE.LOCAL on DOMAIN ADMINS@EXAMPLE.LOCAL.

--- STILL PRESENT ---

[HIGH] STILL PRESENT: BOB@EXAMPLE.LOCAL -MemberOf-> LEGACY OPERATIONS@EXAMPLE.LOCAL -GenericWrite-> DOMAIN ADMINS@EXAMPLE.LOCAL
  Hop changes: all 2 hop(s) kept in the later collection (matched by SID)
  Why: BOB@EXAMPLE.LOCAL is a member of LEGACY OPERATIONS@EXAMPLE.LOCAL; LEGACY OPERATIONS@EXAMPLE.LOCAL holds GenericWrite over DOMAIN ADMINS@EXAMPLE.LOCAL (write access to (attributes) on it).
  Fix: Remove BOB@EXAMPLE.LOCAL from group LEGACY OPERATIONS@EXAMPLE.LOCAL (or move the account out of it); then remove the GenericWrite ACE held by LEGACY OPERATIONS@EXAMPLE.LOCAL on DOMAIN ADMINS@EXAMPLE.LOCAL.

--- REROUTED ---

[HIGH] REROUTED: DAVE@EXAMPLE.LOCAL -MemberOf-> LEGACY OPERATIONS@EXAMPLE.LOCAL -GenericWrite-> DOMAIN ADMINS@EXAMPLE.LOCAL
  Before: DAVE@EXAMPLE.LOCAL -MemberOf-> SERVICEDESK@EXAMPLE.LOCAL -GenericAll-> HELPDESKADMINS@EXAMPLE.LOCAL -AddMember-> DOMAIN ADMINS@EXAMPLE.LOCAL
  After:  DAVE@EXAMPLE.LOCAL -MemberOf-> LEGACY OPERATIONS@EXAMPLE.LOCAL -GenericWrite-> DOMAIN ADMINS@EXAMPLE.LOCAL
  Hop changes (before chain): DAVE@EXAMPLE.LOCAL -MemberOf-> SERVICEDESK@EXAMPLE.LOCAL: kept; SERVICEDESK@EXAMPLE.LOCAL -GenericAll-> HELPDESKADMINS@EXAMPLE.LOCAL: removed; HELPDESKADMINS@EXAMPLE.LOCAL -AddMember-> DOMAIN ADMINS@EXAMPLE.LOCAL: kept
  Why: DAVE@EXAMPLE.LOCAL is a member of LEGACY OPERATIONS@EXAMPLE.LOCAL; LEGACY OPERATIONS@EXAMPLE.LOCAL holds GenericWrite over DOMAIN ADMINS@EXAMPLE.LOCAL (write access to (attributes) on it).
  Fix: Remove DAVE@EXAMPLE.LOCAL from group LEGACY OPERATIONS@EXAMPLE.LOCAL (or move the account out of it); then remove the GenericWrite ACE held by LEGACY OPERATIONS@EXAMPLE.LOCAL on DOMAIN ADMINS@EXAMPLE.LOCAL.

--- FIXED ---

[HIGH] FIXED: ALICE@EXAMPLE.LOCAL -MemberOf-> SERVICEDESK@EXAMPLE.LOCAL -GenericAll-> HELPDESKADMINS@EXAMPLE.LOCAL -AddMember-> DOMAIN ADMINS@EXAMPLE.LOCAL
  Why: ALICE@EXAMPLE.LOCAL is a member of SERVICEDESK@EXAMPLE.LOCAL; SERVICEDESK@EXAMPLE.LOCAL holds GenericAll over HELPDESKADMINS@EXAMPLE.LOCAL (full control over it); HELPDESKADMINS@EXAMPLE.LOCAL holds AddMember over DOMAIN ADMINS@EXAMPLE.LOCAL (the ability to add members to it).
  Fix: Remove ALICE@EXAMPLE.LOCAL from group SERVICEDESK@EXAMPLE.LOCAL (or move the account out of it); then remove the GenericAll ACE held by SERVICEDESK@EXAMPLE.LOCAL on HELPDESKADMINS@EXAMPLE.LOCAL; then remove the AddMember ACE held by HELPDESKADMINS@EXAMPLE.LOCAL on DOMAIN ADMINS@EXAMPLE.LOCAL.
```

With `--json` the same run emits the diff as structured data (before/after
stats, summary counts, per-path status/severity/chains/explanation/fix,
per-hop `hop_changes` on surviving paths, the `surviving_hops` ranking,
node and edge diffs, warnings) for tickets or a retest tracker.

## Development

```bash
pip install -e ".[dev]"
ruff check .
python -m pytest -q
```

Tests use synthetic fixtures only: two small collections with one fixed
path (Alice), one still-present path through a renamed group (Bob), one
rerouted path (Dave), and one new path (Carol).

## Legal

Use this tool only on systems you own or are explicitly authorized to test,
with written permission from the system owner. Unauthorized testing may be
illegal in your jurisdiction and can cause harm. When in doubt, ask the
asset owner first and document the authorization and scope before running
anything.

## Disclaimer

`hound-delta` is provided as is, for authorized security testing and
education only. The author takes no responsibility for misuse or damage
resulting from its use. You are responsible for having permission, staying
within the agreed scope, and complying with the laws that apply to you.

`hound-delta` reads local collection files only. Collection files contain
directory data; store and share them as you would a credential dump.

## License

MIT — see [LICENSE](LICENSE).

---

If hound-delta helped you, please give it a star on GitHub to support the project: https://github.com/kayal-cyber/hound-delta-bloodhound-diff

Made by [KAYAL](https://github.com/kayal-cyber)
