# Bring your own advisory database

RAT Flea DevSec has its own dependency-intelligence engine. By default it resolves your
dependencies, queries the public OSV service for known vulnerabilities across every supported
ecosystem, and caches the results. You do not need a bundled offline pack or any external scanner
for this — those are optional.

Many teams already run their own vulnerability data: an OSV or NVD mirror, a curated internal
feed, vendor CSAF advisories, or a service that exposes advisories over HTTP. This page shows how
to point the engine at that data so every scan matches against **your** source, through the same
conservative version-range matcher the engine uses everywhere.

## What you can connect

| Source | What it is | Config `type` |
|---|---|---|
| Advisory directory | A folder of advisory documents in OSV, GitHub (GHSA), NVD, or Red Hat CSAF JSON. Formats are auto-detected. | `file` |
| OSV mirror on disk | OSV ecosystem exports you host internally | `osv` |
| NVD feed on disk | NVD CVE JSON feeds or a mirror | `nvd` |
| CSAF advisories | Red Hat CSAF security advisories | `csaf` |
| REST endpoint | An internal HTTP service that returns advisory documents | `rest` |
| VEX / dispositions | OpenVEX, CycloneDX VEX, or CSAF VEX statements that record what you've already triaged | `vex` |

Advisory sources **create and enrich** findings. VEX sources **suppress or down-rank** findings
you have already dispositioned, so a "not affected" decision you made once is honoured on every
later scan.

## The one-line case

Point the engine at a folder of advisory documents:

```bash
export RATFLEA_ADVISORY_SOURCES=/data/advisories
ratflea scan ./my-repo
```

Every `*.json` / `*.json.gz` under that folder is read, its format detected, and any VEX
documents mixed in are routed to the disposition step automatically.

## Full configuration

`RATFLEA_ADVISORY_SOURCES` can be a directory, inline JSON, or the path to a JSON config file:

```json
{
  "sources": [
    { "type": "file", "path": "/data/advisories" },
    { "type": "nvd",  "path": "/mirror/nvd" },
    { "type": "osv",  "path": "/mirror/osv" },
    { "type": "rest", "url": "https://vulndb.internal/advisories" }
  ],
  "vex": [
    { "type": "file", "path": "/data/vex" }
  ]
}
```

Shorthand environment variables, for a single source each:

| Variable | Effect |
|---|---|
| `RATFLEA_ADVISORY_DIR` | Add a directory of advisory documents |
| `RATFLEA_ADVISORY_REST` | Add a REST endpoint returning advisory documents |
| `RATFLEA_VEX_DIR` | Add a directory of VEX / disposition documents |
| `RATFLEA_OSV_URL` | Point the built-in OSV client at your own OSV-compatible mirror |

A `rest` source is skipped when the engine is running offline (`RATFLEA_OFFLINE=1`); it is never
dialled in air-gapped mode. If no source is configured, the engine behaves exactly as before.

## How a finding stays defensible

Connecting your own data does not loosen matching. Every finding goes through the same checks,
and each finding records why it fired so a reviewer can judge it:

- **Exact version-range matching.** A finding is raised only when the installed version falls
  inside the advisory's affected range. A fixed version is not matched.
- **Reachability.** Findings are marked by whether the vulnerable package — and, where the
  advisory names them, the vulnerable functions — are actually reached from first-party code.
- **Source provenance.** Each finding lists the advisory databases that reported it. A finding
  corroborated by more than one independent database carries higher confidence.
- **A confidence tier on every finding** — `confirmed`, `likely`, `needs review`, or
  `likely false positive` — with the checks that produced it. See
  [Verification, reachability & triage memory](VERIFICATION.md).
- **Your dispositions win.** A VEX `not_affected` statement that matches a finding's
  vulnerability and component suppresses it, with the justification kept for the audit trail.

No scanner can promise zero false positives on every codebase. What RAT Flea DevSec gives you is
a reason for each finding and a confidence you can gate on, so your pipeline can fail on
`confirmed` and `likely` while routing the rest to review — tuned to the evidence, not to a claim.

## Related

- [SCA coverage and vulnerability intelligence](concepts/sca-coverage.md)
- [Scanner import & VEX](SCANNER-IMPORT-AND-VEX.md)
- [Offline and air-gapped scanning](OFFLINE-ADVISORY-PACK.md)
