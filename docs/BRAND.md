---
description: "RAT Flea Cyber brand naming: the ratflea command, RATFLEA_* settings, the ratflea_engine package, and the one remaining legacy fallback."
---

# Brand naming

The product is **RAT Flea DevSec**, part of the **RAT Flea Cyber** family. As of 2.0.0 the earlier
`myelin` / `nerve` names have been retired across the product.

## Canonical names (2.0.0)

| Item | Name |
|---|---|
| CLI command | `ratflea` |
| Environment settings | `RATFLEA_*` |
| Python package | `ratflea_engine` |
| Python distribution | `ratflea-devsec` |
| Database functions and roles | `ratflea_*` (e.g. `ratflea_current_tenant`, `ratflea_app`) |
| Session / CSRF cookies | `__Host-ratflea_session`, `__Host-ratflea_csrf` |
| In-code suppression directive | `# ratflea:ignore[RULE] -- reason` |
| Metrics | `ratflea_*` (e.g. `ratflea_http_requests_total`) |
| Local image tags | `ratflea-platform:local`, `ratflea-devsec-demo` |

## Logo and banner

The RAT Flea Cyber mark is the observation-eye logo in `docs/assets/brand/logo.svg`, the console
header, the Keycloak sign-in page, and every generated report (see `brand.py`). The installers
(`start-lite.ps1`, `start-enterprise.ps1`, `install.sh`, and the demo scripts) print a RAT Flea
Cyber banner as they start, so the brand is visible while you download and install. The same
banner is available from the CLI:

```
ratflea version
```

## The one remaining legacy fallback

`RATFLEA_*` environment variables are canonical. For safety during the transition, a setting that
is not found under its `RATFLEA_*` name is still read from the matching legacy `MYELIN_*` name
(for example `MYELIN_LOCAL_AUTH` is honoured if `RATFLEA_LOCAL_AUTH` is unset). This fallback is
deprecated and will be removed in a later release — use the `RATFLEA_*` names.

## Still tied to the GitHub repository names

The published container image path (`ghcr.io/sudheerkumard/rat-flea-devsec`) and the repository URLs
(`github.com/sudheerkumard/Rat-Flea-Enterprise-DevSec`, `github.com/sudheerkumard/Rat-Flea-DevSec`) keep the old
names until the GitHub repositories themselves are renamed. Once that is done, those references are
updated in a follow-up and the image path moves with them.
