# Pre-staged build binaries (restricted / air-gapped networks)

*© 2026 Sudheer Kumar. Licensed under the GNU AGPL-3.0; see `LICENSE`.*

Some corporate networks allow `github.com` but block or return `502 Bad Gateway` for the GitHub **release-asset CDN**
(`objects.githubusercontent.com`), so the image build cannot download the scanner binaries. Drop the binaries here and
the build uses them instead of reaching the internet. When a file below is **absent**, the build downloads it as before
(now with retries), so this folder is optional.

Downloads verified by checksum (opengrep) stay verified when pre-staged — the pinned SHA-256 is still checked.

| Tool | File to place here | Where to get it (download in a browser, which uses your proxy with sign-in) |
|---|---|---|
| **Opengrep** | `vendor/opengrep` (the raw binary, matching your CPU) | `https://github.com/opengrep/opengrep/releases/download/v1.33.0/opengrep_manylinux_x86` (Intel/AMD) or `…_manylinux_aarch64` (ARM). Save as `vendor/opengrep`. |
| **Trivy** | `vendor/trivy` (raw binary) **or** `vendor/trivy.tar.gz` | `https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-64bit.tar.gz` (Intel/AMD) or `…_Linux-ARM64.tar.gz`. Save the tarball as `vendor/trivy.tar.gz`. |
| **Checkov** (optional, for full air-gap) | `vendor/checkov-*.whl` plus every dependency wheel | On a connected machine: `pip download "checkov==3.4.11" -d vendor/`. Only needed if PyPI is also blocked. |

Notes
- Match your architecture: on 64-bit Intel/AMD Windows/Linux use the `x86` / `Linux-64bit` assets.
- Make the opengrep file executable isn't required — the build sets permissions.
- `opengrep`, `trivy`, `trivy.tar.gz` and `*.whl` here are git-ignored and never committed. This `README.md` is kept.
- The same folder is consumed by `Dockerfile`, `Dockerfile.cli` and `Dockerfile.demo`.
