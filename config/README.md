# RAT Flea DevSec — Configuration

*© 2026 Sudheer Kumar. Licensed under the GNU AGPL-3.0; see `LICENSE`.*

All runtime configuration lives here. Code reads these files; nothing customer-specific is hard-coded.

| File | Configures | Used by |
|---|---|---|
| `backend/ratflea.env.example` | **Production** API settings template: API keys, demo mode off, CORS, tenant, plan, policy file | Copy to `backend/ratflea.env` (git-ignored), or inject as environment variables / Kubernetes secrets |
| `backend/ratflea.env.demo` | **Customer live demo** settings: sample tenant, read-only access on localhost | `demo/start-demo.*`, `docker-compose.yml` (default) |
| `frontend/console.config.json` | **Console**: product name, company, contact details, notice, default theme, default demo customer, API base URL | Baked into `console/index.html` by `scripts/build_console.py` |
| `deploy/values-customer.example.yaml` | **Customer self-hosted** Helm override: image and digest, replicas, ingress host, TLS, resources | `helm install ratflea deploy/helm/ratflea -f config/deploy/values-customer.example.yaml` |
| `certs/` | **Corporate HTTPS inspection**: company root certificates (`.crt`, git-ignored) that container builds trust | `Dockerfile`, `Dockerfile.demo`, `Dockerfile.cli`; filled automatically by `scripts/windows/start-enterprise.ps1` |

Related configuration elsewhere in the repository:

| Path | Purpose |
|---|---|
| `policies/ratflea-policy.yaml`, `policies/rego/` | Security gate policy (YAML or OPA/Rego) |
| `deploy/helm/ratflea/` | Helm chart for the platform |
| `ci-templates/` | GitHub Actions, GitLab CI, Azure Pipelines, Jenkins, Bitbucket |
| `docker-compose.yml`, `Dockerfile`, `Dockerfile.cli` | Container builds and local run |

## Backend settings reference

| Variable | Default | Notes |
|---|---|---|
| `RATFLEA_MODE` | `demo` (image: `enterprise`) | `enterprise` = PostgreSQL + OIDC + RLS; `demo` = in-memory sample tenant |
| `RATFLEA_ENV_FILE` | `config/backend/ratflea.env` | Which env file to load |
| `RATFLEA_API_KEYS` | demo key | Comma-separated; generate with `openssl rand -hex 24` |
| `RATFLEA_DEMO_OPEN` | `true` | **Set `false` in every non-demo environment** |
| `RATFLEA_CORS` | `*` | Restrict to the console origin in production |
| `RATFLEA_TENANT_NAME` / `_PLAN` / `_DEVS` / `_REGION` / `_SSO` | sample tenant | Plan sets feature entitlements |
| `RATFLEA_SEED_DEMO_DATA` | `true` | `false` starts empty; findings arrive from `ratflea scan --server` |
| `RATFLEA_POLICY_FILE` | built-in default | e.g. `policies/ratflea-policy.yaml` |
| `RATFLEA_LIVE_SCAN_ROOT` | repository root | Live-scan requests cannot read outside this directory |
| `RATFLEA_LOG_LEVEL` | `info` | |

### Enterprise mode

| Variable | Default | Notes |
|---|---|---|
| `RATFLEA_DATABASE_URL` | — | Least-privilege API login (member of `ratflea_app`, NOBYPASSRLS); may be a secret reference |
| `RATFLEA_MIGRATIONS_DATABASE_URL` | — | Owner connection; only `ratflea migrate` and `ratflea admin` use it |
| `RATFLEA_IDP_CONFIG` | `config/backend/identity-providers.yaml` | Trusted IdPs, presets, role mapping, MFA requirement |
| `RATFLEA_SESSION_SECRET_REF` | `env://RATFLEA_SESSION_SECRET` | ≥ 32 random bytes |
| `RATFLEA_API_KEY_PEPPER_REF` | `env://RATFLEA_API_KEY_PEPPER` | ≥ 32 random bytes |
| `RATFLEA_EVIDENCE_SIGNING_KEY_REF` | `env://RATFLEA_EVIDENCE_SIGNING_KEY` | Ed25519 private key (PEM or base64 raw) |
| `RATFLEA_EVIDENCE_STORE` | `file://<repo>/var/evidence` | `s3://bucket/prefix?region=…`, `azblob://account/container/prefix`, `file:///path` |
| `RATFLEA_PUBLIC_URL` | — | External URL for OIDC redirects and CORS |
| `RATFLEA_SESSION_IDLE_MINUTES` / `_ABSOLUTE_HOURS` | `30` / `12` | Console session lifetime |
| `RATFLEA_METRICS_ENABLED` | `true` | Exposes `/metrics` |
| `RATFLEA_LICENSE_REF` | `env://RATFLEA_LICENSE` | Licence key issued for RAT Flea DevSec; missing/expired → restricted (read-only) mode |
| `RATFLEA_DEPLOYMENT_ID` | — | Only if the licence is bound to one installation |

Secret references: `env://NAME`, `file:///path`, `azkv://vault/secret`, `awssm://region/name`, `vault://path#key`. Connector credentials must use a vault scheme and include the tenant id. Generate platform secrets with `scripts/ops/gen-secrets.sh`.

Environment variables always override file values. Never commit a real `ratflea.env`; it is listed in `.gitignore`.

## After editing the console config

```bash
pip install -r backend/requirements.txt -r backend/requirements-dev.txt
python scripts/build_console.py      # rebuilds console/index.html and demo/offline/RAT-Flea-DevSec-Demo-Console.html
```
