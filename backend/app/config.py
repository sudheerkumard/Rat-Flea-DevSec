# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Central configuration for the RAT Flea DevSec platform API.

Order of precedence (highest first):
  1. Process environment variables (RATFLEA_*; the legacy MYELIN_* name is still read as a fallback)
  2. The env file named by RATFLEA_ENV_FILE
  3. config/backend/ratflea.env (if present; never committed — copy from ratflea.env.example)
  4. Built-in defaults below (safe for local demos only)
"""
import os

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))


def _load_env_file(path: str) -> dict:
    vals = {}
    if path and os.path.isfile(path):
        for line in open(path, encoding="utf-8"):
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            vals[k.strip()] = v.strip().strip('"').strip("'")
    return vals


def _default_env_file() -> str:
    base = os.path.join(ROOT, "config", "backend")
    for name in ("ratflea.env", "ratflea.env"):                # prefer the new name; read the legacy file if present
        p = os.path.join(base, name)
        if os.path.isfile(p):
            return p
    return os.path.join(base, "ratflea.env")


_FILE = _load_env_file(os.getenv("RATFLEA_ENV_FILE") or os.getenv("MYELIN_ENV_FILE") or _default_env_file())


def _get(key: str, default: str = "") -> str:
    # RATFLEA_* is the canonical prefix; the legacy MYELIN_* name is still read as a fallback.
    if os.getenv(key) is not None or key in _FILE:
        return os.getenv(key, _FILE.get(key, default))
    if key.startswith("RATFLEA_"):
        legacy = "MYELIN_" + key[len("RATFLEA_"):]
        if os.getenv(legacy) is not None or legacy in _FILE:
            return os.getenv(legacy, _FILE.get(legacy, default))
    return default


def _bool(key: str, default: bool) -> bool:
    return _get(key, str(default)).lower() in ("1", "true", "yes", "on")


class Settings:
    # Mode: "demo" (in-memory sample tenant, demo keys) or "enterprise" (PostgreSQL + OIDC + RLS)
    mode = _get("RATFLEA_MODE", "demo")
    # Enterprise: values ending in _ref are secret references (env://, file://, azkv://, awssm://, vault://)
    database_url = _get("RATFLEA_DATABASE_URL", "")                 # app role (NOBYPASSRLS); may be a secret reference
    idp_config = _get("RATFLEA_IDP_CONFIG", os.path.join(ROOT, "config", "backend", "identity-providers.yaml"))
    session_secret_ref = _get("RATFLEA_SESSION_SECRET_REF", "env://RATFLEA_SESSION_SECRET")
    api_key_pepper_ref = _get("RATFLEA_API_KEY_PEPPER_REF", "env://RATFLEA_API_KEY_PEPPER")
    evidence_signing_key_ref = _get("RATFLEA_EVIDENCE_SIGNING_KEY_REF", "env://RATFLEA_EVIDENCE_SIGNING_KEY")
    evidence_store = _get("RATFLEA_EVIDENCE_STORE", "file://" + os.path.join(ROOT, "var", "evidence"))
    public_url = _get("RATFLEA_PUBLIC_URL", "http://localhost:8080").rstrip("/")
    cookie_secure = _bool("RATFLEA_COOKIE_SECURE", True)
    session_idle_minutes = int(_get("RATFLEA_SESSION_IDLE_MINUTES", "30"))
    session_absolute_hours = int(_get("RATFLEA_SESSION_ABSOLUTE_HOURS", "12"))
    # Built-in email + password sign-in (with optional TOTP MFA), beside OIDC/Keycloak.
    local_auth_enabled = _bool("RATFLEA_LOCAL_AUTH", True)
    allow_registration = _bool("RATFLEA_ALLOW_REGISTRATION", True)      # self-service workspace creation with local sign-in
    require_email_verification = _bool("RATFLEA_REQUIRE_EMAIL_VERIFICATION", False)   # optional: block local sign-in until verified
    # SMTP for password reset and email verification links. Empty host = mail is not sent (generic reply only).
    smtp_host = _get("RATFLEA_SMTP_HOST", "")
    smtp_port = int(_get("RATFLEA_SMTP_PORT", "587"))
    smtp_user = _get("RATFLEA_SMTP_USER", "")
    smtp_password_ref = _get("RATFLEA_SMTP_PASSWORD_REF", "env://RATFLEA_SMTP_PASSWORD")
    smtp_from = _get("RATFLEA_SMTP_FROM", "")
    smtp_starttls = _bool("RATFLEA_SMTP_STARTTLS", True)
    mail_log_links = _bool("RATFLEA_MAIL_LOG_LINKS", False)   # local development only: write links to the log
    metrics_enabled = _bool("RATFLEA_METRICS_ENABLED", True)
    license_ref = _get("RATFLEA_LICENSE_REF", "env://RATFLEA_LICENSE")      # NMLIC1.… key issued for RAT Flea DevSec
    deployment_id = _get("RATFLEA_DEPLOYMENT_ID", "")                  # optional: binds a licence to one installation
    # Online live-application testing. SaaS: keep defaults. Self-hosted scanning of internal APIs: allow private networks.
    dast_allow_private = _bool("RATFLEA_DAST_ALLOW_PRIVATE", False)
    dast_require_verification = _bool("RATFLEA_DAST_REQUIRE_VERIFICATION", True)
    dast_max_requests = int(_get("RATFLEA_DAST_MAX_REQUESTS", "1500"))
    # Security
    api_keys = [k.strip() for k in _get("RATFLEA_API_KEYS", "nm_demo_9f2c41e7b8").split(",") if k.strip()]
    demo_open = _bool("RATFLEA_DEMO_OPEN", True)          # demo mode: open access (including changes) without a key; must be false outside demos
    cors_origins = [o.strip() for o in _get("RATFLEA_CORS", "*").split(",") if o.strip()]
    # Tenant / branding shown in the API
    tenant_name = _get("RATFLEA_TENANT_NAME", "Orion Financial Group")
    tenant_plan = _get("RATFLEA_TENANT_PLAN", "enterprise")
    tenant_devs = int(_get("RATFLEA_TENANT_DEVS", "640"))
    tenant_region = _get("RATFLEA_TENANT_REGION", "Azure Central India")
    tenant_sso = _get("RATFLEA_TENANT_SSO", "Entra ID (SAML)")
    # Data and policy
    seed_demo_data = _bool("RATFLEA_SEED_DEMO_DATA", True)
    policy_file = _get("RATFLEA_POLICY_FILE", "")          # e.g. policies/ratflea-policy.yaml; empty = built-in default
    live_scan_root = _get("RATFLEA_LIVE_SCAN_ROOT", ROOT)   # live-scan paths must stay inside this directory
    # UI
    console_path = _get("RATFLEA_CONSOLE_PATH", os.path.join(ROOT, "console", "index.html"))
    log_level = _get("RATFLEA_LOG_LEVEL", "info")
    # Independent durable advisory worker. Tenant IDs are explicitly allow-listed per deployment.
    worker_tenant_ids = [x.strip() for x in _get("RATFLEA_WORKER_TENANT_IDS", "").split(",") if x.strip()]
    worker_poll_seconds = max(1, int(_get("RATFLEA_WORKER_POLL_SECONDS", "5")))
    worker_lease_seconds = max(60, int(_get("RATFLEA_WORKER_LEASE_SECONDS", "900")))
    worker_max_attempts = max(1, int(_get("RATFLEA_WORKER_MAX_ATTEMPTS", "5")))


settings = Settings()
