# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""admin_cli reset-link: mint a working password-reset link offline (no SMTP), for air-gapped installs.

Provisions its own database and uses only the platform CLI (never main.app), so it neither depends on
nor reconfigures the shared application the API tests build.
"""
import json
import os
import sys

import pytest
from sqlalchemy import text

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from tests import pg  # noqa: E402

pytestmark = pg.needs_pg


@pytest.fixture(scope="module")
def db():
    urls = pg.provision()
    try:
        yield urls
    finally:
        pg.drop(urls["db"])


def _seed_local_account(owner, email, slug, name):
    from app.auth import local
    from app.db import admin
    with admin.admin_tx(owner) as s:
        s.execute(text("SELECT ratflea_local_register(:e, :n, :h, :sl, :tn)"),
                  {"e": email, "n": name, "h": local.hash_password("Sommething-strong-1!"),
                   "sl": slug, "tn": name})


def test_reset_link_mints_a_valid_token(db, capsys):
    from app import admin_cli
    from app.auth import local
    from app.db import admin
    owner = db["owner"]
    email = "operator@acme-local.test"
    _seed_local_account(owner, email, "acme-local", "Acme Local")

    assert admin_cli.main(["reset-link", "--email", email]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["email"] == email and len(out["links"]) == 1
    url = out["links"][0]["reset_url"]
    assert "?reset_token=" in url
    token = url.split("?reset_token=", 1)[1]

    # the token is stored hashed (never in the clear) and still valid
    with admin.admin_tx(owner) as s:
        n = s.execute(text("SELECT count(*) FROM local_account_tokens WHERE purpose='reset' "
                           "AND token_hash=:h AND expires_at > now()"), {"h": local.token_hash(token)}).scalar_one()
    assert n == 1


def test_reset_link_unknown_email_exits_nonzero(db):
    from app import admin_cli
    with pytest.raises(SystemExit) as e:
        admin_cli.main(["reset-link", "--email", "nobody@nowhere.test"])
    assert e.value.code and "no local account" in str(e.value.code)
