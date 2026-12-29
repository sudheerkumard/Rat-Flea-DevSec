# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Expanded native rule knowledge base: CWEs and language combinations the base rules did not yet reach
(insecure cookies, error exposure, NoSQL injection, SSTI, unsafe reflection, bad file perms, JS SSRF,
path traversal in Java/Go/PHP/C#, C# weak hash, weak password hashing) plus cloud/Kubernetes IaC.

Every new rule must fire on a vulnerable sample AND stay silent on the safe equivalent (zero false positives)."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from ratflea_engine import builtin_rules  # noqa: E402

VULN = {
    "cookies.js": (
        'res.cookie("sid", v, { secure: false })\n'              # RF-SAST-100
        'res.cookie("sid", v, { httpOnly: false })\n'            # RF-SAST-101
    ),
    "err.java": 'e.printStackTrace();\n',                         # RF-SAST-102
    "nosql.js": 'db.users.find({ $where: "this.n==\'" + x + "\'" })\n',  # RF-SAST-103
    "ssti.py": 'return render_template_string(tpl)\n',            # RF-SAST-104
    "reflect.rb": 'klass = params[:type].constantize\n',          # RF-SAST-105
    "perms.py": 'os.chmod(path, 0o777)\n',                        # RF-SAST-106
    "ssrf.js": 'const r = await axios.get(req.query.url)\n',      # RF-SAST-107
    "lfi.php": '$d = file_get_contents($_GET["f"]);\n',           # RF-SAST-108
    "hash.cs": 'var h = MD5.Create();\n',                         # RF-SAST-109
    "pwd.py": 'password = hashlib.md5(pw).hexdigest()\n',         # RF-SAST-110
    "ssrf.java": 'URL u = new URL(request.getParameter("url"));\n',  # RF-SAST-111
    "redir.java": 'response.sendRedirect(request.getParameter("next"));\n',  # RF-SAST-112
    "loginj.py": 'logging.info("user " + request.args["u"])\n',   # RF-SAST-113
    "xpath.java": 'nodes = xp.evaluate("//u[@id=\'" + id + "\']", doc);\n',  # RF-SAST-114
    "iv.java": 'var iv = new IvParameterSpec("1234567890123456".getBytes());\n',  # RF-SAST-115
    "rsa.py": 'key = rsa.generate_private_key(public_exponent=65537, key_size=1024)\n',  # RF-SAST-116
    "verify.java": 'conn.setHostnameVerifier((h, s) -> true);\n',  # RF-SAST-117
    "mass.rb": 'user.update_attributes(params[:user])\n',          # RF-SAST-118
    "proto.js": 'obj["__proto__"]["admin"] = true\n',             # RF-SAST-119
    "timing.py": 'if token == provided_token:\n    pass\n',       # RF-SAST-120
    "main.tf": (
        'acl = "public-read"\n'                                   # RF-IAC-100
        'storage_encrypted = false\n'                            # RF-IAC-101
        'publicly_accessible = true\n'                           # RF-IAC-102
        'associate_public_ip_address = true\n'                   # RF-IAC-103
        'Action = "*"\n'                                          # RF-IAC-104
        'Principal = "*"\n'                                       # RF-IAC-105
        'enable_logging = false\n'                               # RF-IAC-106
        'http_tokens = "optional"\n'                             # RF-IAC-111
        'force_destroy = true\n'                                 # RF-IAC-112
    ),
    "pod.yaml": (
        'privileged: true\n'                                     # RF-IAC-107
        'runAsNonRoot: false\n'                                  # RF-IAC-108
        'hostNetwork: true\n'                                    # RF-IAC-109
        'allowPrivilegeEscalation: true\n'                       # RF-IAC-110
    ),
}

CLEAN = {
    "cookies.js": (
        'res.cookie("sid", v, { secure: true })\n'
        'res.cookie("sid", v, { httpOnly: true })\n'
    ),
    "err.java": 'logger.error("operation failed", e);\n',
    "nosql.js": 'db.users.find({ name: name })\n',
    "ssti.py": 'return render_template("index.html", name=name)\n',
    "reflect.rb": 'klass = TYPES.fetch(params[:type])\n',
    "perms.py": 'os.chmod(path, 0o600)\n',
    "ssrf.js": 'const r = await axios.get("https://api.example.com/items")\n',
    "lfi.php": '$d = file_get_contents("/etc/app/config.ini");\n',
    "hash.cs": 'var h = SHA256.Create();\n',
    "pwd.py": 'password_hash = bcrypt.hashpw(pw, bcrypt.gensalt())\n',
    "ssrf.java": 'URL u = new URL("https://api.example.com/items");\n',
    "redir.java": 'response.sendRedirect("/dashboard");\n',
    "loginj.py": 'logging.info("user %s logged in", user_id)\n',
    "xpath.java": 'nodes = xp.evaluate("//user", doc);\n',
    "iv.java": 'var iv = new IvParameterSpec(secureRandomBytes);\n',
    "rsa.py": 'key = rsa.generate_private_key(public_exponent=65537, key_size=4096)\n',
    "verify.java": 'conn.setHostnameVerifier(strictVerifier);\n',
    "mass.rb": 'user.update(user_params)\n',
    "proto.js": 'obj[safeKey] = value\n',
    "timing.py": 'if token == None:\n    pass\n',
    "main.tf": (
        'acl = "private"\n'
        'storage_encrypted = true\n'
        'publicly_accessible = false\n'
        'http_tokens = "required"\n'
        'enable_logging = true\n'
    ),
    "pod.yaml": (
        'privileged: false\n'
        'runAsNonRoot: true\n'
        'hostNetwork: false\n'
        'allowPrivilegeEscalation: false\n'
    ),
}

NEW_RULES = {f"RF-SAST-{n}" for n in range(100, 121)} | {f"RF-IAC-{n}" for n in (100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110, 111, 112)}


def test_every_new_rule_fires(tmp_path):
    for name, body in VULN.items():
        (tmp_path / name).write_text(body, encoding="utf-8")
    fired = {f["rule_id"] for f in builtin_rules.scan_path(str(tmp_path))}
    missing = NEW_RULES - fired
    assert not missing, f"new rules that did not fire: {sorted(missing)}"


def test_new_rules_have_cwe_and_engine(tmp_path):
    for name, body in VULN.items():
        (tmp_path / name).write_text(body, encoding="utf-8")
    for f in builtin_rules.scan_path(str(tmp_path)):
        if f["rule_id"].startswith("RF-SAST-") and f["rule_id"] in NEW_RULES:
            assert f["cwe"].startswith("CWE-") and f["engine"] == "sast"
        if f["rule_id"].startswith("RF-IAC-") and f["rule_id"] in NEW_RULES:
            assert f["engine"] == "iac"


def test_no_false_positives_on_clean_code(tmp_path):
    for name, body in CLEAN.items():
        (tmp_path / name).write_text(body, encoding="utf-8")
    fired = {f["rule_id"] for f in builtin_rules.scan_path(str(tmp_path))}
    leaked = NEW_RULES & fired
    assert not leaked, f"new rules that false-positived on safe code: {sorted(leaked)}"
