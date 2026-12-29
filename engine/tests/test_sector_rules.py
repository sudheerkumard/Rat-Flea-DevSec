# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Native sector rules (OT/ICS & energy, IoT/IIoT, fintech/PCI, healthcare) run with no external tool."""
from ratflea_engine import builtin_rules

SAMPLES = {
    "plc.cfg": "dnp3_secure_auth = false\nmodbus_tls = disabled\niec61850_goose_security = none\n"
               "firmware_signature_verify = false\nSecurityPolicy = None\n",
    "device.conf": "telnet_enabled = true\nadmin = admin\nuart_console = true\nbroker = mqtt://10.0.0.5:1883\n",
    "pacs.conf": "dicom_tls = false\nfhir_require_auth = false\n",
    "pay.py": 'cvv = request.form["cvv"]\ntrack1 = read_stripe()\nlogger.info("charge card_number " + pan)\n',
    "ehr.py": 'logger.info("patient_name=" + patient_name + " diagnosis=" + dx)\n',
}

EXPECTED = {"RF-OT-001", "RF-OT-002", "RF-OT-003", "RF-OT-004", "RF-OT-005",
            "RF-IOT-001", "RF-IOT-002", "RF-IOT-003", "RF-IOT-004",
            "RF-FIN-001", "RF-FIN-002", "RF-FIN-003",
            "RF-MED-001", "RF-MED-002", "RF-MED-003"}


def test_sector_rules_fire_natively(tmp_path):
    for name, body in SAMPLES.items():
        (tmp_path / name).write_text(body, encoding="utf-8")
    fired = {f["rule_id"] for f in builtin_rules.scan_path(str(tmp_path))}
    missing = EXPECTED - fired
    assert not missing, f"sector rules that did not fire: {sorted(missing)}"
    # every sector finding carries a CWE and reports under the static-analysis engine
    for f in builtin_rules.scan_path(str(tmp_path)):
        if f["rule_id"] in EXPECTED:
            assert f["cwe"] and f["engine"] == "sast" and f["severity"] in ("high", "medium", "critical")


def test_sector_rules_do_not_fire_on_clean_config(tmp_path):
    (tmp_path / "ok.conf").write_text(
        "dnp3_secure_auth = true\nmodbus_tls = enabled\ntelnet_enabled = false\n"
        "firmware_signature_verify = true\nfhir_require_auth = true\ndicom_tls = true\n", encoding="utf-8")
    fired = {f["rule_id"] for f in builtin_rules.scan_path(str(tmp_path)) if f["rule_id"] in EXPECTED}
    assert fired == set(), f"false positives on secure config: {sorted(fired)}"
