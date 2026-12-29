# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""POST /api/v1/threat-model/design — design-stage STRIDE model from a pasted description and/or a diagram image."""
import base64
import json
import os
import sys

import httpx

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from tests.pg import needs_pg  # noqa: E402
from tests.test_enterprise import H, ent  # noqa: E402,F401

pytestmark = needs_pg

# a 1x1 transparent PNG
_PNG = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==")

_DESIGN_JSON = json.dumps({
    "components": [{"id": "user", "name": "User", "kind": "user"}, {"id": "api", "name": "API", "kind": "service"},
                   {"id": "db", "name": "DB", "kind": "database"}],
    "data_flows": [{"from": "user", "to": "api", "label": "https", "crosses_boundary": "edge"},
                   {"from": "api", "to": "db", "label": "sql", "crosses_boundary": "data"}],
    "trust_boundaries": ["edge", "data"],
    "threats": [{"component": "api", "stride": "S", "title": "no auth", "description": "x", "severity": "high", "mitigation": "authn"}],
})


def test_design_from_description_without_a_model(ent):  # noqa: F811
    r = ent["c"].post("/api/v1/threat-model/design",
                      json={"description": "User -> API -> Database; API -> Redis cache", "name": "proto"},
                      headers=H(ent))
    assert r.status_code == 200, r.text
    m = r.json()
    assert m["grounded"] is False and m["basis"] == "design"
    assert m["summary"]["components"] >= 3 and m["summary"]["threats"] > 0
    assert m["input"]["model_used"] is False


def test_design_reads_the_diagram_with_a_vision_model(ent, monkeypatch):  # noqa: F811
    from app import ai
    captured = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["body"] = json.loads(request.content)
        return httpx.Response(200, json={"content": [{"type": "text", "text": _DESIGN_JSON}]})

    monkeypatch.setenv("RATFLEA_AI_PROVIDER", "anthropic")
    monkeypatch.setenv("RATFLEA_AI_MODEL", "claude-sonnet-5-5")
    monkeypatch.setenv("RATFLEA_AI_KEY_REF", "env://TEST_AI_KEY")
    monkeypatch.setenv("TEST_AI_KEY", "k")
    monkeypatch.setattr(ai, "TRANSPORT", httpx.MockTransport(handler))

    data_url = "data:image/png;base64," + base64.b64encode(_PNG).decode()
    r = ent["c"].post("/api/v1/threat-model/design",
                      json={"description": "see diagram", "name": "proto", "diagram_b64": data_url},
                      headers=H(ent))
    assert r.status_code == 200, r.text
    m = r.json()
    assert m["input"]["model_used"] is True and m["input"]["has_diagram"] is True
    assert {c["id"] for c in m["components"]} == {"user", "api", "db"}
    # the diagram image was sent to the model as a vision content block
    content = captured["body"]["messages"][0]["content"]
    assert any(isinstance(b, dict) and b.get("type") == "image" for b in content)


def test_ollama_status_is_keyless_and_vision(monkeypatch):
    from app import ai
    monkeypatch.setenv("RATFLEA_AI_PROVIDER", "ollama")
    monkeypatch.delenv("RATFLEA_AI_KEY_REF", raising=False)
    s = ai.status()
    assert s["provider"] == "ollama" and s["configured"] is True and s["vision"] is True
    assert s["endpoint"].endswith(":11434") and s["model"] == "llava"       # key-less local default


def test_design_reads_the_diagram_with_ollama(ent, monkeypatch):  # noqa: F811
    from app import ai
    captured = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        captured["body"] = json.loads(request.content)
        captured["auth"] = request.headers.get("authorization")
        return httpx.Response(200, json={"message": {"role": "assistant", "content": _DESIGN_JSON}, "done": True})

    monkeypatch.setenv("RATFLEA_AI_PROVIDER", "ollama")
    monkeypatch.setenv("RATFLEA_AI_MODEL", "llava")
    monkeypatch.delenv("RATFLEA_AI_KEY_REF", raising=False)                 # no API key
    monkeypatch.setattr(ai, "TRANSPORT", httpx.MockTransport(handler))

    data_url = "data:image/png;base64," + base64.b64encode(_PNG).decode()
    r = ent["c"].post("/api/v1/threat-model/design",
                      json={"description": "see diagram", "name": "proto", "diagram_b64": data_url}, headers=H(ent))
    assert r.status_code == 200, r.text
    m = r.json()
    assert m["input"]["model_used"] is True and m["input"]["has_diagram"] is True
    assert captured["url"].endswith("/api/chat")                            # native Ollama endpoint
    assert captured["auth"] is None                                         # key-less: no Authorization header
    assert captured["body"]["model"] == "llava" and captured["body"]["stream"] is False
    imgs = captured["body"]["messages"][1]["images"]                        # image in the native images array
    assert imgs and isinstance(imgs[0], str)


def test_builtin_status_is_keyless_vision_when_library_present(monkeypatch):
    from app import ai
    monkeypatch.setenv("RATFLEA_AI_PROVIDER", "builtin")
    monkeypatch.delenv("RATFLEA_AI_KEY_REF", raising=False)
    monkeypatch.setattr(ai, "_builtin_available", lambda: True)
    s = ai.status()
    assert s["provider"] == "builtin" and s["configured"] is True and s["vision"] is True
    assert s["model"] == "moondream2"                                      # lightweight in-process vision default


def test_builtin_not_configured_without_library(monkeypatch):
    from app import ai
    monkeypatch.setenv("RATFLEA_AI_PROVIDER", "builtin")
    monkeypatch.setattr(ai, "_builtin_available", lambda: False)
    s = ai.status()
    assert s["configured"] is False and s["vision"] is False               # degrades until the wheel is installed


def test_design_reads_the_diagram_with_builtin_llamacpp(ent, monkeypatch):  # noqa: F811
    from app import ai
    captured = {}

    def fake_chat(system, user, b64, media, max_tokens):
        captured.update(b64=b64, media=media, system=system)
        return _DESIGN_JSON

    monkeypatch.setenv("RATFLEA_AI_PROVIDER", "builtin")
    monkeypatch.delenv("RATFLEA_AI_KEY_REF", raising=False)
    monkeypatch.setattr(ai, "_builtin_available", lambda: True)            # pretend the wheel is installed
    monkeypatch.setattr(ai, "_builtin_chat", fake_chat)                    # ... without running real inference

    data_url = "data:image/png;base64," + base64.b64encode(_PNG).decode()
    r = ent["c"].post("/api/v1/threat-model/design",
                      json={"description": "see diagram", "name": "proto", "diagram_b64": data_url}, headers=H(ent))
    assert r.status_code == 200, r.text
    m = r.json()
    assert m["input"]["model_used"] is True and m["input"]["has_diagram"] is True
    assert captured["b64"] and captured["media"] == "image/png"            # image reached the in-process model
    assert {c["id"] for c in m["components"]} == {"user", "api", "db"}


def test_design_validation(ent):  # noqa: F811
    c = ent["c"]
    assert c.post("/api/v1/threat-model/design", json={}, headers=H(ent)).status_code == 422
    assert c.post("/api/v1/threat-model/design", json={"diagram_b64": "data:image/png;base64,!!notbase64!!"},
                  headers=H(ent)).status_code in (415, 422)
    assert c.post("/api/v1/threat-model/design",
                  json={"description": "x", "diagram_b64": base64.b64encode(b"xx").decode(), "media_type": "image/tiff"},
                  headers=H(ent)).status_code == 415


_MODEL = {
    "repo": "payments<script>", "generated_at": "2026-12-29T00:00:00Z", "grounded": False, "basis": "design",
    "advisory": "design-stage", "components": [{"id": "api", "name": "API", "kind": "process"}],
    "data_flows": [{"from": "api", "to": "api", "label": "x", "crosses_boundary": "edge"}],
    "trust_boundaries": ["edge"],
    "threats": [{"id": "TM-001", "stride": "S", "category": "Spoofing", "component": "api",
                 "title": "no auth <script>alert(1)</script>", "description": "d", "severity": "high",
                 "mitigation": "authn", "kind": "model", "evidence": {}}],
    "summary": {"components": 1, "threats": 1, "evidence_threats": 0, "structural_threats": 0,
                "by_stride": {"Spoofing": 1, "Tampering": 0, "Repudiation": 0, "Information disclosure": 0,
                              "Denial of service": 0, "Elevation of privilege": 0}, "by_severity": {"high": 1}},
}


def test_export_markdown(ent):  # noqa: F811
    r = ent["c"].post("/api/v1/threat-model/export", json={"model": _MODEL, "format": "md"}, headers=H(ent))
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/markdown")
    assert "attachment" in r.headers["content-disposition"] and ".md" in r.headers["content-disposition"]
    assert "# Threat model" in r.text and "Spoofing" in r.text


def test_export_pdf(ent):  # noqa: F811
    r = ent["c"].post("/api/v1/threat-model/export", json={"model": _MODEL, "format": "pdf"}, headers=H(ent))
    assert r.status_code == 200 and r.headers["content-type"] == "application/pdf"
    assert r.content[:5] == b"%PDF-" and len(r.content) > 800


def test_export_html_escapes_untrusted_fields(ent):  # noqa: F811
    r = ent["c"].post("/api/v1/threat-model/export", json={"model": _MODEL, "format": "html"}, headers=H(ent))
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/html")
    assert "<script>alert(1)</script>" not in r.text and "&lt;script&gt;" in r.text


def test_export_rejects_empty_model(ent):  # noqa: F811
    assert ent["c"].post("/api/v1/threat-model/export", json={"model": {}, "format": "md"}, headers=H(ent)).status_code == 422
