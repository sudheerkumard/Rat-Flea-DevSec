# Copyright (c) 2026 Sudheer Kumar.
# SPDX-License-Identifier: AGPL-3.0-only. See LICENSE.
"""Design-stage (pre-code) STRIDE threat model from a pasted description and/or an architecture diagram."""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from ratflea_engine import threat_model as TM  # noqa: E402

_DESIGN = {
    "components": [
        {"id": "user", "name": "End user", "kind": "user"},
        {"id": "api", "name": "Payments API", "kind": "service"},
        {"id": "db", "name": "Postgres", "kind": "database"},
        {"id": "llm", "name": "Fraud model", "kind": "llm"}],
    "data_flows": [
        {"from": "user", "to": "api", "label": "HTTPS", "crosses_boundary": "Internet edge"},
        {"from": "api", "to": "db", "label": "SQL", "crosses_boundary": "Data zone"},
        {"from": "api", "to": "llm", "label": "prompt", "crosses_boundary": "Model provider"}],
    "trust_boundaries": ["Internet edge", "Data zone", "Model provider"],
    "threats": [
        {"component": "api", "stride": "S", "title": "No auth on checkout", "description": "x", "severity": "high", "mitigation": "authn"},
        {"component": "ghost", "stride": "T", "title": "ungrounded — must be dropped", "description": "x"}],
}


def test_from_design_with_vision_model_call():
    seen = {}

    def fake(system, user, image=None):
        seen["image"] = image
        seen["system"] = system
        return json.dumps(_DESIGN)

    m = TM.from_design("user -> api -> db; api -> llm", diagram=(b"PNGBYTES", "image/png"), name="payments-proto", call=fake)
    assert m["grounded"] is False and m["basis"] == "design"
    assert m["input"]["has_diagram"] is True and m["input"]["model_used"] is True
    assert seen["image"] == (b"PNGBYTES", "image/png")           # the diagram is passed to the model
    kinds = {c["id"]: c["kind"] for c in m["components"]}
    assert kinds == {"user": "external_entity", "api": "process", "db": "store", "llm": "ai"}
    # every threat cites a real component; the ungrounded "ghost" threat is dropped
    ids = {c["id"] for c in m["components"]}
    assert all(t["component"] in ids for t in m["threats"])
    assert m["input"]["dropped_ungrounded"] == 1
    # kind-specific structural threats: store -> I, ai -> prompt-injection/T + E, process -> S/T/D
    assert any(t["component"] == "db" and t["stride"] == "I" for t in m["threats"])
    assert any(t["component"] == "llm" and t["stride"] in ("T", "E") for t in m["threats"])
    assert any(t["kind"] == "model" for t in m["threats"]) and any(t["kind"] == "structural" for t in m["threats"])
    assert "design-stage" in TM.render_markdown(m)


def test_from_design_heuristic_without_a_model():
    m = TM.from_design("Web app -> API -> Database\nAPI -> Redis cache", name="p", call=None)
    assert m["input"]["model_used"] is False and m["grounded"] is False
    assert len(m["components"]) >= 4 and len(m["data_flows"]) >= 3
    # structural threats still generated from the parsed flows
    assert m["summary"]["threats"] > 0 and m["summary"]["structural_threats"] == m["summary"]["threats"]
    assert any(c["kind"] == "store" for c in m["components"])      # Database / Redis classified as stores


def test_from_design_drops_flows_to_unknown_components():
    design = {"components": [{"id": "a", "name": "A", "kind": "process"}],
              "data_flows": [{"from": "a", "to": "missing", "crosses_boundary": "x"}], "threats": []}
    m = TM.from_design("", diagram=None, name="p", call=lambda s, u, image=None: json.dumps(design))
    assert m["data_flows"] == [] and m["summary"]["components"] == 1
