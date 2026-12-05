import importlib.util
import json
from pathlib import Path

import pytest
import responses
from conftest import load

MODULE_PATH = Path(__file__).parent.parent / "integrations" / "misp" / "threat_intel_enricher.py"


@pytest.fixture
def module():
    spec = importlib.util.spec_from_file_location("tie_misp", MODULE_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_module_interface(module):
    assert "domain" in module.introspection()["input"]
    info = module.version()
    assert info["config"] == ["abuseipdb_api_key", "virustotal_api_key", "otx_api_key"]
    assert "expansion" in info["module-type"]
    assert module.handler(False) is False


@responses.activate
@pytest.mark.parametrize("request_body", [
    {"attribute": {"type": "domain", "value": "example-c2.top"}},
    {"domain": "example-c2.top"},  # legacy request format
])
def test_handler_scores_with_configured_sources(module, request_body):
    responses.get("https://www.virustotal.com/api/v3/domains/example-c2.top",
                  json=load("virustotal_domain.json"))
    body = {**request_body, "module": "threat_intel_enricher",
            "config": {"virustotal_api_key": "k", "abuseipdb_api_key": ""}}
    out = module.handler(json.dumps(body))
    text = out["results"][0]["values"][0]
    assert out["results"][0]["types"] == ["text"]
    assert text.startswith("HIGH 90/100")  # 9 + 0.5*2 engines saturate at 5 -> 1.0 x 0.9
    assert "VirusTotal: 9 malicious" in text
    assert "why:" in text
    assert len(responses.calls) == 1


def test_private_values_are_never_looked_up(module):
    out = module.handler(json.dumps({"attribute": {"type": "ip-src", "value": "10.1.2.3"},
                                     "config": {"virustotal_api_key": "k"}}))
    assert "Not looked up" in out["results"][0]["values"][0]


def test_no_keys_is_an_error(module):
    out = module.handler(json.dumps({"domain": "evil.com", "config": {}}))
    assert "error" in out
