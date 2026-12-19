"""The machine-readable contracts load and are internally consistent."""
import copy
import json

import pytest
from jsonschema import Draft7Validator

from sovereign import specs
from sovereign.policy import PolicyCompileError, compile_profile, load_registry


def test_all_schemas_are_valid_draft7():
    for f in specs.SCHEMA_DIR.glob("*.schema.json"):
        Draft7Validator.check_schema(json.loads(f.read_text()))


def test_all_four_canonical_profiles_compile():
    reg = load_registry()
    assert set(reg) == {"react-development", "document-generation", "research", "machine-learning"}


def test_threat_model_document_exists():
    root = specs.SPEC_ROOT.parent
    text = (root / "THREAT-MODEL.md").read_text(encoding="utf-8")
    for actor in ["malicious visitor", "compromised visitor", "prompt-injected visitor", "malicious package", "malicious website",
                  "malicious repository", "malicious document", "compromised dependency", "compromised browser content",
                  "malicious World user", "compromised Governor model", "compromised host process"]:
        assert actor.lower() in text.lower(), actor


@pytest.fixture
def react_profile():
    return specs.load_yaml(specs.PROFILE_DIR / "react-development.yaml")


def test_profile_cannot_exceed_platform_quota(react_profile):
    p = copy.deepcopy(react_profile)
    p["default_quotas"]["ram_gb"] = 64
    with pytest.raises(PolicyCompileError, match="exceeds platform maximum"):
        compile_profile(p)


def test_profile_cannot_add_protocols(react_profile):
    p = copy.deepcopy(react_profile)
    p["network_policy"]["allowed_protocols"] = ["https", "ftp"]
    with pytest.raises(PolicyCompileError):
        compile_profile(p)


def test_profile_cannot_remove_platform_blocked_ranges(react_profile):
    p = copy.deepcopy(react_profile)
    p["network_policy"]["blocked_ip_ranges"] = []
    c = compile_profile(p)
    import ipaddress
    assert any(ipaddress.ip_address("169.254.169.254") in n for n in c.blocked_networks)
    assert any(ipaddress.ip_address("10.1.2.3") in n for n in c.blocked_networks)


def test_unknown_quota_is_a_compile_error(react_profile):
    p = copy.deepcopy(react_profile)
    p["default_quotas"]["max_magic"] = 1
    with pytest.raises(PolicyCompileError):
        compile_profile(p)
