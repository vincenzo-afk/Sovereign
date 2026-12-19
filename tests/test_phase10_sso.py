"""Phase 10: OIDC single sign-on for the operator/admin API (RS256 only)."""
import base64
import json
import time
import urllib.error
import urllib.request

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from test_phase2_gateway import free_port
from sovereign.gateway.server import serve
from sovereign.sso import OIDCVerifier

ISS = "https://idp.example.test"
AUD = "sovereign-admin"
KID = "k1"


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


@pytest.fixture(scope="module")
def rsa_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def make_jwks(key, kid=KID):
    pub = key.public_key().public_numbers()
    n = pub.n.to_bytes((pub.n.bit_length() + 7) // 8, "big")
    e = pub.e.to_bytes((pub.e.bit_length() + 7) // 8, "big")
    return {"keys": [{"kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256", "n": b64u(n), "e": b64u(e)}]}


def sign_token(key, claims, alg="RS256", kid=KID, header_extra=None):
    header = {"alg": alg, "typ": "JWT"}
    if kid is not None:
        header["kid"] = kid
    header.update(header_extra or {})
    h = b64u(json.dumps(header).encode())
    p = b64u(json.dumps(claims).encode())
    signing_input = f"{h}.{p}".encode()
    sig = key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    return f"{h}.{p}.{b64u(sig)}"


def good_claims(**over):
    now = int(time.time())
    c = {"iss": ISS, "aud": AUD, "sub": "user-123", "email": "ops@example.test",
         "iat": now, "nbf": now - 10, "exp": now + 600, "sovereign_role": "viewer", "sovereign_tenant": "acme"}
    c.update(over)
    return {k: v for k, v in c.items() if v is not None}


@pytest.fixture
def verifier(rsa_key):
    return OIDCVerifier(issuer=ISS, audience=AUD, jwks=make_jwks(rsa_key))


def test_valid_token_gives_principal(rsa_key, verifier):
    pr = verifier.verify(sign_token(rsa_key, good_claims()))
    assert pr["name"] == "ops@example.test"
    assert pr["role"] == "viewer" and pr["tenant"] == "acme"


def test_name_falls_back_to_sub(rsa_key, verifier):
    pr = verifier.verify(sign_token(rsa_key, good_claims(email=None, sovereign_role="admin")))
    assert pr["name"] == "user-123" and pr["role"] == "admin"


def test_audience_list_accepted(rsa_key, verifier):
    assert verifier.verify(sign_token(rsa_key, good_claims(aud=["other", AUD]))) is not None


def test_expired_rejected(rsa_key, verifier):
    assert verifier.verify(sign_token(rsa_key, good_claims(exp=int(time.time()) - 120))) is None


def test_expiry_within_leeway_accepted(rsa_key, verifier):
    assert verifier.verify(sign_token(rsa_key, good_claims(exp=int(time.time()) - 30))) is not None


def test_not_yet_valid_rejected(rsa_key, verifier):
    assert verifier.verify(sign_token(rsa_key, good_claims(nbf=int(time.time()) + 600))) is None


def test_wrong_issuer_rejected(rsa_key, verifier):
    assert verifier.verify(sign_token(rsa_key, good_claims(iss="https://evil.test"))) is None


def test_wrong_audience_rejected(rsa_key, verifier):
    assert verifier.verify(sign_token(rsa_key, good_claims(aud="someone-else"))) is None


def test_bad_signature_rejected(rsa_key, verifier):
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    assert verifier.verify(sign_token(other, good_claims())) is None


def test_tampered_payload_rejected(rsa_key, verifier):
    tok = sign_token(rsa_key, good_claims())
    h, p, s = tok.split(".")
    forged = b64u(json.dumps(good_claims(sovereign_role="admin")).encode())
    assert verifier.verify(f"{h}.{forged}.{s}") is None


def test_unknown_kid_rejected(rsa_key, verifier):
    assert verifier.verify(sign_token(rsa_key, good_claims(), kid="other")) is None


def test_alg_none_rejected(rsa_key, verifier):
    h = b64u(json.dumps({"alg": "none", "kid": KID}).encode())
    p = b64u(json.dumps(good_claims()).encode())
    assert verifier.verify(f"{h}.{p}.") is None
    assert verifier.verify(f"{h}.{p}") is None


def test_hs256_rejected(rsa_key, verifier):
    # Classic key-confusion attack: HMAC keyed with the public key material.
    pem = rsa_key.public_key().public_bytes(serialization.Encoding.PEM,
                                            serialization.PublicFormat.SubjectPublicKeyInfo)
    import hashlib
    import hmac
    h = b64u(json.dumps({"alg": "HS256", "kid": KID}).encode())
    p = b64u(json.dumps(good_claims(sovereign_role="admin")).encode())
    sig = hmac.new(pem, f"{h}.{p}".encode(), hashlib.sha256).digest()
    assert verifier.verify(f"{h}.{p}.{b64u(sig)}") is None
    assert verifier.verify(sign_token(rsa_key, good_claims(), alg="HS256")) is None


def test_missing_or_invalid_role_rejected(rsa_key, verifier):
    assert verifier.verify(sign_token(rsa_key, good_claims(sovereign_role=None))) is None
    assert verifier.verify(sign_token(rsa_key, good_claims(sovereign_role="superuser"))) is None
    assert verifier.verify(sign_token(rsa_key, good_claims(sovereign_role="*"))) is None


def test_missing_tenant_defaults_to_default_never_star(rsa_key, verifier):
    pr = verifier.verify(sign_token(rsa_key, good_claims(sovereign_tenant=None)))
    assert pr["tenant"] == "default"
    # an explicit "*" from the IdP is rejected unless platform-wide SSO scope is enabled
    assert verifier.verify(sign_token(rsa_key, good_claims(sovereign_tenant="*"))) is None
    verifier.allow_global = True
    assert verifier.verify(sign_token(rsa_key, good_claims(sovereign_tenant="*")))["tenant"] == "*"
    verifier.allow_global = False
    assert verifier.verify(sign_token(rsa_key, good_claims(sovereign_tenant=""))) is None


def test_custom_claim_names(rsa_key):
    v = OIDCVerifier(issuer=ISS, audience=AUD, jwks=make_jwks(rsa_key), role_claim="role", tenant_claim="tid")
    pr = v.verify(sign_token(rsa_key, good_claims(role="operator", tid="beta", sovereign_role=None)))
    assert pr["role"] == "operator" and pr["tenant"] == "beta"


def test_jwks_uri_fetched_and_cached(rsa_key):
    calls = []

    def fetch(uri):
        calls.append(uri)
        return make_jwks(rsa_key)

    v = OIDCVerifier(issuer=ISS, audience=AUD, jwks_uri="https://idp.example.test/jwks", fetch=fetch)
    assert v.verify(sign_token(rsa_key, good_claims())) is not None
    assert v.verify(sign_token(rsa_key, good_claims())) is not None
    assert len(calls) == 1


def test_unconfigured_verifier_fails_closed(rsa_key):
    v = OIDCVerifier(issuer=ISS, audience=AUD)
    assert v.verify(sign_token(rsa_key, good_claims())) is None
    assert v.verify(None) is None and v.verify("") is None and v.verify("a.b") is None


def test_from_env(monkeypatch):
    monkeypatch.delenv("SOVEREIGN_OIDC_ISSUER", raising=False)
    assert OIDCVerifier.from_env() is None
    monkeypatch.setenv("SOVEREIGN_OIDC_ISSUER", ISS)
    monkeypatch.setenv("SOVEREIGN_OIDC_AUDIENCE", AUD)
    v = OIDCVerifier.from_env()
    assert v.issuer == ISS and v.audience == AUD and v.role_claim == "sovereign_role"


# ---------------- end to end through the admin HTTP API ----------------
@pytest.fixture
def sso_srv(platform, rsa_key):
    ports = [free_port() for _ in range(3)]
    gw, httpd, admind = serve(platform, "127.0.0.1", *ports[:2], "127.0.0.1", ports[2], block=False)
    gw.oidc = OIDCVerifier(issuer=ISS, audience=AUD, jwks=make_jwks(rsa_key))
    yield gw, f"http://127.0.0.1:{ports[2]}"
    httpd.shutdown(); admind.shutdown()


def _get(url, token):
    req = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}"})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


def test_sso_viewer_scoped_to_tenant_end_to_end(platform, rsa_key, sso_srv):
    gw, admin = sso_srv
    platform.tenants.create("acme")
    platform.tenants.create("beta")
    REACT = "Build a React todo app with a database backend"
    a = platform.open_session("a1", description=REACT, world_profile_hint="react-development", tenant_id="acme")
    b = platform.open_session("b1", description=REACT, world_profile_hint="react-development", tenant_id="beta")
    viewer = sign_token(rsa_key, good_claims(sovereign_role="viewer", sovereign_tenant="acme"))

    status, worlds = _get(f"{admin}/admin/worlds", viewer)
    assert status == 200
    ids = {w["world_id"] for w in worlds}
    assert a["world_id"] in ids and b["world_id"] not in ids

    status, body = _get(f"{admin}/admin/metrics", viewer)
    assert status == 403

    status, who = _get(f"{admin}/admin/whoami", viewer)
    assert status == 200 and who["tenant"] == "acme" and who["role"] == "viewer"


def test_forged_token_gets_401(platform, rsa_key, sso_srv):
    gw, admin = sso_srv
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    forged = sign_token(other, good_claims(sovereign_role="admin", sovereign_tenant="*"))
    assert _get(f"{admin}/admin/whoami", forged)[0] == 401
    assert _get(f"{admin}/admin/whoami", "garbage")[0] == 401


def test_admin_sso_token_reaches_platform_metrics(platform, rsa_key, sso_srv):
    gw, admin = sso_srv
    tok = sign_token(rsa_key, good_claims(sovereign_role="admin", sovereign_tenant="*"))
    assert _get(f"{admin}/admin/metrics", tok)[0] == 401  # global scope is opt-in
    gw.oidc.allow_global = True
    assert _get(f"{admin}/admin/metrics", tok)[0] == 200


def test_oidc_unset_keeps_bearer_only(platform, sso_srv):
    gw, admin = sso_srv
    gw.oidc = None
    assert _get(f"{admin}/admin/whoami", "anything")[0] == 401



def test_jwks_uri_must_be_https():
    with pytest.raises(ValueError):
        OIDCVerifier(issuer=ISS, audience=AUD, jwks_uri="http://idp.example.test/jwks")


def test_unknown_kid_cannot_hammer_idp(rsa_key):
    calls = []

    def fetch(uri):
        calls.append(uri)
        return {"keys": []}
    v = OIDCVerifier(issuer=ISS, audience=AUD, jwks_uri="https://idp.example.test/jwks", fetch=fetch)
    for i in range(20):
        assert v.verify(sign_token(rsa_key, good_claims(), kid=f"rand{i}")) is None
    assert len(calls) <= 2
