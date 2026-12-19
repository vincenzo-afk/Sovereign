"""OIDC single sign-on for the operator/admin HTTP API (Phase 10).

An alternative to bearer admin tokens: the operator presents an RS256 JWT
issued by an external identity provider. Only RS256 is accepted; ``none``,
HS256 and every other algorithm are rejected. Any failure yields ``None``
(fail closed).

Configuration (constructor arguments or environment):
  SOVEREIGN_OIDC_ISSUER      expected ``iss`` claim (enables SSO when set)
  SOVEREIGN_OIDC_AUDIENCE    expected ``aud`` (string or list)
  SOVEREIGN_OIDC_JWKS_URI    JWKS endpoint, fetched and cached
  SOVEREIGN_OIDC_ROLE_CLAIM  role claim name (default ``sovereign_role``)
  SOVEREIGN_OIDC_TENANT_CLAIM tenant claim name (default ``sovereign_tenant``)
"""
from __future__ import annotations

import base64
import json
import os
import threading
import time
import urllib.request

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

LEEWAY = 60
ROLES = ("viewer", "operator", "admin")
JWKS_TTL = 300
FORCED_REFRESH_MIN_INTERVAL = 30  # unknown kids must not let callers hammer the IdP


def _b64url_decode(s: str) -> bytes:
    if not isinstance(s, str) or not s:
        raise ValueError("empty base64url segment")
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


class OIDCVerifier:
    def __init__(self, issuer: str | None = None, audience: str | None = None, jwks: dict | None = None,
                 jwks_uri: str | None = None, role_claim: str = "sovereign_role",
                 tenant_claim: str = "sovereign_tenant", fetch=None, allow_global: bool = False):
        if jwks_uri and not jwks_uri.lower().startswith("https://"):
            raise ValueError("JWKS URI must be https")
        self.allow_global = allow_global  # honour a "*" tenant claim only when explicitly enabled
        self.issuer = issuer
        self.audience = audience
        self.jwks = jwks
        self.jwks_uri = jwks_uri
        self.role_claim = role_claim
        self.tenant_claim = tenant_claim
        self._fetched_at = 0.0
        self._lock = threading.Lock()
        self._fetch = fetch or self._http_fetch

    @classmethod
    def from_env(cls) -> "OIDCVerifier | None":
        issuer = os.environ.get("SOVEREIGN_OIDC_ISSUER")
        if not issuer:
            return None
        return cls(issuer=issuer, audience=os.environ.get("SOVEREIGN_OIDC_AUDIENCE"),
                   jwks_uri=os.environ.get("SOVEREIGN_OIDC_JWKS_URI"),
                   role_claim=os.environ.get("SOVEREIGN_OIDC_ROLE_CLAIM", "sovereign_role"),
                   tenant_claim=os.environ.get("SOVEREIGN_OIDC_TENANT_CLAIM", "sovereign_tenant"),
                   allow_global=os.environ.get("SOVEREIGN_OIDC_ALLOW_GLOBAL") == "1")

    @staticmethod
    def _http_fetch(uri: str) -> dict:
        with urllib.request.urlopen(uri, timeout=10) as r:
            return json.loads(r.read(1024 * 1024))

    def _keys(self, force: bool = False) -> dict:
        """Return the JWKS as a dict, refreshing a fetched copy after JWKS_TTL."""
        with self._lock:
            if self.jwks is not None and not (self.jwks_uri and (force or time.time() - self._fetched_at > JWKS_TTL)):
                return self.jwks
            if not self.jwks_uri:
                raise ValueError("no JWKS configured")
            if force and self.jwks is not None and time.time() - self._fetched_at < FORCED_REFRESH_MIN_INTERVAL:
                return self.jwks
            self.jwks = self._fetch(self.jwks_uri)
            self._fetched_at = time.time()
            return self.jwks

    def _public_key(self, kid: str):
        def find(jwks):
            for k in jwks.get("keys", []):
                if k.get("kid") == kid and k.get("kty") == "RSA" and k.get("use", "sig") == "sig":
                    return k
            return None
        jwk = find(self._keys())
        if jwk is None and self.jwks_uri:  # key rotation: refresh once
            jwk = find(self._keys(force=True))
        if jwk is None:
            raise ValueError("unknown kid")
        n = int.from_bytes(_b64url_decode(jwk["n"]), "big")
        e = int.from_bytes(_b64url_decode(jwk["e"]), "big")
        return rsa.RSAPublicNumbers(e, n).public_key()

    def verify(self, token: str | None) -> dict | None:
        try:
            return self._verify(token)
        except Exception:
            return None

    def _verify(self, token):
        if not isinstance(token, str):
            return None
        parts = token.split(".")
        if len(parts) != 3:
            return None
        h_b, p_b, s_b = parts
        header = json.loads(_b64url_decode(h_b))
        if not isinstance(header, dict) or header.get("alg") != "RS256":
            return None
        kid = header.get("kid")
        if not isinstance(kid, str):
            return None
        claims = json.loads(_b64url_decode(p_b))
        if not isinstance(claims, dict):
            return None
        key = self._public_key(kid)
        key.verify(_b64url_decode(s_b), f"{h_b}.{p_b}".encode("ascii"), padding.PKCS1v15(), hashes.SHA256())

        now = time.time()
        if not self.issuer or claims.get("iss") != self.issuer:
            return None
        aud = claims.get("aud")
        auds = aud if isinstance(aud, list) else [aud]
        if not self.audience or self.audience not in auds:
            return None
        exp = claims.get("exp")
        if not isinstance(exp, (int, float)) or now > exp + LEEWAY:
            return None
        nbf = claims.get("nbf")
        if nbf is not None and (not isinstance(nbf, (int, float)) or now + LEEWAY < nbf):
            return None
        iat = claims.get("iat")
        if iat is not None and (not isinstance(iat, (int, float)) or iat > now + LEEWAY):
            return None

        role = claims.get(self.role_claim)
        if role not in ROLES:
            return None
        tenant = claims.get(self.tenant_claim)
        if tenant is None:
            tenant = "default"
        if not isinstance(tenant, str) or not tenant:
            return None
        if tenant == "*" and not self.allow_global:
            return None
        name = claims.get("email") or claims.get("sub")
        if not isinstance(name, str) or not name:
            return None
        return {"name": name, "role": role, "tenant": tenant, "auth": "oidc"}
