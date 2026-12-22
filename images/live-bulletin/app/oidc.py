"""OpenID Connect Authorization Code + PKCE client with a fail-closed gate.

Standard library only. The flow is:

1. discovery at <issuer>/.well-known/openid-configuration;
2. redirect to the authorization endpoint with PKCE S256, state and nonce;
3. code exchange at the token endpoint (client_secret_basic + code_verifier);
4. verification of the id_token only: header alg pinned to EdDSA, Ed25519
   signature checked against the provider JWKS (RFC 8032, implemented below),
   then iss, aud, exp and nonce;
5. the claims gate: the sign-in method claim and the verified-domain claim
   must both be present and acceptable, otherwise access is denied.

The access token is opaque and is never inspected. The e-mail is never
required: the gate decides on the two namespaced claims. If an e-mail claim
is present anyway it must agree with them.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, Iterable, List, Optional

DEFAULT_ISSUER = "https://id.automagik.si/api/auth"
DEFAULT_CLAIM_NAMESPACE = "https://id.automagik.si/"
DEFAULT_SIGN_IN_METHOD = "google"
DEFAULT_LINKED_DOMAIN_MAX_AGE_SECONDS = 604800
SCOPES = "openid profile"
HTTP_TIMEOUT_SECONDS = 8
MAX_RESPONSE_BYTES = 262_144
DISCOVERY_TTL_SECONDS = 3600
JWKS_TTL_SECONDS = 600
JWKS_MIN_REFRESH_SECONDS = 30
CLOCK_LEEWAY_SECONDS = 60
MAX_TOKEN_BYTES = 16_384


class OIDCError(Exception):
    """Base class. The message is safe to log and holds no token material."""


class ProviderUnavailable(OIDCError):
    """Discovery, JWKS or the token endpoint could not be used."""


class TokenInvalid(OIDCError):
    """The id_token failed signature or claim validation (HTTP 401)."""


class AccessDenied(OIDCError):
    """The identity is authentic but not allowed in (HTTP 403)."""


# --------------------------------------------------------------------------
# Ed25519 signature verification, RFC 8032 section 5.1.7
# --------------------------------------------------------------------------

_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, _P - 2, _P) % _P
_SQRT_M1 = pow(2, (_P - 1) // 4, _P)


def _recover_x(y: int, sign: int) -> Optional[int]:
    if y >= _P:
        return None
    x2 = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P) % _P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P != 0:
        x = x * _SQRT_M1 % _P
    if (x * x - x2) % _P != 0:
        return None
    if (x & 1) != sign:
        x = _P - x
    return x


_BASE_Y = 4 * pow(5, _P - 2, _P) % _P
_BASE_X = _recover_x(_BASE_Y, 0)
_BASE = (_BASE_X, _BASE_Y, 1, _BASE_X * _BASE_Y % _P)
_IDENTITY = (0, 1, 1, 0)


def _point_add(p, q):
    a = (p[1] - p[0]) * (q[1] - q[0]) % _P
    b = (p[1] + p[0]) * (q[1] + q[0]) % _P
    c = 2 * p[3] * q[3] * _D % _P
    d = 2 * p[2] * q[2] % _P
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % _P, g * h % _P, f * g % _P, e * h % _P)


def _point_mul(scalar: int, point):
    result = _IDENTITY
    while scalar > 0:
        if scalar & 1:
            result = _point_add(result, point)
        point = _point_add(point, point)
        scalar >>= 1
    return result


def _point_equal(p, q) -> bool:
    if (p[0] * q[2] - q[0] * p[2]) % _P != 0:
        return False
    return (p[1] * q[2] - q[1] * p[2]) % _P == 0


def _point_decompress(encoded: bytes):
    if len(encoded) != 32:
        return None
    y = int.from_bytes(encoded, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, x * y % _P)


def ed25519_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """True only for a valid Ed25519 signature. Never raises on bad input."""
    if len(public_key) != 32 or len(signature) != 64:
        return False
    a_point = _point_decompress(public_key)
    r_point = _point_decompress(signature[:32])
    if a_point is None or r_point is None:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= _L:
        return False
    digest = hashlib.sha512(signature[:32] + public_key + message).digest()
    k = int.from_bytes(digest, "little") % _L
    left = _point_mul(s, _BASE)
    right = _point_add(r_point, _point_mul(k, a_point))
    return _point_equal(left, right)


# --------------------------------------------------------------------------
# Small helpers
# --------------------------------------------------------------------------


def b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64url_decode(text: str) -> bytes:
    if not isinstance(text, str) or not text or any(c in text for c in "=+/ \n\r\t"):
        raise ValueError("not base64url")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def pkce_challenge(verifier: str) -> str:
    return b64url_encode(hashlib.sha256(verifier.encode("ascii")).digest())


def parse_domains(raw: str) -> frozenset:
    return frozenset(d.strip().lower() for d in (raw or "").split(",") if d.strip())


def _is_loopback(host: Optional[str]) -> bool:
    return host in ("127.0.0.1", "localhost", "::1")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # noqa: D401 - refuse every redirect
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


# --------------------------------------------------------------------------
# id_token verification and the claims gate
# --------------------------------------------------------------------------


def _ed25519_keys(jwks: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    keys = []
    for key in jwks:
        if not isinstance(key, dict):
            continue
        if key.get("kty") != "OKP" or key.get("crv") != "Ed25519":
            continue
        if key.get("alg") not in (None, "EdDSA") or key.get("use") not in (None, "sig"):
            continue
        if "d" in key:
            continue
        keys.append(key)
    return keys


def verify_id_token(
    token: str,
    jwks: Iterable[Dict[str, Any]],
    issuer: str,
    client_id: str,
    nonce: str,
    now: Optional[float] = None,
) -> Dict[str, Any]:
    """Return the verified claims or raise TokenInvalid."""
    current = time.time() if now is None else now
    if not isinstance(token, str) or len(token) > MAX_TOKEN_BYTES:
        raise TokenInvalid("malformed token")
    parts = token.split(".")
    if len(parts) != 3:
        raise TokenInvalid("malformed token")
    try:
        header = json.loads(b64url_decode(parts[0]))
        signature = b64url_decode(parts[2])
    except (ValueError, UnicodeDecodeError):
        raise TokenInvalid("malformed token") from None
    if not isinstance(header, dict):
        raise TokenInvalid("malformed header")
    if header.get("alg") != "EdDSA":
        raise TokenInvalid("signing algorithm is not EdDSA")
    if "crit" in header:
        raise TokenInvalid("critical header parameters are not supported")
    candidates = _ed25519_keys(jwks)
    kid = header.get("kid")
    if kid is not None:
        candidates = [k for k in candidates if k.get("kid") == kid]
    if len(candidates) != 1:
        raise TokenInvalid("no single matching Ed25519 key")
    try:
        public_key = b64url_decode(candidates[0].get("x", ""))
    except ValueError:
        raise TokenInvalid("malformed key") from None
    signed = (parts[0] + "." + parts[1]).encode("ascii", "replace")
    if not ed25519_verify(public_key, signed, signature):
        raise TokenInvalid("bad signature")
    try:
        claims = json.loads(b64url_decode(parts[1]))
    except (ValueError, UnicodeDecodeError):
        raise TokenInvalid("malformed payload") from None
    if not isinstance(claims, dict):
        raise TokenInvalid("malformed payload")

    if claims.get("iss") != issuer:
        raise TokenInvalid("issuer mismatch")
    audience = claims.get("aud")
    if isinstance(audience, str):
        audience_ok = audience == client_id
    elif isinstance(audience, list) and audience:
        audience_ok = client_id in audience and (
            len(audience) == 1 or claims.get("azp") == client_id
        )
    else:
        audience_ok = False
    if not audience_ok:
        raise TokenInvalid("audience mismatch")
    if "azp" in claims and claims["azp"] != client_id:
        raise TokenInvalid("authorized party mismatch")
    expires = claims.get("exp")
    if isinstance(expires, bool) or not isinstance(expires, (int, float)):
        raise TokenInvalid("missing expiry")
    if expires <= current - CLOCK_LEEWAY_SECONDS:
        raise TokenInvalid("token expired")
    for name in ("iat", "nbf"):
        value = claims.get(name)
        if value is None:
            continue
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise TokenInvalid("malformed time claim")
        if value > current + CLOCK_LEEWAY_SECONDS:
            raise TokenInvalid("token is not valid yet")
    token_nonce = claims.get("nonce")
    if not isinstance(token_nonce, str) or not hmac.compare_digest(
        token_nonce.encode("utf-8"), nonce.encode("utf-8")
    ):
        raise TokenInvalid("nonce mismatch")
    subject = claims.get("sub")
    if not isinstance(subject, str) or not subject:
        raise TokenInvalid("missing subject")
    return claims


def authorize(
    claims: Dict[str, Any],
    allowed_domains: Iterable[str],
    claim_namespace: str = DEFAULT_CLAIM_NAMESPACE,
    required_sign_in_method: str = DEFAULT_SIGN_IN_METHOD,
    linked_domain_max_age_seconds: int = DEFAULT_LINKED_DOMAIN_MAX_AGE_SECONDS,
    now: Optional[float] = None,
) -> Dict[str, str]:
    """Apply the fail-closed claims gate. Return the viewer or raise AccessDenied."""
    allowed = frozenset(d.strip().lower() for d in allowed_domains if d and d.strip())
    if not allowed:
        raise AccessDenied("no allowed domain is configured")
    method = claims.get(claim_namespace + "sign_in_method")
    linked = method == "passkey"
    domain_claim = "verified_domain"
    if linked:
        if linked_domain_max_age_seconds <= 0:
            raise AccessDenied("sign-in method is missing or not accepted")
        amr = claims.get("amr")
        if not isinstance(amr, list) or "webauthn" not in amr:
            raise AccessDenied("passkey amr missing webauthn")
        domain_claim = "linked_verified_domain"
    elif method != required_sign_in_method:
        raise AccessDenied("sign-in method is missing or not accepted")
    domain = claims.get(claim_namespace + domain_claim)
    domain_label = domain_claim.replace("_", " ")
    if not isinstance(domain, str) or not domain.strip():
        raise AccessDenied(domain_label + " is missing")
    domain = domain.strip().lower()
    if domain not in allowed:
        raise AccessDenied(domain_label + " is not allowed")
    if linked:
        verified_at = claims.get(claim_namespace + "linked_domain_verified_at")
        current = time.time() if now is None else now
        if (
            not isinstance(verified_at, (int, float))
            or isinstance(verified_at, bool)
            or not 0 < verified_at <= current + CLOCK_LEEWAY_SECONDS
            or not math.isfinite(verified_at)
        ):
            raise AccessDenied("linked domain verification timestamp is invalid")
        if current - verified_at > linked_domain_max_age_seconds:
            raise AccessDenied("linked domain verification has expired")
    if "email_verified" in claims and claims["email_verified"] is not True:
        raise AccessDenied("e-mail is not verified")
    if "email" in claims:
        email = claims["email"]
        if not isinstance(email, str) or "@" not in email:
            raise AccessDenied("malformed e-mail claim")
        if email.rsplit("@", 1)[-1].lower() != domain:
            raise AccessDenied("e-mail domain differs from the verified domain")
    name = claims.get("name")
    if not isinstance(name, str):
        name = ""
    return {"sub": str(claims.get("sub", "")), "name": name.strip()[:120], "domain": domain}


# --------------------------------------------------------------------------
# Provider client
# --------------------------------------------------------------------------


class OIDCClient:
    """Talks to one OpenID provider. Thread-safe; caches discovery and JWKS."""

    def __init__(
        self,
        issuer: str,
        client_id: str,
        client_secret: str,
        redirect_uri: str,
        allow_loopback_http: bool = False,
    ):
        self.issuer = issuer.rstrip("/")
        self.client_id = client_id
        self._client_secret = client_secret
        self.redirect_uri = redirect_uri
        self._allow_loopback_http = allow_loopback_http
        self._lock = threading.Lock()
        self._metadata: Optional[Dict[str, Any]] = None
        self._metadata_at = 0.0
        self._jwks: List[Dict[str, Any]] = []
        self._jwks_at = 0.0
        self._check_url(self.issuer)

    def _check_url(self, url: str) -> None:
        parts = urllib.parse.urlsplit(url)
        if parts.scheme == "https" and parts.hostname:
            return
        if (
            parts.scheme == "http"
            and self._allow_loopback_http
            and _is_loopback(parts.hostname)
        ):
            return
        raise ProviderUnavailable("provider URL must be HTTPS")

    def _same_origin(self, url: str) -> bool:
        a = urllib.parse.urlsplit(self.issuer)
        b = urllib.parse.urlsplit(url)
        return (a.scheme, a.netloc) == (b.scheme, b.netloc)

    def _fetch_json(self, url: str, data: Optional[bytes] = None, headers=None) -> Any:
        self._check_url(url)
        request = urllib.request.Request(url, data=data, headers=headers or {})
        request.add_header("Accept", "application/json")
        request.add_header("User-Agent", "boletim-oidc/1")
        try:
            with _OPENER.open(request, timeout=HTTP_TIMEOUT_SECONDS) as response:
                body = response.read(MAX_RESPONSE_BYTES + 1)
        except urllib.error.HTTPError as exc:
            status = exc.code
            exc.close()
            raise ProviderUnavailable("provider answered HTTP %d" % status) from None
        except (urllib.error.URLError, OSError, ValueError):
            raise ProviderUnavailable("provider is unreachable") from None
        if len(body) > MAX_RESPONSE_BYTES:
            raise ProviderUnavailable("provider response is too large")
        try:
            return json.loads(body)
        except ValueError:
            raise ProviderUnavailable("provider response is not JSON") from None

    def metadata(self) -> Dict[str, Any]:
        with self._lock:
            fresh = self._metadata is not None and (
                time.monotonic() - self._metadata_at < DISCOVERY_TTL_SECONDS
            )
            if fresh:
                return self._metadata
        document = self._fetch_json(self.issuer + "/.well-known/openid-configuration")
        if not isinstance(document, dict):
            raise ProviderUnavailable("discovery document is malformed")
        if str(document.get("issuer", "")).rstrip("/") != self.issuer:
            raise ProviderUnavailable("discovery issuer differs from the configured issuer")
        for field in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
            value = document.get(field)
            if not isinstance(value, str) or not self._same_origin(value):
                raise ProviderUnavailable("discovery endpoint is off the issuer origin")
        methods = document.get("code_challenge_methods_supported")
        if methods is not None and "S256" not in methods:
            raise ProviderUnavailable("provider does not support PKCE S256")
        with self._lock:
            self._metadata = document
            self._metadata_at = time.monotonic()
        return document

    def jwks(self, force: bool = False) -> List[Dict[str, Any]]:
        with self._lock:
            age = time.monotonic() - self._jwks_at
            if self._jwks and not force and age < JWKS_TTL_SECONDS:
                return self._jwks
            if self._jwks and force and age < JWKS_MIN_REFRESH_SECONDS:
                return self._jwks
        document = self._fetch_json(self.metadata()["jwks_uri"])
        keys = document.get("keys") if isinstance(document, dict) else None
        if not isinstance(keys, list):
            raise ProviderUnavailable("JWKS document is malformed")
        with self._lock:
            self._jwks = keys
            self._jwks_at = time.monotonic()
        return keys

    def authorization_url(self, state: str, nonce: str, code_verifier: str, prompt: Optional[str] = None) -> str:
        params = {
            "response_type": "code",
            "client_id": self.client_id,
            "redirect_uri": self.redirect_uri,
            "scope": SCOPES,
            "state": state,
            "nonce": nonce,
            "code_challenge": pkce_challenge(code_verifier),
            "code_challenge_method": "S256",
        }
        if prompt == "login":
            params["prompt"] = "login"
        endpoint = self.metadata()["authorization_endpoint"]
        return endpoint + ("&" if "?" in endpoint else "?") + urllib.parse.urlencode(params)

    def exchange_code(self, code: str, code_verifier: str) -> str:
        """Exchange the authorization code. Return the raw id_token."""
        body = urllib.parse.urlencode(
            {
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": self.redirect_uri,
                "code_verifier": code_verifier,
            }
        ).encode("ascii")
        basic = "%s:%s" % (
            urllib.parse.quote(self.client_id, safe=""),
            urllib.parse.quote(self._client_secret, safe=""),
        )
        headers = {
            "Content-Type": "application/x-www-form-urlencoded",
            "Authorization": "Basic " + base64.b64encode(basic.encode("utf-8")).decode("ascii"),
        }
        document = self._fetch_json(self.metadata()["token_endpoint"], body, headers)
        token = document.get("id_token") if isinstance(document, dict) else None
        if not isinstance(token, str) or not token:
            raise TokenInvalid("token response has no id_token")
        return token

    def verify(self, id_token: str, nonce: str) -> Dict[str, Any]:
        try:
            return verify_id_token(id_token, self.jwks(), self.issuer, self.client_id, nonce)
        except TokenInvalid:
            # The signing key may have rotated: refresh the JWKS once, then decide.
            refreshed = self.jwks(force=True)
            return verify_id_token(id_token, refreshed, self.issuer, self.client_id, nonce)
