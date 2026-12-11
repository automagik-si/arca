"""Offline verification for the live bulletin image.

HTTP requests use local socket pairs to exercise the real request handlers,
including streaming, without DNS, outbound connections or listening sockets.
"""

import argparse
import ast
import base64
import concurrent.futures
import contextlib
import hashlib
import hmac
import http.client
import importlib.util
import io
import json
import os
import random
import re
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler
from unittest import mock

sys.dont_write_bytecode = True

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
APP = os.path.join(ROOT, "app")
DOMAIN_A = "division-a.example"
DOMAIN_B = "division-b.example"
NS = "https://id.automagik.si/"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


oidc = load("t_oidc", os.path.join(APP, "oidc.py"))
secret_store = load("t_secret_store", os.path.join(APP, "secrets.py"))
firewall = load("t_pii_firewall", os.path.join(APP, "pii_firewall.py"))
server = load("t_server", os.path.join(APP, "server.py"))
server.Handler._log = lambda self, status: None  # keep the test output readable


def b64u(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


# --------------------------------------------------------------------------
# Test-side signers. The Ed25519 signer is checked against RFC 8032 below.
# --------------------------------------------------------------------------


def _compress(point):
    x, y, z, _ = point
    inv = pow(z, oidc._P - 2, oidc._P)
    x, y = x * inv % oidc._P, y * inv % oidc._P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def ed25519_public(seed):
    digest = hashlib.sha512(seed).digest()
    a = int.from_bytes(digest[:32], "little") & ((1 << 254) - 8) | (1 << 254)
    return _compress(oidc._point_mul(a, oidc._BASE))


def ed25519_sign(seed, message):
    digest = hashlib.sha512(seed).digest()
    a = int.from_bytes(digest[:32], "little") & ((1 << 254) - 8) | (1 << 254)
    public = _compress(oidc._point_mul(a, oidc._BASE))
    r = int.from_bytes(hashlib.sha512(digest[32:] + message).digest(), "little") % oidc._L
    big_r = _compress(oidc._point_mul(r, oidc._BASE))
    k = int.from_bytes(hashlib.sha512(big_r + public + message).digest(), "little") % oidc._L
    return big_r + ((r + k * a) % oidc._L).to_bytes(32, "little")


def _is_prime(n, rounds=24):
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % p == 0:
            return n == p
    d, s = n - 1, 0
    while d % 2 == 0:
        d, s = d // 2, s + 1
    rng = random.Random(n)
    for _ in range(rounds):
        x = pow(rng.randrange(2, n - 1), d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def _prime(bits):
    while True:
        candidate = int.from_bytes(os.urandom(bits // 8), "big") | (1 << (bits - 1)) | 1
        if _is_prime(candidate):
            return candidate


class RSAKey:
    """A real RSA key pair, generated once, to mint genuine RS256 tokens."""

    def __init__(self, bits=1024):
        e = 65537
        while True:
            p, q = _prime(bits // 2), _prime(bits // 2)
            phi = (p - 1) * (q - 1)
            if p != q and phi % e:
                break
        self.n, self.e, self.d = p * q, e, pow(e, -1, phi)
        self.size = (self.n.bit_length() + 7) // 8

    def sign(self, message):
        prefix = bytes.fromhex("3031300d060960864801650304020105000420")
        digest = prefix + hashlib.sha256(message).digest()
        padded = b"\x00\x01" + b"\xff" * (self.size - len(digest) - 3) + b"\x00" + digest
        return pow(int.from_bytes(padded, "big"), self.d, self.n).to_bytes(self.size, "big")

    def jwk(self, kid):
        return {
            "kty": "RSA",
            "alg": "RS256",
            "use": "sig",
            "kid": kid,
            "n": b64u(self.n.to_bytes(self.size, "big")),
            "e": b64u(self.e.to_bytes(3, "big")),
        }


SEED = hashlib.sha256(b"test identity provider signing key").digest()
OTHER_SEED = hashlib.sha256(b"a key the provider never published").digest()
KID = "ed-test-1"
RSA = RSAKey()
ED_JWK = {"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "use": "sig", "kid": KID, "x": b64u(ed25519_public(SEED))}
JWKS = [RSA.jwk("wif-test-1"), ED_JWK]


def mint(claims, alg="EdDSA", kid=KID, seed=SEED, tamper=None):
    header = {"alg": alg, "typ": "JWT", "kid": kid}
    signing_input = (b64u(json.dumps(header).encode()) + "." + b64u(json.dumps(claims).encode())).encode("ascii")
    if alg == "EdDSA":
        signature = ed25519_sign(seed, signing_input)
    elif alg == "RS256":
        signature = RSA.sign(signing_input)
    elif alg == "HS256":  # classic confusion: HMAC keyed with the published public key
        signature = hmac.new(ed25519_public(SEED), signing_input, hashlib.sha256).digest()
    else:
        signature = b""
    token = signing_input.decode("ascii") + "." + b64u(signature)
    if tamper == "signature":
        flipped = bytearray(signature)
        flipped[5] ^= 0x01
        token = signing_input.decode("ascii") + "." + b64u(bytes(flipped))
    elif tamper == "payload":
        forged = dict(claims)
        forged[NS + "verified_domain"] = DOMAIN_A
        forged["name"] = "Forged"
        token = b64u(json.dumps(header).encode()) + "." + b64u(json.dumps(forged).encode()) + "." + b64u(signature)
    return token


def base_claims(issuer, client_id, nonce, domain=DOMAIN_A, **extra):
    now = int(time.time())
    claims = {
        "iss": issuer,
        "aud": client_id,
        "sub": "user-123",
        "name": "Pessoa Teste",
        "picture": "",
        "iat": now,
        "exp": now + 300,
        "nonce": nonce,
        NS + "sign_in_method": "google",
        NS + "verified_domain": domain,
    }
    claims.update(extra)
    return {k: v for k, v in claims.items() if v is not None}


# --------------------------------------------------------------------------
# Static proofs about what goes into the image
# --------------------------------------------------------------------------


def image_sources():
    paths = [os.path.join(ROOT, "Dockerfile")]
    for folder, _, names in os.walk(APP):
        paths.extend(os.path.join(folder, name) for name in sorted(names))
    return paths


class ImageIsGeneric(unittest.TestCase):
    def test_image_file_set_is_exactly_the_expected_one(self):
        relative = sorted(os.path.relpath(p, ROOT) for p in image_sources())
        self.assertEqual(
            relative,
            ["Dockerfile", "app/oidc.py", "app/pii_firewall.py", "app/secrets.py", "app/server.py", "app/ui/index.html"],
        )

    def test_app_code_imports_only_the_standard_library(self):
        for path in image_sources():
            if not path.endswith(".py"):
                continue
            with open(path, "r", encoding="utf-8") as handle:
                tree = ast.parse(handle.read())
            for node in ast.walk(tree):
                names = []
                if isinstance(node, ast.Import):
                    names = [alias.name for alias in node.names]
                elif isinstance(node, ast.ImportFrom):
                    names = [node.module or ""]
                for name in names:
                    self.assertIn(name.split(".")[0], sys.stdlib_module_names, path)

    def test_dockerfile_contract(self):
        with open(os.path.join(ROOT, "Dockerfile"), "r", encoding="utf-8") as handle:
            text = handle.read()
        self.assertRegex(text, r"(?m)^FROM python:3\.12-slim$")
        self.assertRegex(text, r"(?m)^USER 10001:10001$")
        self.assertRegex(text, r"(?m)^WORKDIR /app$")
        self.assertRegex(text, r'(?m)^VOLUME \["/data"\]$')
        self.assertRegex(text, r"(?m)^EXPOSE 5177$")
        self.assertRegex(text, r'(?m)^CMD \["python3", "-B", "/app/server\.py"\]$')
        self.assertIn("chmod 0555 /app /app/ui", text)
        self.assertIn("chown 10001:10001 /data", text)
        self.assertIn("chmod 0700 /data", text)
        for line in text.splitlines():
            if line.startswith("COPY "):
                self.assertIn("--chown=0:0 --chmod=0444", line)
        for forbidden in ("pip install", "pip3 install", "apt-get", "curl ", "wget "):
            self.assertNotIn(forbidden, text)
        self.assertLess(text.index("USER 10001:10001"), text.index("CMD ["))

    def test_build_context_excludes_non_runtime_files_and_caches(self):
        with open(os.path.join(ROOT, ".dockerignore"), "r", encoding="utf-8") as handle:
            rules = [line.strip() for line in handle if line.strip() and not line.startswith("#")]
        self.assertEqual(rules, ["*", "!app/", "!app/**", "app/**/__pycache__"])

    def test_ui_loads_nothing_from_a_third_party(self):
        with open(os.path.join(APP, "ui", "index.html"), "r", encoding="utf-8") as handle:
            html = handle.read()
        for url in re.findall(r"https?://[^\s'\"<>)]+", html):
            self.assertTrue(url.startswith("http://www.w3.org/"), url)
        self.assertNotRegex(html, r"<script[^>]+src=|<link[^>]+stylesheet|@import|url\(\s*['\"]?https?:")
        self.assertIn('new EventSource("/events")', html)
        self.assertIn('fetch("/api/snapshot"', html)
        self.assertIn("AO VIVO · SSE", html)
        self.assertIn("Imprimir / PDF", html)
        self.assertIn("@media print", html)

    def test_ui_normalizes_tile_columns_and_duo_weights_before_rendering(self):
        with open(os.path.join(APP, "ui", "index.html"), encoding="utf-8") as handle:
            html = handle.read()
        renderers = html.split("<script>", 1)[1].split("/* ---------- SVG charts", 1)[0]
        malformed = '3"<> & invalid'
        cases = [
            ({"type": "tiles", "columns": malformed}, 'class="tiles" style="--n:3"'),
            ({"type": "tiles", "columns": "-2"}, 'class="tiles" style="--n:1"'),
            ({"type": "tiles", "columns": "20"}, 'class="tiles" style="--n:6"'),
            ({"type": "duo", "columns": [{"weight": malformed}, {"weight": malformed}]},
             'class="duo" style="--w1:1fr;--w2:1fr"'),
            ({"type": "duo", "columns": [{"weight": "1.5"}, {"weight": "Infinity"}]},
             'class="duo" style="--w1:1.5fr;--w2:1fr"'),
        ]
        result = subprocess.run(
            ["node", "-e", renderers + "console.log(JSON.stringify(JSON.parse(process.argv[1]).map(sectionHTML)));})();",
             json.dumps([section for section, _ in cases])],
            check=True, capture_output=True, text=True, timeout=5,
        )
        for (_, expected), rendered in zip(cases, json.loads(result.stdout), strict=True):
            self.assertIn("<div " + expected + ">", rendered)
            self.assertNotIn(malformed, rendered)


# --------------------------------------------------------------------------
# Ed25519 (RFC 8032) and id_token verification
# --------------------------------------------------------------------------

RFC8032 = [
    (
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    ),
    (
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "72",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    ),
    (
        "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        "af82",
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
    ),
    (
        "833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42",
        "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf",
        hashlib.sha512(b"abc").hexdigest(),
        "dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b58909351fc9ac90b3ecfdfbc7c66431e0303dca179c138ac17ad9bef1177331a704",
    ),
]


class Ed25519Rfc8032(unittest.TestCase):
    def test_official_vectors_verify(self):
        for secret, public, message, signature in RFC8032:
            self.assertTrue(
                oidc.ed25519_verify(bytes.fromhex(public), bytes.fromhex(message), bytes.fromhex(signature))
            )

    def test_test_signer_reproduces_the_official_signatures(self):
        for secret, public, message, signature in RFC8032:
            seed = bytes.fromhex(secret)
            self.assertEqual(ed25519_public(seed).hex(), public)
            self.assertEqual(ed25519_sign(seed, bytes.fromhex(message)).hex(), signature)

    def test_altered_signature_message_or_key_fails(self):
        secret, public, message, signature = RFC8032[2]
        key, msg, sig = bytes.fromhex(public), bytes.fromhex(message), bytes.fromhex(signature)
        for index in (0, 17, 31, 32, 50, 63):
            bad = bytearray(sig)
            bad[index] ^= 0x04
            self.assertFalse(oidc.ed25519_verify(key, msg, bytes(bad)), index)
        self.assertFalse(oidc.ed25519_verify(key, msg + b"\x00", sig))
        self.assertFalse(oidc.ed25519_verify(bytes.fromhex(RFC8032[0][1]), msg, sig))

    def test_malleable_and_malformed_inputs_fail(self):
        secret, public, message, signature = RFC8032[0]
        key, sig = bytes.fromhex(public), bytes.fromhex(signature)
        s = int.from_bytes(sig[32:], "little") + oidc._L
        self.assertFalse(oidc.ed25519_verify(key, b"", sig[:32] + s.to_bytes(32, "little")))
        self.assertFalse(oidc.ed25519_verify(key, b"", sig[:63]))
        self.assertFalse(oidc.ed25519_verify(key[:31], b"", sig))
        self.assertFalse(oidc.ed25519_verify(b"\xff" * 32, b"", sig))


ISS, CID = "https://issuer.example/api/auth", "client-abc"


class IdTokenVerification(unittest.TestCase):
    def verify(self, token, jwks=None, nonce="n-1"):
        return oidc.verify_id_token(token, JWKS if jwks is None else jwks, ISS, CID, nonce)

    def test_valid_eddsa_token_is_accepted(self):
        claims = self.verify(mint(base_claims(ISS, CID, "n-1")))
        self.assertEqual(claims["sub"], "user-123")

    def test_tampered_signature_and_payload_are_rejected(self):
        for tamper in ("signature", "payload"):
            with self.assertRaises(oidc.TokenInvalid):
                self.verify(mint(base_claims(ISS, CID, "n-1", domain="outside.example"), tamper=tamper))

    def test_rs256_signed_token_is_rejected_even_with_its_key_published(self):
        token = mint(base_claims(ISS, CID, "n-1"), alg="RS256", kid="wif-test-1")
        header, payload, signature = token.split(".")
        sig = int.from_bytes(base64.urlsafe_b64decode(signature + "=" * (-len(signature) % 4)), "big")
        self.assertEqual(  # the RS256 signature itself is genuine
            pow(sig, RSA.e, RSA.n).to_bytes(RSA.size, "big")[-32:],
            hashlib.sha256((header + "." + payload).encode()).digest(),
        )
        with self.assertRaises(oidc.TokenInvalid):
            self.verify(token)

    def test_hs256_none_and_unknown_algorithms_are_rejected(self):
        for alg in ("HS256", "none", "ES256", "eddsa", "EdDSA "):
            with self.assertRaises(oidc.TokenInvalid, msg=alg):
                self.verify(mint(base_claims(ISS, CID, "n-1"), alg=alg))

    def test_token_from_an_unpublished_key_is_rejected(self):
        with self.assertRaises(oidc.TokenInvalid):
            self.verify(mint(base_claims(ISS, CID, "n-1"), seed=OTHER_SEED))
        with self.assertRaises(oidc.TokenInvalid):
            self.verify(mint(base_claims(ISS, CID, "n-1"), kid="unknown-kid"))

    def test_jwks_without_an_ed25519_key_rejects_everything(self):
        with self.assertRaises(oidc.TokenInvalid):
            self.verify(mint(base_claims(ISS, CID, "n-1")), jwks=[RSA.jwk("wif-test-1")])
        with self.assertRaises(oidc.TokenInvalid):
            self.verify(mint(base_claims(ISS, CID, "n-1")), jwks=[])

    def test_issuer_audience_expiry_nonce_and_subject_are_pinned(self):
        now = int(time.time())
        cases = {
            "issuer": base_claims("https://issuer.example", CID, "n-1"),
            "audience": base_claims(ISS, "another-client", "n-1"),
            "expired": base_claims(ISS, CID, "n-1", exp=now - 3600),
            "no expiry": base_claims(ISS, CID, "n-1", exp=None),
            "nonce": base_claims(ISS, CID, "another-nonce"),
            "no nonce": base_claims(ISS, CID, None),
            "issued in the future": base_claims(ISS, CID, "n-1", iat=now + 3600),
            "no subject": base_claims(ISS, CID, "n-1", sub=None),
            "audience list without us": base_claims(ISS, ["x", "y"], "n-1"),
        }
        for label, claims in cases.items():
            with self.assertRaises(oidc.TokenInvalid, msg=label):
                self.verify(mint(claims))

    def test_malformed_tokens_are_rejected(self):
        good = mint(base_claims(ISS, CID, "n-1"))
        for token in ("", "a.b", "a.b.c.d", good + "x", good.replace(".", "..", 1), "é.é.é", "A" * 20000):
            with self.assertRaises(oidc.TokenInvalid):
                self.verify(token)


class ClaimsGate(unittest.TestCase):
    allowed = frozenset({DOMAIN_A, DOMAIN_B})

    def gate(self, **changes):
        claims = base_claims(ISS, CID, "n")
        for key, value in changes.items():
            key = NS + key if key in ("sign_in_method", "verified_domain") else key
            if value is None:
                claims.pop(key, None)
            else:
                claims[key] = value
        return oidc.authorize(claims, self.allowed, NS, "google")

    def test_both_allowed_domains_pass_without_any_email_claim(self):
        for domain in (DOMAIN_A, DOMAIN_B, DOMAIN_A.upper()):
            viewer = self.gate(verified_domain=domain)
            self.assertEqual(viewer["domain"], domain.lower())
            self.assertEqual(viewer["name"], "Pessoa Teste")
            self.assertNotIn("email", viewer)

    def test_sign_in_method_is_required_and_must_be_google(self):
        for value in (None, "password", "magic_link", "Google", "", ["google"], True):
            with self.assertRaises(oidc.AccessDenied, msg=repr(value)):
                self.gate(sign_in_method=value)

    def test_verified_domain_is_required_and_must_be_allowed(self):
        with self.assertRaises(oidc.AccessDenied):
            self.gate(verified_domain=None, email="pessoa@" + DOMAIN_A, email_verified=True)
        for value in ("outside.example", "evil-" + DOMAIN_A, DOMAIN_A + ".evil.com", "", "ai", [DOMAIN_A], 7):
            with self.assertRaises(oidc.AccessDenied, msg=repr(value)):
                self.gate(verified_domain=value)

    def test_contradicting_email_claims_deny_when_present(self):
        with self.assertRaises(oidc.AccessDenied):
            self.gate(email="pessoa@" + DOMAIN_A, email_verified=False)
        with self.assertRaises(oidc.AccessDenied):
            self.gate(email="pessoa@outside.example", email_verified=True)
        self.assertEqual(self.gate(email="pessoa@" + DOMAIN_A, email_verified=True)["domain"], DOMAIN_A)

    def test_empty_allow_list_denies_everyone(self):
        with self.assertRaises(oidc.AccessDenied):
            oidc.authorize(base_claims(ISS, CID, "n"), frozenset(), NS, "google")
        self.assertEqual(oidc.parse_domains(" , "), frozenset())

    def test_passkey_timestamp_boundaries(self):
        now = 1_800_000_000
        max_age = 120
        oldest = now - max_age
        latest = now + oidc.CLOCK_LEEWAY_SECONDS
        claims = {
            NS + "sign_in_method": "passkey",
            NS + "linked_verified_domain": DOMAIN_A,
            "amr": ["webauthn"],
        }
        for timestamp in (oldest, latest, now - 0.5):
            with self.subTest(timestamp=timestamp):
                claims[NS + "linked_domain_verified_at"] = timestamp
                viewer = oidc.authorize(claims, self.allowed, NS, "google", max_age, now)
                self.assertEqual(viewer["domain"], DOMAIN_A)
        for timestamp, reason in ((oldest - 0.5, "has expired"), (latest + 0.5, "is invalid")):
            with self.subTest(timestamp=timestamp):
                claims[NS + "linked_domain_verified_at"] = timestamp
                with self.assertRaisesRegex(oidc.AccessDenied, reason):
                    oidc.authorize(claims, self.allowed, NS, "google", max_age, now)

    def test_scopes_and_defaults(self):
        self.assertEqual(oidc.SCOPES, "openid profile")
        self.assertEqual(oidc.DEFAULT_ISSUER, "https://id.automagik.si/api/auth")


# --------------------------------------------------------------------------
# Secret files
# --------------------------------------------------------------------------


class SecretFiles(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name
        os.chmod(self.dir, 0o700)
        self.env = {"ARCA_SECRETS_DIR": self.dir}
        self.addCleanup(self.tmp.cleanup)

    def put(self, name, value, mode):
        path = os.path.join(self.dir, name)
        if os.path.lexists(path):
            os.unlink(path)
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(value)
        os.chmod(path, mode)
        return path

    def test_0400_and_0600_files_are_read(self):
        self.put("OIDC_CLIENT_ID", "client-abc\n", 0o400)
        self.put("OIDC_CLIENT_SECRET", "s3cret-value", 0o600)
        self.assertEqual(secret_store.read_secret("OIDC_CLIENT_ID", self.env), "client-abc")
        self.assertEqual(secret_store.read_secret("OIDC_CLIENT_SECRET", self.env), "s3cret-value")

    def test_group_or_world_readable_files_are_rejected(self):
        for mode in (0o644, 0o640, 0o604, 0o660, 0o444, 0o440):
            self.put("OIDC_CLIENT_ID", "client-abc", mode)
            with self.assertRaises(secret_store.SecretError, msg=oct(mode)):
                secret_store.read_secret("OIDC_CLIENT_ID", self.env)

    def test_symlinks_and_non_regular_files_are_rejected(self):
        target = self.put("real", "client-abc", 0o400)
        os.symlink(target, os.path.join(self.dir, "OIDC_CLIENT_ID"))
        with self.assertRaises(secret_store.SecretError):
            secret_store.read_secret("OIDC_CLIENT_ID", self.env)
        os.mkdir(os.path.join(self.dir, "OIDC_CLIENT_SECRET"), 0o700)
        with self.assertRaises(secret_store.SecretError):
            secret_store.read_secret("OIDC_CLIENT_SECRET", self.env)

    def test_environment_is_ignored_unless_explicitly_allowed(self):
        env = dict(self.env, OIDC_CLIENT_ID="from-env")
        with self.assertRaises(secret_store.SecretMissing):
            secret_store.read_secret("OIDC_CLIENT_ID", env)
        env["ARCA_ALLOW_ENV_SECRETS"] = "1"
        self.assertEqual(secret_store.read_secret("OIDC_CLIENT_ID", env), "from-env")

    def test_environment_never_overrides_a_badly_protected_file(self):
        self.put("OIDC_CLIENT_ID", "client-abc", 0o644)
        env = dict(self.env, OIDC_CLIENT_ID="from-env", ARCA_ALLOW_ENV_SECRETS="1")
        with self.assertRaises(secret_store.SecretError) as caught:
            secret_store.read_secret("OIDC_CLIENT_ID", env)
        self.assertNotIsInstance(caught.exception, secret_store.SecretMissing)

    def test_short_or_empty_secrets_and_unknown_names_are_rejected(self):
        self.put("SESSION_SECRET", "too-short", 0o400)
        self.put("INGEST_TOKEN", "", 0o400)
        for name in ("SESSION_SECRET", "INGEST_TOKEN", "../etc/passwd", "PATH"):
            with self.assertRaises(secret_store.SecretError, msg=name):
                secret_store.read_secret(name, self.env)

    def test_load_all_reports_only_names_never_values(self):
        self.put("OIDC_CLIENT_ID", "client-abc", 0o400)
        loaded, missing = secret_store.load_all(environ=self.env)
        self.assertEqual(set(loaded), {"OIDC_CLIENT_ID"})
        self.assertEqual(set(missing), {"OIDC_CLIENT_SECRET", "SESSION_SECRET", "INGEST_TOKEN"})


# --------------------------------------------------------------------------
# PII firewall
# --------------------------------------------------------------------------


class PiiFirewall(unittest.TestCase):
    def kinds(self, payload, **kwargs):
        return {finding.kind for finding in firewall.scan(payload, **kwargs)}

    def test_cpf_in_every_shape_is_caught(self):
        self.assertTrue(firewall.cpf_is_valid("52998224725"))
        self.assertFalse(firewall.cpf_is_valid("52998224724"))
        self.assertFalse(firewall.cpf_is_valid("11111111111"))
        for value in ("529.982.247-25", "cliente 52998224725 aprovado", 52998224725, {"52998224725": 1}, "111.444.777-35"):
            self.assertIn("cpf", self.kinds({"a": [value]}), repr(value))

    def test_brazilian_phones_are_caught(self):
        for value in ("+55 11 98765-4321", "(85) 3456-7890", "11 98765-4321", 11987654321, "5511987654321", "85 99999 0000"):
            self.assertIn("phone", self.kinds({"contact": value}), repr(value))

    def test_emails_are_never_tolerated_by_default(self):
        for value in ("pessoa@outside.example", "Fale com diretor@" + DOMAIN_A, "5511987654321@s.whatsapp.net"):
            self.assertTrue(self.kinds({"note": value}) & {"email", "phone"}, value)
        self.assertIn("email", self.kinds({"note": "x@" + DOMAIN_A}, allow_email_domains=[DOMAIN_A]))
        self.assertIn("email", self.kinds({"note": "x@outside.example"}, allow_email_paths=["$.note"], allow_email_domains=[DOMAIN_A]))

    def test_declared_corporate_contact_field_is_the_only_exception(self):
        payload = {"brand": {"contact": "diretoria@" + DOMAIN_A}}
        allowed = firewall.scan(payload, allow_email_paths=["$.brand.contact"], allow_email_domains=[DOMAIN_A])
        self.assertEqual(allowed, [])
        self.assertIn("email", self.kinds(payload))

    def test_business_numbers_are_not_false_positives(self):
        clean = {
            "a": "R$ 15.466,13 em 42 propostas; 2.517.298 respostas; 1.292/1.292 orçamentos",
            "b": "2026-12-11T12:07:00Z rev a1cdf7bb4f22a33374e1e57296586c379c0",
            "c": [650783.85, 2517298, 0.6176, 59350, 16.97, 1764839220, 124104],
            "d": "25/11/26 · 10–11/12 · US$ 397,11 · 50,87 h · step=78->78",
        }
        self.assertEqual(firewall.scan(clean), [])

    def test_findings_name_the_place_but_never_echo_the_value(self):
        with self.assertRaises(firewall.PIIRejected) as caught:
            firewall.assert_clean({"tabs": [{"note": "CPF 529.982.247-25"}]})
        finding = caught.exception.findings[0]
        self.assertEqual((finding.path, finding.kind), ("$.tabs[0].note", "cpf"))
        self.assertNotIn("529", repr(caught.exception.findings) + str(caught.exception))

    def test_hostile_shapes_fail_closed(self):
        deep = current = {}
        for _ in range(60):
            current["x"] = {}
            current = current["x"]
        self.assertIn("too_deep", self.kinds(deep))
        self.assertIn("unsupported_type", self.kinds({"a": {1, 2}}))

    def test_scan_stays_linear_on_hostile_four_megabyte_strings(self):
        size = 4 * 1024 * 1024
        hostile = {
            "letters": "a" * size,
            "digits": "1" * size,
            "ats": "@" * (size // 4),
            "half addresses": "a@" * (size // 2),
            "dots": "a." * (size // 2),
            "spaced digits": "12 " * (size // 3),
            "phone-like": "(11) 9" * (size // 6),
        }
        started = time.monotonic()
        for label, text in hostile.items():
            kinds = self.kinds({"x": text})
            self.assertNotIn("email", kinds, label)
        self.assertLess(time.monotonic() - started, 20.0)
        self.assertIn("email", self.kinds({"x": "a" * size + " pessoa@outside.example"}))
        self.assertIn("email", self.kinds({"x": "pessoa@outside.example " + "@" * 100000}))

    def test_sample_state_is_clean(self):
        self.assertEqual(firewall.scan(sample_state()), [])


# --------------------------------------------------------------------------
# Mock identity provider + the real server, end to end
# --------------------------------------------------------------------------


class InProcessHTTPServer:
    def __init__(self, address, handler):
        self.server_address = address
        self.handler = handler

    def open_socket(self, timeout):
        client, peer = socket.socketpair(socket.AF_UNIX)
        client.settimeout(timeout)

        def handle():
            with peer:
                self.handler(peer, self.server_address, self)

        threading.Thread(target=handle, daemon=True).start()
        return client

    def connection(self, host=None, timeout=5):
        open_socket = self.open_socket

        class Connection(http.client.HTTPConnection):
            def connect(self):
                self.sock = open_socket(self.timeout)

        return Connection(host or self.server_address[0], timeout=timeout)


class MockIdP:
    client_id = "client-abc"
    client_secret = "client-secret-xyz"

    def __init__(self):
        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                return

            def reply(self, status, payload):
                body = json.dumps(payload).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):  # noqa: N802
                if self.path == "/api/auth/.well-known/openid-configuration":
                    return self.reply(200, outer.discovery())
                if self.path == "/api/auth/jwks":
                    outer.jwks_hits += 1
                    return self.reply(200, {"keys": outer.keys})
                self.reply(404, {})

            def do_POST(self):  # noqa: N802
                form = urllib.parse.parse_qs(self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode())
                outer.token_requests.append({"authorization": self.headers.get("Authorization", ""), "form": form})
                expected = "Basic " + base64.b64encode(
                    (outer.client_id + ":" + outer.client_secret).encode()
                ).decode()
                grant = outer.codes.pop((form.get("code") or [""])[0], None)
                verifier = (form.get("code_verifier") or [""])[0]
                if (
                    self.path != "/api/auth/oauth2/token"
                    or self.headers.get("Authorization") != expected
                    or "client_secret" in form
                    or grant is None
                    or form.get("grant_type") != ["authorization_code"]
                    or form.get("redirect_uri") != [grant["redirect_uri"]]
                    or b64u(hashlib.sha256(verifier.encode()).digest()) != grant["challenge"]
                ):
                    return self.reply(400, {"error": "invalid_grant"})
                self.reply(
                    200,
                    {"access_token": "opaque-" + os.urandom(6).hex(), "token_type": "Bearer", "id_token": grant["mint"](grant)},
                )

        self.httpd = InProcessHTTPServer(("localhost", 80), Handler)
        self.issuer = "http://localhost/api/auth"
        self.published_issuer = self.issuer
        self.keys = list(JWKS)
        self.codes, self.token_requests, self.jwks_hits = {}, [], 0

    def discovery(self):
        return {
            "issuer": self.published_issuer,
            "authorization_endpoint": self.issuer + "/oauth2/authorize",
            "token_endpoint": self.issuer + "/oauth2/token",
            "jwks_uri": self.issuer + "/jwks",
            "response_types_supported": ["code"],
            "id_token_signing_alg_values_supported": ["EdDSA", "RS256"],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": ["client_secret_basic"],
        }

    def opener(self):
        httpd = self.httpd

        class Handler(urllib.request.HTTPHandler):
            def http_open(self, request):
                if request.host != httpd.server_address[0]:
                    raise AssertionError("unexpected identity provider host")
                return self.do_open(httpd.connection, request)

        return urllib.request.build_opener(
            urllib.request.ProxyHandler({}), Handler(), server.oidc._NoRedirect
        )


def request(httpd, method, path, headers=None, body=None):
    conn = httpd.connection()
    try:
        try:
            conn.request(method, path, body=body, headers=headers or {})
        except (BrokenPipeError, ConnectionResetError):
            if body is None:
                raise
            # An early response can still be readable after the body write fails.
        response = conn.getresponse()
        return response.status, response.getheaders(), response.read()
    finally:
        conn.close()


def set_cookies(headers):
    jar = {}
    for name, value in headers:
        if name.lower() == "set-cookie":
            key, _, rest = value.partition("=")
            jar[key] = (rest.split(";", 1)[0], value)
    return jar


def cookie_headers(jar):
    return {"Cookie": "; ".join(f"{name}={value}" for name, value in jar.items())}


def apply_set_cookies(jar, headers):
    for name, (value, raw) in set_cookies(headers).items():
        if "; Max-Age=0;" in raw:
            jar.pop(name, None)
        else:
            jar[name] = value


class ServerFixture:
    """The real bulletin handler and state store with an offline transport."""

    def __init__(self, idp, allowed=DOMAIN_A + "," + DOMAIN_B, secrets=None, preview=False, extra_env=None):
        self.tmp = tempfile.TemporaryDirectory()
        self.secrets_dir = os.path.join(self.tmp.name, "secrets")
        self.data_dir = os.path.join(self.tmp.name, "data")
        os.mkdir(self.secrets_dir, 0o700)
        os.mkdir(self.data_dir, 0o700)
        self.ingest_token = "ingest-" + os.urandom(18).hex()
        values = {
            "OIDC_CLIENT_ID": idp.client_id,
            "OIDC_CLIENT_SECRET": idp.client_secret,
            "SESSION_SECRET": os.urandom(32).hex(),
            "INGEST_TOKEN": self.ingest_token,
        }
        for name in secrets if secrets is not None else values:
            path = os.path.join(self.secrets_dir, name)
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(values[name])
            os.chmod(path, 0o400)
        env = {
            "ARCA_SECRETS_DIR": self.secrets_dir,
            "ALLOWED_DOMAINS": allowed,
            "OIDC_ISSUER": idp.issuer,
            "PUBLIC_BASE_URL": "http://localhost:5177",
            "OIDC_ALLOW_LOOPBACK_HTTP": "1",
        }
        env.update(extra_env or {})
        args = argparse.Namespace(host="localhost", port=5177, data_dir=self.data_dir, insecure_local_preview=preview)
        self.config = server.Config(args, env)
        with mock.patch.object(server, "ThreadingHTTPServer", InProcessHTTPServer):
            self.httpd = server.build_server(self.config)
        self.idp = idp

    def close(self):
        self.tmp.cleanup()

    def prepare_login(self, mint_token, jar=None):
        status, headers, _ = request(self.httpd, "GET", "/auth/login", cookie_headers(jar or {}))
        assert status == 302, status
        location = dict((k.lower(), v) for k, v in headers)["location"]
        query = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(location).query))
        code = "code-" + os.urandom(8).hex()
        self.idp.codes[code] = {
            "challenge": query["code_challenge"],
            "redirect_uri": query["redirect_uri"],
            "nonce": query["nonce"],
            "mint": mint_token,
        }
        return code, headers, dict(query, _location=location)

    def complete_login(self, code, state, jar=None):
        callback = "/auth/callback?" + urllib.parse.urlencode({"code": code, "state": state})
        return request(self.httpd, "GET", callback, cookie_headers(jar or {}))

    def login(self, mint_token):
        """Run the full code flow. Returns (status, headers, body, authorize_query)."""
        code, headers, query = self.prepare_login(mint_token)
        jar = {}
        apply_set_cookies(jar, headers)
        status, headers, body = self.complete_login(code, query["state"], jar)
        return status, headers, body, query

    def session(self, domain=DOMAIN_A):
        idp = self.idp
        status, headers, _, _ = self.login(
            lambda grant: mint(base_claims(idp.issuer, idp.client_id, grant["nonce"], domain=domain))
        )
        assert status == 302, status
        return "%s=%s" % (server.SESSION_COOKIE, set_cookies(headers)[server.SESSION_COOKIE][0])

    def sync(self, payload, token=None, raw=None):
        body = raw if raw is not None else json.dumps(payload).encode()
        headers = {"Content-Type": "application/json"}
        if token is not False:
            headers["Authorization"] = "Bearer " + (token or self.ingest_token)
        status, _, reply = request(self.httpd, "POST", "/api/sync", headers, body)
        return status, json.loads(reply or b"{}")


def sample_state():
    return {
        "schema": "bulletin.v1",
        "brand": {"title": "Operations bulletin", "as_of": "Initial update"},
        "tabs": [{
            "id": "overview",
            "label": "Overview",
            "sections": [{"id": "status", "type": "note", "text": "Service is available."}],
        }],
        "provenance": {"source": "Synthetic fixture"},
    }


class EndToEnd(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.idp = MockIdP()
        cls.enterClassContext(mock.patch.object(server.oidc, "_OPENER", cls.idp.opener()))
        cls.app = ServerFixture(cls.idp)
        cls.addClassCleanup(cls.app.close)

    def claims(self, grant, **changes):
        claims = base_claims(self.idp.issuer, self.idp.client_id, grant["nonce"])
        for key, value in changes.items():
            key = NS + key if key in (
                "sign_in_method", "verified_domain", "linked_verified_domain", "linked_domain_verified_at"
            ) else key
            if value is None and key != "email":
                claims.pop(key, None)
            else:
                claims[key] = value
        return claims

    def mint_google(self, grant):
        return mint(self.claims(grant))

    def mint_passkey(self, grant, **changes):
        return mint(self.claims(grant, **{
            "sign_in_method": "passkey",
            "verified_domain": None,
            "amr": ["webauthn"],
            "linked_verified_domain": " " + DOMAIN_A.upper() + " ",
            "linked_domain_verified_at": time.time() - 5,
            **changes,
        }))

    def assert_refused(self, expected_status, mint_token):
        status, headers, body, _ = self.app.login(mint_token)
        self.assertEqual(status, expected_status)
        cookies = set_cookies(headers)
        self.assertEqual(cookies.get(server.SESSION_COOKIE, ("", ""))[0], "", "a session cookie was set")
        self.assertNotIn(b"Pessoa Teste", body)
        return body.decode("utf-8")

    # ---- unauthenticated surface ----------------------------------------

    def test_healthz_and_readyz_are_open_and_leak_nothing(self):
        status, headers, body = request(self.app.httpd, "GET", "/healthz")
        self.assertEqual((status, json.loads(body)), (200, {"ok": True}))
        status, _, body = request(self.app.httpd, "GET", "/readyz")
        self.assertEqual(status, 200)
        self.assertEqual(set(json.loads(body)), {"ok", "has_state"})
        for word in (b"SECRET", b"TOKEN", b"CLIENT", self.app.ingest_token.encode()):
            self.assertNotIn(word, body)

    def test_every_protected_route_fails_closed_without_a_session(self):
        status, headers, body = request(self.app.httpd, "GET", "/")
        self.assertEqual((status, dict(headers).get("Location")), (302, "/auth/login"))
        self.assertNotIn(b"<main", body)
        for method, path in (
            ("GET", "/api/snapshot"),
            ("GET", "/events"),
            ("GET", "/data/state.json"),
            ("GET", "/app/server.py"),
            ("GET", "/anything-else"),
            ("POST", "/api/snapshot"),
            ("PUT", "/api/snapshot"),
            ("DELETE", "/api/sync"),
        ):
            status, _, body = request(self.app.httpd, method, path)
            self.assertEqual(status, 401, "%s %s" % (method, path))
            self.assertNotIn(b"schema", body)

    def test_browser_icons_are_empty_and_unauthenticated(self):
        for path in (
            "/favicon.ico", "/apple-touch-icon.png", "/apple-touch-icon-precomposed.png",
            "/apple-touch-icon-120x120.png", "/apple-touch-icon-152x152.png",
            "/apple-touch-icon-180x180.png", "/apple-touch-icon-144x144-precomposed.png?cache=1",
        ):
            for method in ("GET", "HEAD"):
                with self.subTest(method=method, path=path):
                    status, pairs, body = request(self.app.httpd, method, path)
                    headers = dict(pairs)
                    self.assertEqual((status, body), (204, b""))
                    self.assertNotIn("Content-Length", headers)
                    self.assertNotIn("Location", headers)
                    self.assertNotIn("Set-Cookie", headers)
                    self.assertEqual(headers.get("Cache-Control"), "no-store")
                    self.assertEqual(headers.get("X-Frame-Options"), "DENY")
                    self.assertEqual(headers.get("X-Content-Type-Options"), "nosniff")
                    self.assertEqual(headers.get("Referrer-Policy"), "no-referrer")
                    self.assertIn("Content-Security-Policy", headers)
        for path in ("/apple-touch-icon-custom.png", "/assets/favicon.ico", "/favicon.ico/extra"):
            self.assertEqual(request(self.app.httpd, "GET", path)[0], 401)

    def test_prefetch_and_prerender_do_not_write_cookies(self):
        for method in ("GET", "HEAD"):
            for path in ("/", "/auth/login", "/favicon.ico", "/apple-touch-icon.png"):
                for purpose in ({"Sec-Purpose": "prefetch"}, {"Purpose": "prefetch"},
                                {"Sec-Purpose": "PREFETCH;Prerender"}, {"Purpose": "prerender"}):
                    with self.subTest(method=method, path=path, purpose=purpose):
                        status, headers, body = request(self.app.httpd, method, path, purpose)
                        self.assertEqual((status, body), (204, b""))
                        self.assertEqual(set_cookies(headers), {})
                        headers = dict(headers)
                        self.assertEqual(headers["Cache-Control"], "no-store")
                        self.assertIn("Content-Security-Policy", headers)
                        self.assertEqual(headers["X-Frame-Options"], "DENY")
        status, headers, _ = request(self.app.httpd, "GET", "/auth/login", {"Purpose": "not-prefetch"})
        self.assertEqual(status, 302)
        self.assertEqual(len(set_cookies(headers)), 1)

    def test_robots_disallows_crawling(self):
        for method, expected_body in (("GET", b"User-agent: *\nDisallow: /\n"), ("HEAD", b"")):
            with self.subTest(method=method):
                status, headers, body = request(self.app.httpd, method, "/robots.txt")
                self.assertEqual((status, body), (200, expected_body))
                self.assertEqual(set_cookies(headers), {})
                self.assertEqual(dict(headers)["Content-Type"], "text/plain; charset=utf-8")

    def test_security_headers_are_on_every_response(self):
        cookie = {"Cookie": self.app.session()}
        status, _, html = request(self.app.httpd, "GET", "/", cookie)
        self.assertEqual(status, 200)
        with open(os.path.join(APP, "ui", "index.html"), "rb") as handle:
            self.assertEqual(html, handle.read())
        self.assertEqual(html.count(b"<script>"), 1)
        start = html.index(b"<script>") + len(b"<script>")
        script = html[start:html.index(b"</script>", start)]
        digest = base64.b64encode(hashlib.sha256(script).digest()).decode("ascii")
        csp = (
            f"default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-{digest}'; "
            "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
        )
        for path in ("/", "/healthz", "/api/snapshot", "/auth/logged-out", "/nope"):
            headers = dict(request(self.app.httpd, "GET", path, cookie if path == "/" else None)[1])
            self.assertEqual(headers.get("Content-Security-Policy"), csp, path)
            self.assertEqual(headers.get("X-Frame-Options"), "DENY")
            self.assertEqual(headers.get("X-Content-Type-Options"), "nosniff")
            self.assertEqual(headers.get("Referrer-Policy"), "no-referrer")

    def test_forged_tampered_and_expired_session_cookies_are_refused(self):
        signer = self.app.config.signer
        good = signer.sign("session", {"sub": "u", "name": "n", "domain": DOMAIN_A, "exp": time.time() + 600})
        cases = {
            "valid control": (good, 200),
            "garbage": ("not-a-session", 401),
            "truncated": (good[:-4], 401),
            "expired": (signer.sign("session", {"sub": "u", "name": "n", "domain": DOMAIN_A, "exp": time.time() - 5}), 401),
            "login ticket replayed as session": (signer.sign("login", {"sub": "u", "domain": DOMAIN_A, "exp": time.time() + 600}), 401),
            "domain outside the allow list": (signer.sign("session", {"sub": "u", "name": "n", "domain": "outside.example", "exp": time.time() + 600}), 401),
            "signed with another secret": (server.Signer("x" * 48).sign("session", {"sub": "u", "domain": DOMAIN_A, "exp": time.time() + 600}), 401),
        }
        for label, (cookie, expected) in cases.items():
            status, _, _ = request(self.app.httpd, "GET", "/api/snapshot", {"Cookie": "%s=%s" % (server.SESSION_COOKIE, cookie)})
            self.assertEqual(status, expected, label)

    # ---- login ----------------------------------------------------------

    def test_valid_login_for_each_allowed_domain_sets_a_hardened_session(self):
        for domain in (DOMAIN_A, DOMAIN_B):
            before = len(self.idp.token_requests)
            status, headers, _, query = self.app.login(
                lambda grant, d=domain: mint(self.claims(grant, verified_domain=d))
            )
            self.assertEqual((status, dict(headers).get("Location")), (302, "/"))
            value, raw = set_cookies(headers)[server.SESSION_COOKIE]
            self.assertTrue(server.SESSION_COOKIE.startswith("__Host-"))
            for attribute in ("HttpOnly", "Secure", "SameSite=Lax", "Path=/", "Max-Age=28800"):
                self.assertIn(attribute, raw)
            self.assertNotIn("Domain=", raw)
            cookie = {"Cookie": "%s=%s" % (server.SESSION_COOKIE, value)}
            status, _, body = request(self.app.httpd, "GET", "/", cookie)
            self.assertEqual(status, 200)
            self.assertIn(b"<main", body)
            status, _, body = request(self.app.httpd, "GET", "/api/snapshot", cookie)
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(body)["viewer"], {"name": "Pessoa Teste", "domain": domain})
            # authorization request: code flow, PKCE S256, scopes without e-mail
            self.assertTrue(query["_location"].startswith(self.idp.issuer + "/oauth2/authorize?"))
            self.assertEqual(query["response_type"], "code")
            self.assertEqual(query["scope"], "openid profile")
            self.assertEqual(query["code_challenge_method"], "S256")
            self.assertEqual(query["client_id"], self.idp.client_id)
            self.assertEqual(query["redirect_uri"], self.app.config.public_base_url + "/auth/callback")
            # token request: client_secret_basic, verifier matches the challenge
            sent = self.idp.token_requests[before]
            self.assertTrue(sent["authorization"].startswith("Basic "))
            self.assertNotIn("client_secret", sent["form"])
            verifier = sent["form"]["code_verifier"][0]
            self.assertGreaterEqual(len(verifier), 43)
            self.assertEqual(b64u(hashlib.sha256(verifier.encode()).digest()), query["code_challenge"])

    def test_login_only_forwards_the_first_prompt_when_it_is_login(self):
        for suffix, expected in (
            ("", None), ("?prompt=login", ["login"]), ("?prompt=evil", None),
            ("?prompt=Login", None), ("?prompt=none&prompt=login", None), ("?prompt=&prompt=login", None),
        ):
            with self.subTest(suffix=suffix):
                status, headers, _ = request(self.app.httpd, "GET", "/auth/login" + suffix)
                self.assertEqual(status, 302)
                query = urllib.parse.parse_qs(urllib.parse.urlsplit(dict(headers)["Location"]).query)
                self.assertEqual(query.get("prompt"), expected)
        client = self.app.config.oidc_client
        url = client.authorization_url("state", "nonce", "verifier", prompt="none&scope=email")
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
        self.assertNotIn("prompt", query)
        self.assertEqual(query["scope"], ["openid profile"])

    def assert_ticket_deleted(self, headers, name):
        cookies = set_cookies(headers)
        cookies.pop(server.SESSION_COOKIE, None)
        self.assertEqual(cookies, {
            name: ("", f"{name}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax"),
        })

    def test_logins_from_the_same_cookie_snapshot_complete_independently(self):
        jar = {}
        first_code, first_headers, first = self.app.prepare_login(self.mint_google, jar)
        second_code, second_headers, second = self.app.prepare_login(self.mint_google, jar)
        for headers in (first_headers, second_headers):
            apply_set_cookies(jar, headers)
        self.assertEqual(len(jar), 2)

        for code, headers, query in ((first_code, first_headers, first), (second_code, second_headers, second)):
            with self.subTest(state=query["state"]):
                name = server.LOGIN_COOKIE + "_" + query["state"][:12]
                value, raw = set_cookies(headers)[name]
                self.assertRegex(name, r"^__Host-boletim_login_[A-Za-z0-9_-]{12}$")
                self.assertTrue(value)
                self.assertNotIn("Domain=", raw)
                for attribute in ("Path=/", "HttpOnly", "Secure", "SameSite=Lax", "Max-Age=600"):
                    self.assertIn(attribute, raw)
                status, callback_headers, _ = self.app.complete_login(code, query["state"], jar)
                self.assertEqual((status, dict(callback_headers).get("Location")), (302, "/"))
                self.assert_ticket_deleted(callback_headers, name)
                apply_set_cookies(jar, callback_headers)

        before = len(self.idp.token_requests)
        self.assertEqual(self.app.complete_login(first_code, first["state"], jar)[0], 401)
        self.assertEqual(len(self.idp.token_requests), before)

    def test_new_login_survives_a_pending_callback(self):
        first_code, headers, first = self.app.prepare_login(self.mint_google)
        jar = {}
        apply_set_cookies(jar, headers)
        first_name = next(iter(jar))
        client = self.app.config.oidc_client
        exchange = client.exchange_code
        entered, release = threading.Event(), threading.Event()

        def pause_exchange(code, verifier):
            entered.set()
            if not release.wait(5):
                raise AssertionError("test did not release token exchange")
            return exchange(code, verifier)

        with mock.patch.object(client, "exchange_code", side_effect=pause_exchange), \
                concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
            pending = executor.submit(self.app.complete_login, first_code, first["state"], jar.copy())
            try:
                self.assertTrue(entered.wait(5), "callback did not reach token exchange")
                second_code, headers, second = self.app.prepare_login(self.mint_google, jar)
                apply_set_cookies(jar, headers)
            finally:
                release.set()
            status, headers, _ = pending.result(timeout=5)
        self.assertEqual((status, dict(headers).get("Location")), (302, "/"))
        apply_set_cookies(jar, headers)
        status, second_headers, _ = self.app.complete_login(second_code, second["state"], jar)
        self.assertEqual((status, dict(second_headers).get("Location")), (302, "/"))
        self.assert_ticket_deleted(headers, first_name)

    def test_seventh_login_evicts_only_the_oldest_ticket(self):
        jar = {}
        logins = []
        for _ in range(7):
            code, headers, query = self.app.prepare_login(self.mint_google, jar)
            apply_set_cookies(jar, headers)
            logins.append((code, query["state"]))
        self.assertEqual(len(jar), 6)
        self.assertLess(len(cookie_headers(jar)["Cookie"]), 1500)
        code, state = logins.pop(0)
        oldest = server.LOGIN_COOKIE + "_" + state[:12]
        newest = server.LOGIN_COOKIE + "_" + logins[-1][1][:12]
        cookies = set_cookies(headers)
        self.assertEqual(set(cookies), {oldest, newest})
        self.assertIn("Max-Age=0", cookies[oldest][1])
        status, headers, _ = self.app.complete_login(code, state, jar)
        self.assertEqual(status, 401)
        self.assertEqual(set_cookies(headers), {})
        for code, state in logins:
            status, headers, _ = self.app.complete_login(code, state, jar)
            self.assertEqual((status, dict(headers).get("Location")), (302, "/"))
            apply_set_cookies(jar, headers)
        self.assertEqual(set(jar), {server.SESSION_COOKIE})

    def test_login_prunes_invalid_and_expired_cookies_from_its_snapshot(self):
        old_code, _, old = self.app.prepare_login(self.mint_google)
        fresh_code, fresh_headers, fresh = self.app.prepare_login(self.mint_google)
        stale = {"state": old["state"], "nonce": old["nonce"], "exp": time.time() - 1}
        stale_name = server.LOGIN_COOKIE + "_" + old["state"][:12]
        bad_name = server.LOGIN_COOKIE + "_AAAAAAAAAAAA"
        jar = {stale_name: self.app.config.signer.sign("login", stale), bad_name: "malformed-cookie"}
        apply_set_cookies(jar, fresh_headers)
        self.assertEqual(self.app.complete_login(old_code, old["state"], jar)[0], 401)

        code, headers, query = self.app.prepare_login(self.mint_google, jar)
        self.assertEqual({name for name, (value, _) in set_cookies(headers).items() if not value},
                         {stale_name, bad_name})
        apply_set_cookies(jar, headers)
        self.assertEqual(len(jar), 2)
        self.assertEqual(self.app.complete_login(fresh_code, fresh["state"], jar)[0], 302)
        self.assertEqual(self.app.complete_login(code, query["state"], jar)[0], 302)

    def test_legacy_flat_cookie_can_complete_alongside_a_new_login(self):
        code, _, query = self.app.prepare_login(self.mint_google)
        legacy = {"state": query["state"], "nonce": query["nonce"], "exp": time.time() + 600}
        jar = {server.LOGIN_COOKIE: self.app.config.signer.sign("login", legacy)}
        new_code, headers, new = self.app.prepare_login(self.mint_google, jar)
        apply_set_cookies(jar, headers)
        status, headers, _ = self.app.complete_login(code, query["state"], jar)
        self.assertEqual((status, dict(headers).get("Location")), (302, "/"))
        self.assert_ticket_deleted(headers, server.LOGIN_COOKIE)
        apply_set_cookies(jar, headers)
        self.assertEqual(self.app.complete_login(new_code, new["state"], jar)[0], 302)

    def test_matched_denials_preserve_the_other_tab_and_clear_the_session(self):
        for expected, denied_token in (
            (401, lambda grant: mint(self.claims(grant), tamper="signature")),
            (403, lambda grant: mint(self.claims(grant, sign_in_method="password"))),
        ):
            with self.subTest(status=expected):
                first_code, headers, first = self.app.prepare_login(denied_token)
                jar = {}
                apply_set_cookies(jar, headers)
                first_name = next(iter(jar))
                second_code, headers, second = self.app.prepare_login(self.mint_google, jar)
                apply_set_cookies(jar, headers)
                jar[server.SESSION_COOKIE] = self.app.session().split("=", 1)[1]
                status, headers, _ = self.app.complete_login(first_code, first["state"], jar)
                self.assertEqual(status, expected)
                cookies = set_cookies(headers)
                self.assertEqual(cookies[server.SESSION_COOKIE][0], "")
                self.assertIn("Max-Age=0", cookies[server.SESSION_COOKIE][1])
                self.assert_ticket_deleted(headers, first_name)
                apply_set_cookies(jar, headers)
                before = len(self.idp.token_requests)
                self.assertEqual(self.app.complete_login(first_code, first["state"], jar)[0], 401)
                self.assertEqual(len(self.idp.token_requests), before)
                self.assertEqual(self.app.complete_login(second_code, second["state"], jar)[0], 302)

    def test_tampered_token_signature_is_refused(self):
        self.assert_refused(401, lambda g: mint(self.claims(g), tamper="signature"))
        self.assert_refused(401, lambda g: mint(self.claims(g, verified_domain="outside.example"), tamper="payload"))
        self.assert_refused(401, lambda g: mint(self.claims(g), seed=OTHER_SEED))

    def test_rs256_hs256_and_unsigned_tokens_are_refused(self):
        self.assert_refused(401, lambda g: mint(self.claims(g), alg="RS256", kid="wif-test-1"))
        self.assert_refused(401, lambda g: mint(self.claims(g), alg="HS256"))
        self.assert_refused(401, lambda g: mint(self.claims(g), alg="none"))

    def test_wrong_issuer_audience_nonce_or_expiry_is_refused(self):
        self.assert_refused(401, lambda g: mint(self.claims(g, iss="https://id.automagik.si/api/auth")))
        self.assert_refused(401, lambda g: mint(self.claims(g, aud="someone-else")))
        self.assert_refused(401, lambda g: mint(self.claims(g, nonce="replayed-nonce")))
        self.assert_refused(401, lambda g: mint(self.claims(g, exp=int(time.time()) - 3600)))

    def test_missing_sign_in_method_is_forbidden(self):
        page = self.assert_refused(403, lambda g: mint(self.claims(g, sign_in_method=None)))
        self.assertIn("Acesso negado", page)
        self.assertIn('<a href="/auth/login">Tentar de novo</a>', page)
        self.assertIn('<a href="/auth/login?prompt=login">Entrar com Google Workspace</a>', page)

    def test_non_google_sign_in_methods_are_forbidden(self):
        for method in ("password", "magic_link"):
            self.assert_refused(403, lambda g, m=method: mint(self.claims(g, sign_in_method=m)))

    def test_missing_verified_domain_is_forbidden_even_with_an_allowed_email(self):
        self.assert_refused(
            403,
            lambda g: mint(self.claims(g, verified_domain=None, email="pessoa@" + DOMAIN_A, email_verified=True)),
        )

    def test_verified_domain_outside_the_allow_list_is_forbidden(self):
        for domain in ("outside.example", "evil-" + DOMAIN_A):
            self.assert_refused(403, lambda g, d=domain: mint(self.claims(g, verified_domain=d)))

    def test_unverified_or_mismatched_email_claim_is_forbidden(self):
        self.assert_refused(403, lambda g: mint(self.claims(g, email="pessoa@" + DOMAIN_A, email_verified=False)))
        self.assert_refused(403, lambda g: mint(self.claims(g, email="pessoa@outside.example", email_verified=True)))

    def test_passkey_with_a_fresh_linked_domain_creates_a_session(self):
        status, headers, _, _ = self.app.login(self.mint_passkey)
        self.assertEqual((status, dict(headers).get("Location")), (302, "/"))
        session = set_cookies(headers)[server.SESSION_COOKIE][0]
        status, _, body = request(self.app.httpd, "GET", "/api/snapshot", {
            "Cookie": "%s=%s" % (server.SESSION_COOKIE, session),
        })
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["viewer"]["domain"], DOMAIN_A)

    def test_required_passkey_uses_linked_domain_evidence(self):
        app = ServerFixture(self.idp, extra_env={"OIDC_REQUIRED_SIGN_IN_METHOD": "passkey"})
        self.addCleanup(app.close)
        with self.subTest(evidence="fresh linked domain"):
            status, headers, _, _ = app.login(self.mint_passkey)
            self.assertEqual((status, dict(headers).get("Location")), (302, "/"))
            self.assertTrue(set_cookies(headers)[server.SESSION_COOKIE][0])
        for mint_token, reason in (
            (self.mint_google, "sign-in method is missing or not accepted"),
            (lambda g: self.mint_passkey(g, verified_domain=DOMAIN_A, amr=None),
             "passkey amr missing webauthn"),
            (lambda g: self.mint_passkey(g, verified_domain=DOMAIN_A, linked_domain_verified_at=time.time() - 604801),
             "linked domain verification has expired"),
        ):
            with self.subTest(reason=reason), contextlib.redirect_stderr(io.StringIO()) as stderr:
                status, headers, _, _ = app.login(mint_token)
                self.assertEqual(status, 403)
                self.assertEqual(set_cookies(headers)[server.SESSION_COOKIE][0], "")
                self.assertIn(reason, stderr.getvalue())

    def test_required_passkey_is_disabled_by_a_zero_linked_domain_max_age(self):
        app = ServerFixture(self.idp, extra_env={
            "OIDC_REQUIRED_SIGN_IN_METHOD": "passkey",
            "OIDC_LINKED_DOMAIN_MAX_AGE_SECONDS": "0",
        })
        self.addCleanup(app.close)
        with contextlib.redirect_stderr(io.StringIO()) as stderr:
            status, headers, _, _ = app.login(lambda g: self.mint_passkey(g, verified_domain=DOMAIN_A))
        self.assertEqual(status, 403)
        self.assertEqual(set_cookies(headers)[server.SESSION_COOKIE][0], "")
        self.assertIn("sign-in method is missing or not accepted", stderr.getvalue())

    def test_passkey_denies_missing_or_invalid_evidence(self):
        for label, changes, reason in (
            ("missing amr", {"amr": None}, "passkey amr missing webauthn"),
            ("string amr", {"amr": "webauthn"}, "passkey amr missing webauthn"),
            ("empty amr", {"amr": []}, "passkey amr missing webauthn"),
            ("password amr", {"amr": ["pwd"]}, "passkey amr missing webauthn"),
            ("case mismatch", {"amr": ["WebAuthn"]}, "passkey amr missing webauthn"),
            ("live domain only", {"linked_verified_domain": None, "verified_domain": DOMAIN_A},
             "linked verified domain is missing"),
            ("blank domain", {"linked_verified_domain": " "}, "linked verified domain is missing"),
            ("non-string domain", {"linked_verified_domain": [DOMAIN_A]}, "linked verified domain is missing"),
            ("unlisted domain", {"linked_verified_domain": "outside.example"}, "linked verified domain is not allowed"),
            ("unverified email", {"email_verified": False}, "e-mail is not verified"),
            ("null email", {"email": None}, "malformed e-mail claim"),
            ("different email domain", {"email": "viewer@" + DOMAIN_B, "email_verified": True},
             "e-mail domain differs from the verified domain"),
        ):
            with self.subTest(label=label):
                stderr = io.StringIO()
                with contextlib.redirect_stderr(stderr):
                    self.assert_refused(403, lambda g: self.mint_passkey(g, **changes))
                self.assertIn(reason, stderr.getvalue())

    def test_passkey_denies_invalid_and_stale_timestamps(self):
        now = time.time()
        for label, timestamp in (
            ("missing", None), ("boolean", True), ("NaN", float("nan")), ("infinite", float("inf")),
            ("zero", 0), ("negative", -1), ("numeric string", str(now)), ("huge integer", 10 ** 400),
            ("future", now + 120), ("stale", now - 604801),
        ):
            with self.subTest(label=label):
                self.assert_refused(403, lambda g: self.mint_passkey(g, linked_domain_verified_at=timestamp))

    def test_unused_state_reports_distinct_reasons_without_logging_cookie_or_code(self):
        code, headers, query = self.app.prepare_login(self.mint_google)
        active = {}
        apply_set_cookies(active, headers)
        signer = self.app.config.signer
        expired = {"state": query["state"], "nonce": query["nonce"], "exp": time.time() - 1}
        name, signed = next(iter(active.items()))
        body, mac = signed.split(".")
        different = "B" if mac[0] == "A" else "A"
        invalid_mac = body + "." + different + mac[1:]
        bad_tag = "B" if name.endswith("A") else "A"
        invalid = {name[:-1] + bad_tag: signed}
        for reason, jar in (
            ("login ticket cookie is missing", {server.SESSION_COOKIE: "existing-session"}),
            ("login ticket cookie is invalid", {name: "malformed-cookie"}),
            ("login ticket cookie is invalid", {name: invalid_mac}),
            ("login ticket cookie is invalid", {name: signed + "!!!!"}),
            ("login ticket cookie is invalid", {name: signer.sign("login", {"exp": False})}),
            ("login ticket cookie is invalid", invalid),
            ("login ticket is expired", {**invalid, name: signer.sign("login", expired)}),
            ("login state did not match any active ticket", active),
        ):
            with self.subTest(reason=reason):
                stderr = io.StringIO()
                with contextlib.redirect_stderr(stderr):
                    status, headers, body = self.app.complete_login(code, "other-state", jar)
                self.assertEqual(status, 401)
                self.assertEqual(set_cookies(headers), {})
                self.assertEqual(stderr.getvalue().strip(), "auth refused (401): " + reason)
                self.assertIn(b'<a href="/auth/login">Tentar de novo</a>', body)
                self.assertIn(b'<a href="/auth/login?prompt=login">Entrar com Google Workspace</a>', body)
        self.assertEqual(self.app.complete_login(code, query["state"], active)[0], 302)

    def test_consumed_provider_code_is_refused_even_with_the_original_cookie(self):
        code, headers, query = self.app.prepare_login(self.mint_google)
        jar = {}
        apply_set_cookies(jar, headers)
        self.assertEqual(self.app.complete_login(code, query["state"], jar)[0], 302)
        status, headers, _ = self.app.complete_login(code, query["state"], jar)
        self.assertEqual(status, 401)
        self.assertEqual(set_cookies(headers).get(server.SESSION_COOKIE, ("", ""))[0], "")

    def test_logout_clears_the_session(self):
        _, login_headers, query = self.app.prepare_login(self.mint_google)
        jar = dict([self.app.session().split("=", 1)])
        apply_set_cookies(jar, login_headers)
        jar[server.LOGIN_COOKIE] = "legacy-ticket"
        cookie = cookie_headers(jar)
        status, headers, _ = request(
            self.app.httpd, "POST", "/auth/logout",
            {**cookie, "Content-Length": "0", "Origin": self.app.config.public_base_url},
        )
        self.assertEqual((status, dict(headers).get("Location")), (303, "/auth/logged-out"))
        self.assertEqual(set_cookies(headers)[server.SESSION_COOKIE][0], "")
        self.assertEqual(set_cookies(headers)[server.LOGIN_COOKIE][0], "")
        self.assertEqual(set_cookies(headers)[server.LOGIN_COOKIE + "_" + query["state"][:12]][0], "")
        status, _, _ = request(
            self.app.httpd, "POST", "/auth/logout", {**cookie, "Content-Length": "0", "Origin": "https://evil.example"}
        )
        self.assertEqual(status, 403)

    # ---- ingest and live stream ----------------------------------------

    def test_sync_requires_the_exact_bearer_token(self):
        payload = sample_state()
        for token in (False, "wrong-token", self.app.ingest_token[:-1], self.app.ingest_token + "x"):
            status, reply = self.app.sync(payload, token=token)
            self.assertEqual(status, 401, repr(token))
            self.assertEqual(reply, {"ok": False, "error": "unauthorized"})
        cookie = self.app.session()  # a logged-in viewer is not an ingester
        status, _, _ = request(self.app.httpd, "POST", "/api/sync", {"Cookie": cookie}, json.dumps(payload).encode())
        self.assertEqual(status, 401)

    def test_sync_rejects_injected_cpf_phone_and_email_and_keeps_the_old_state(self):
        self.assertEqual(self.app.sync(sample_state())[0], 200)
        before = self.app.httpd.hub.revision
        injections = {
            "cpf": "Cliente 529.982.247-25 aprovado",
            "phone": "Ligar para (11) 98765-4321",
            "email": "Enviar para pessoa@outside.example",
        }
        for kind, text in injections.items():
            payload = sample_state()
            payload["tabs"][0]["sections"][0]["text"] = text
            status, reply = self.app.sync(payload)
            self.assertEqual(status, 422, kind)
            self.assertEqual(reply["error"], "pii_firewall")
            self.assertEqual(reply["findings"], [{"path": "$.tabs[0].sections[0].text", "kind": kind}])
            self.assertNotIn(text[-9:], json.dumps(reply))
        payload = sample_state()
        payload["provenance"]["raw_cpf"] = 52998224725
        self.assertEqual(self.app.sync(payload)[0], 422)
        self.assertEqual(self.app.httpd.hub.revision, before)
        with open(os.path.join(self.app.data_dir, "state.json"), "rb") as handle:
            self.assertNotIn(b"529.982", handle.read())

    def test_sync_redacts_pii_keys_in_child_findings(self):
        email = "user@example.com"
        status, reply = self.app.sync({"schema": "bulletin.v1", email: "11 98765-4321"})
        self.assertEqual(status, 422)
        self.assertEqual(reply["findings"], [
            {"path": "$.<key>", "kind": "email"},
            {"path": "$.<key>", "kind": "phone"},
        ])
        self.assertNotIn(email, json.dumps(reply["findings"]))

    def test_allow_listed_email_survives_server_restart(self):
        app = ServerFixture(self.idp, extra_env={"PII_EMAIL_ALLOW_PATHS": "$.contact"})
        self.addCleanup(app.close)
        payload = {"schema": "bulletin.v1", "contact": "team@" + DOMAIN_A}
        status, reply = app.sync(payload)
        self.assertEqual(status, 200)
        with mock.patch.object(server, "ThreadingHTTPServer", InProcessHTTPServer):
            restarted = server.build_server(app.config)
        self.assertEqual(restarted.hub.state, payload)
        self.assertEqual(restarted.hub.revision, reply["revision"])

    def test_non_finite_numbers_are_rejected_on_ingest_and_reload(self):
        with tempfile.TemporaryDirectory() as data_dir:
            hub = server.StateHub(data_dir)
            for token in (b"NaN", b"Infinity", b"-Infinity", b"1e999", b"-1e999"):
                with self.subTest(token=token):
                    raw = b'{"schema":"bulletin.v1","value":' + token + b"}"
                    before = self.app.httpd.hub.revision
                    self.assertEqual(self.app.sync(None, raw=raw), (400, {"ok": False, "error": "invalid_json"}))
                    self.assertEqual(self.app.httpd.hub.revision, before)
                    with open(hub.path, "wb") as handle:
                        handle.write(raw)
                    self.assertIsNone(server.StateHub(data_dir).state)

    def test_sync_rejects_oversized_malformed_and_shapeless_bodies(self):
        # Declare a body one byte over the 4 MiB cap: the server must answer 413
        # from the headers alone, without reading the body.
        with self.app.httpd.open_socket(timeout=5) as sock:
            sock.sendall(
                (
                    "POST /api/sync HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer %s\r\n"
                    "Content-Type: application/json\r\nContent-Length: %d\r\n\r\n"
                    % (self.app.ingest_token, 4 * 1024 * 1024 + 1)
                ).encode("ascii")
            )
            answer = b""
            while b"payload_too_large" not in answer:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                answer += chunk
        self.assertTrue(answer.startswith(b"HTTP/1.1 413 "), answer[:60])
        self.assertIn(b'"error":"payload_too_large"', answer.replace(b" ", b""))
        exact = b'{"schema":"x","pad":"' + b"a" * (4 * 1024 * 1024 - 23) + b'"}'
        self.assertEqual(len(exact), 4 * 1024 * 1024)
        self.assertEqual(self.app.sync(None, raw=exact)[0], 200)  # exactly at the cap is accepted
        self.assertEqual(self.app.sync(sample_state())[0], 200)
        self.assertEqual(self.app.sync(None, raw=b"{not json")[0], 400)
        self.assertEqual(self.app.sync(None, raw=b"[1,2,3]")[0], 422)
        self.assertEqual(self.app.sync({"no": "schema"})[0], 422)

    def test_clean_state_is_stored_atomically_and_reaches_sse_within_two_seconds(self):
        cookie = self.app.session(DOMAIN_B)
        payload = sample_state()
        status, reply = self.app.sync(payload)
        self.assertEqual(status, 200)
        self.assertRegex(reply["revision"], r"^[0-9a-f]{64}$")
        state_path = os.path.join(self.app.data_dir, "state.json")
        self.assertEqual(stat.S_IMODE(os.stat(state_path).st_mode), 0o600)
        with open(state_path, "r", encoding="utf-8") as handle:
            self.assertEqual(json.load(handle), payload)
        self.assertEqual([n for n in os.listdir(self.app.data_dir) if n != "state.json"], [])

        conn = self.app.httpd.connection()
        self.addCleanup(conn.close)
        conn.request("GET", "/events", headers={"Cookie": cookie, "Accept": "text/event-stream"})
        response = conn.getresponse()
        self.addCleanup(response.close)
        self.assertEqual(response.status, 200)
        self.assertTrue(response.getheader("Content-Type").startswith("text/event-stream"))
        self.assertEqual(response.getheader("Cache-Control"), "no-cache")
        self.assertEqual(response.getheader("X-Accel-Buffering"), "no")

        def next_snapshot():
            event, data = None, None
            while True:
                raw_line = response.fp.readline()
                self.assertTrue(raw_line, "SSE stream ended before the next update")
                line = raw_line.decode("utf-8").rstrip("\n")
                if line.startswith("event:"):
                    event = line[6:].strip()
                elif line.startswith("data:"):
                    data = line[5:].strip()
                elif line == "" and event == "snapshot" and data:
                    return json.loads(data)
                elif line == "":
                    event, data = None, None

        first = next_snapshot()
        self.assertEqual(first["revision"], reply["revision"])
        self.assertEqual(first["state"]["schema"], payload["schema"])

        payload["brand"]["as_of"] = "atualizado no teste"
        received = {}
        reader = threading.Thread(target=lambda: received.update(next_snapshot()), daemon=True)
        reader.start()
        started = time.monotonic()
        status, second = self.app.sync(payload)
        reader.join(2.0)
        elapsed = time.monotonic() - started
        self.assertEqual(status, 200)
        self.assertFalse(reader.is_alive(), "no live event within 2 s")
        self.assertLessEqual(elapsed, 2.0)
        self.assertNotEqual(second["revision"], reply["revision"])
        self.assertEqual(received["revision"], second["revision"])
        self.assertEqual(received["state"]["brand"]["as_of"], "atualizado no teste")
        # the same payload again is idempotent: same revision, flagged unchanged
        status, third = self.app.sync(payload)
        self.assertEqual((status, third["revision"], third["changed"]), (200, second["revision"], False))


class FailClosedConfiguration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.idp = MockIdP()
        cls.enterClassContext(mock.patch.object(server.oidc, "_OPENER", cls.idp.opener()))

    def start(self, **kwargs):
        app = ServerFixture(self.idp, **kwargs)
        self.addCleanup(app.close)
        return app

    def test_empty_allow_list_locks_everything(self):
        app = self.start(allowed="")
        self.assertEqual(request(app.httpd, "GET", "/healthz")[0], 200)
        self.assertEqual(request(app.httpd, "GET", "/readyz")[0], 503)
        for path in ("/", "/api/snapshot", "/events", "/auth/login", "/auth/callback?code=a&state=b"):
            self.assertEqual(request(app.httpd, "GET", path)[0], 503, path)

    def test_invalid_linked_domain_max_age_prevents_readiness(self):
        for value in ("-1", "abc", "", "+1", "1_000", "1.5", " 60 "):
            with self.subTest(value=value):
                app = self.start(extra_env={"OIDC_LINKED_DOMAIN_MAX_AGE_SECONDS": value})
                self.assertEqual(
                    app.config.config_error, "OIDC_LINKED_DOMAIN_MAX_AGE_SECONDS must be a non-negative integer"
                )
                self.assertEqual(request(app.httpd, "GET", "/readyz")[0], 503)
                self.assertEqual(request(app.httpd, "GET", "/auth/login")[0], 503)
                session = app.config.signer.sign("session", {"domain": DOMAIN_A, "exp": time.time() + 60})
                cookie = {"Cookie": "%s=%s" % (server.SESSION_COOKIE, session)}
                self.assertEqual(request(app.httpd, "GET", "/api/snapshot", cookie)[0], 503)

    def test_linked_domain_max_age_is_applied_without_affecting_google(self):
        def passkey(grant):
            return mint(base_claims(self.idp.issuer, self.idp.client_id, grant["nonce"], **{
                NS + "sign_in_method": "passkey",
                NS + "verified_domain": None,
                NS + "linked_verified_domain": DOMAIN_A,
                NS + "linked_domain_verified_at": int(time.time()) - 20,
                "amr": ["webauthn"],
            }))

        for max_age, expected in (("0", 403), ("10", 403), ("60", 302)):
            with self.subTest(max_age=max_age):
                app = self.start(extra_env={"OIDC_LINKED_DOMAIN_MAX_AGE_SECONDS": max_age})
                self.assertEqual(request(app.httpd, "GET", "/readyz")[0], 200)
                self.assertEqual(app.login(passkey)[0], expected)
                google = {"Cookie": app.session()}
                self.assertEqual(request(app.httpd, "GET", "/api/snapshot", google)[0], 200)

    def test_missing_secrets_mean_not_ready_and_no_names_in_the_answer(self):
        app = self.start(secrets=["OIDC_CLIENT_ID", "INGEST_TOKEN"])
        status, _, body = request(app.httpd, "GET", "/readyz")
        self.assertEqual((status, json.loads(body)), (503, {"ok": False}))
        self.assertEqual(request(app.httpd, "GET", "/api/snapshot")[0], 503)
        self.assertEqual(request(app.httpd, "GET", "/")[0], 503)

    def test_missing_ingest_token_disables_sync(self):
        app = self.start(secrets=["OIDC_CLIENT_ID", "OIDC_CLIENT_SECRET", "SESSION_SECRET"])
        self.assertEqual(app.sync({"schema": "x"}, token="anything")[0], 503)
        self.assertEqual(request(app.httpd, "GET", "/readyz")[0], 503)

    def test_plain_http_public_url_is_refused_outside_loopback_testing(self):
        app = self.start(extra_env={"OIDC_ALLOW_LOOPBACK_HTTP": "0"})
        self.assertEqual(request(app.httpd, "GET", "/readyz")[0], 503)
        self.assertEqual(request(app.httpd, "GET", "/")[0], 503)

    def test_provider_with_a_different_issuer_is_refused(self):
        app = self.start()
        with mock.patch.object(self.idp, "published_issuer", ISS):
            self.assertEqual(request(app.httpd, "GET", "/auth/login")[0], 503)

    def test_local_preview_flag_refuses_any_host_but_loopback(self):
        for host in ("localhost", "bulletin.example"):
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                status = server.main(["--host", host, "--insecure-local-preview"])
            self.assertEqual(status, 2, host)
            self.assertIn("requires --host", stderr.getvalue())


    def test_local_preview_on_loopback_serves_without_login_but_keeps_the_ingest_token(self):
        app = self.start(preview=True)
        self.assertEqual(request(app.httpd, "GET", "/")[0], 200)
        self.assertEqual(app.sync(sample_state(), token="wrong")[0], 401)
        self.assertEqual(app.sync(sample_state())[0], 200)
