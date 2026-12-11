#!/usr/bin/env python3
"""Private executive bulletin server: threaded HTTP, OIDC session, live SSE.

Routes
  GET  /healthz         liveness, unauthenticated
  GET  /readyz          readiness, unauthenticated, reveals no secret names
  GET  /auth/login      start the OIDC Authorization Code + PKCE flow
  GET  /auth/callback   finish it, apply the claims gate, mint the session
  POST /auth/logout     clear the session
  POST /api/sync        bearer-authenticated state ingest (PII firewall first)
  GET  /                the single-page UI                 (session required)
  GET  /api/snapshot    current state plus the viewer      (session required)
  GET  /events          server-sent events                 (session required)

Health probes, authentication endpoints and browser icons are public. The
page content comes only from /data/state.json, which /api/sync writes. This
file holds no tenant data.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import importlib.util
import json
import math
import os
import re
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, Optional, Tuple

_HERE = os.path.dirname(os.path.abspath(__file__))
# Sibling modules are loaded by path under private names. The script directory
# is removed from sys.path so that a sibling never shadows the standard library.
sys.path[:] = [p for p in sys.path if os.path.abspath(p or os.curdir) != _HERE]


def _load(name: str, filename: str):
    spec = importlib.util.spec_from_file_location(name, os.path.join(_HERE, filename))
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


secret_store = _load("boletim_secret_store", "secrets.py")
oidc = _load("boletim_oidc", "oidc.py")
pii_firewall = _load("boletim_pii_firewall", "pii_firewall.py")

SESSION_COOKIE = "__Host-boletim_session"
LOGIN_COOKIE = "__Host-boletim_login"
LOGIN_COOKIE_TAG_LENGTH = 12
LOGIN_COOKIE_NAME = re.compile(re.escape(LOGIN_COOKIE) + r"_[A-Za-z0-9_-]{12}")
MAX_SYNC_BYTES = 4 * 1024 * 1024
HEARTBEAT_SECONDS = 15
LOGIN_TTL_SECONDS = 600
MAX_LOGIN_TICKETS = 6
BROWSER_ICON = re.compile(r"^/apple-touch-icon(?:-[0-9]+x[0-9]+)?(?:-precomposed)?\.png$")
MAX_SSE_CLIENTS = 256
CSP = (
    "default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-{digest}'; "
    "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
)


def _reject_constant(value: str) -> None:
    raise ValueError("non-finite JSON number: " + value)


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _random_token(size: int = 32) -> str:
    return _b64(os.urandom(size))


class Signer:
    """HMAC-SHA256 signed, expiring JSON tokens, one derived key per purpose."""

    def __init__(self, secret: str):
        self._secret = secret.encode("utf-8")

    def _key(self, purpose: str) -> bytes:
        return hmac.new(self._secret, b"key:" + purpose.encode("ascii"), hashlib.sha256).digest()

    def sign(self, purpose: str, payload: Dict[str, Any]) -> str:
        body = _b64(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"))
        mac = hmac.new(self._key(purpose), body.encode("ascii"), hashlib.sha256).digest()
        return body + "." + _b64(mac)

    def verify_payload(self, purpose: str, token: str) -> Optional[Dict[str, Any]]:
        """Verify the signature and decode the payload before checking expiry."""
        if not token or token.count(".") != 1 or len(token) > 4096:
            return None
        body, mac = token.split(".")
        expected = hmac.new(self._key(purpose), body.encode("ascii", "replace"), hashlib.sha256).digest()
        if not hmac.compare_digest(_b64(expected).encode("ascii"), mac.encode("ascii", "replace")):
            return None
        try:
            payload = json.loads(_unb64(body))
        except (ValueError, UnicodeDecodeError):
            return None
        return payload if isinstance(payload, dict) else None

    def verify(self, purpose: str, token: str, now: Optional[float] = None) -> Optional[Dict[str, Any]]:
        payload = self.verify_payload(purpose, token)
        if payload is None:
            return None
        expires = payload.get("exp")
        if not isinstance(expires, (int, float)) or isinstance(expires, bool):
            return None
        if expires <= (time.time() if now is None else now):
            return None
        return payload

    def derive(self, purpose: str, material: str) -> str:
        return _b64(hmac.new(self._key(purpose), material.encode("utf-8"), hashlib.sha256).digest())


class StateHub:
    """Holds the current state, persists it atomically and wakes SSE clients."""

    def __init__(self, data_dir: str, email_allow_paths=(), allowed_domains=()):
        self.data_dir = data_dir
        self.path = os.path.join(data_dir, "state.json")
        self.condition = threading.Condition()
        self.sequence = 0
        self.state: Optional[Dict[str, Any]] = None
        self.revision: Optional[str] = None
        self.synced_at: Optional[str] = None
        self.event = self._render_event()
        self._load(email_allow_paths, allowed_domains)

    @staticmethod
    def _canonical(payload: Dict[str, Any]) -> bytes:
        return json.dumps(
            payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
        ).encode("utf-8")

    @staticmethod
    def _stamp(epoch: float) -> str:
        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch))

    def _render_event(self) -> bytes:
        body = json.dumps(
            {"revision": self.revision, "synced_at": self.synced_at, "state": self.state},
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        )
        return ("event: snapshot\nid: %s\ndata: %s\n\n" % (self.revision or "empty", body)).encode("ascii")

    def _load(self, email_allow_paths, allowed_domains) -> None:
        try:
            with open(self.path, "rb") as handle:
                raw = handle.read(MAX_SYNC_BYTES + 1)
            payload = json.loads(raw, parse_constant=_reject_constant)
            if not isinstance(payload, dict) or len(raw) > MAX_SYNC_BYTES:
                return
            pii_firewall.assert_clean(payload, email_allow_paths, allowed_domains)
            revision = hashlib.sha256(self._canonical(payload)).hexdigest()
            synced_at = self._stamp(os.stat(self.path).st_mtime)
        except (OSError, ValueError, RecursionError, pii_firewall.PIIRejected):
            return
        self.state = payload
        self.revision = revision
        self.synced_at = synced_at
        self.event = self._render_event()

    def writable(self) -> bool:
        probe = os.path.join(self.data_dir, ".write-probe-%d" % os.getpid())
        try:
            fd = os.open(probe, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            os.close(fd)
            os.unlink(probe)
            return True
        except OSError:
            return False

    def replace(self, payload: Dict[str, Any]) -> Tuple[str, bool]:
        """Persist the payload and wake listeners. Return (revision, changed)."""
        canonical = self._canonical(payload)
        revision = hashlib.sha256(canonical).hexdigest()
        with self.condition:
            temporary = "%s.tmp.%d.%s" % (self.path, os.getpid(), _random_token(6))
            fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                with os.fdopen(fd, "wb") as handle:
                    handle.write(canonical)
                    handle.flush()
                    os.fsync(handle.fileno())
                os.replace(temporary, self.path)
            except BaseException:
                try:
                    os.unlink(temporary)
                except OSError:
                    pass
                raise
            try:
                dir_fd = os.open(self.data_dir, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fsync(dir_fd)
                finally:
                    os.close(dir_fd)
            except OSError:
                pass
            changed = revision != self.revision
            self.state = payload
            self.revision = revision
            self.synced_at = self._stamp(time.time())
            self.event = self._render_event()
            self.sequence += 1
            self.condition.notify_all()
        return revision, changed


class Config:
    """Runtime configuration. Secrets are loaded once, at start."""

    def __init__(self, args: argparse.Namespace, environ=None):
        env = os.environ if environ is None else environ
        self.preview = bool(args.insecure_local_preview)
        self.host = args.host
        self.port = args.port
        self.data_dir = args.data_dir or env.get("DATA_DIR") or "/data"
        self.app_title = (env.get("APP_TITLE") or "Boletim Executivo")[:80]
        self.allowed_domains = oidc.parse_domains(env.get("ALLOWED_DOMAINS", ""))
        self.issuer = (env.get("OIDC_ISSUER") or oidc.DEFAULT_ISSUER).rstrip("/")
        self.claim_namespace = env.get("OIDC_CLAIM_NAMESPACE") or oidc.DEFAULT_CLAIM_NAMESPACE
        self.sign_in_method = env.get("OIDC_REQUIRED_SIGN_IN_METHOD") or oidc.DEFAULT_SIGN_IN_METHOD
        self.public_base_url = (env.get("PUBLIC_BASE_URL") or "").rstrip("/")
        self.allow_loopback_http = env.get("OIDC_ALLOW_LOOPBACK_HTTP") == "1"
        try:
            self.session_ttl = max(300, min(int(env.get("SESSION_TTL_SECONDS", "28800")), 86400))
        except ValueError:
            self.session_ttl = 28800
        self.email_allow_paths = tuple(
            p.strip() for p in env.get("PII_EMAIL_ALLOW_PATHS", "").split(",") if p.strip()
        )
        secrets, missing = secret_store.load_all(environ=env)
        self.ingest_token = secrets.get("INGEST_TOKEN")
        self.signer = Signer(secrets["SESSION_SECRET"]) if "SESSION_SECRET" in secrets else None
        self.missing_secrets = missing
        self.oidc_client = None
        self.config_error = None
        if not self.preview:
            max_age = env.get("OIDC_LINKED_DOMAIN_MAX_AGE_SECONDS", str(oidc.DEFAULT_LINKED_DOMAIN_MAX_AGE_SECONDS))
            self._configure_oidc(secrets, max_age)

    def _configure_oidc(self, secrets: Dict[str, str], max_age: str) -> None:
        try:
            if not re.fullmatch(r"[0-9]+", max_age):
                raise ValueError
            self.linked_domain_max_age_seconds = int(max_age)
        except ValueError:
            self.config_error = "OIDC_LINKED_DOMAIN_MAX_AGE_SECONDS must be a non-negative integer"
            return
        base = urllib.parse.urlsplit(self.public_base_url)
        loopback = base.hostname in ("127.0.0.1", "localhost")
        if not (base.scheme == "https" or (base.scheme == "http" and loopback and self.allow_loopback_http)):
            self.config_error = "PUBLIC_BASE_URL must be an https URL"
            return
        if not self.allowed_domains:
            self.config_error = "ALLOWED_DOMAINS is empty"
            return
        if "OIDC_CLIENT_ID" not in secrets or "OIDC_CLIENT_SECRET" not in secrets:
            return
        try:
            self.oidc_client = oidc.OIDCClient(
                self.issuer,
                secrets["OIDC_CLIENT_ID"],
                secrets["OIDC_CLIENT_SECRET"],
                self.public_base_url + "/auth/callback",
                allow_loopback_http=self.allow_loopback_http,
            )
        except oidc.OIDCError as exc:
            self.config_error = str(exc)

    @property
    def auth_ready(self) -> bool:
        if self.preview:
            return True
        return self.oidc_client is not None and self.signer is not None and not self.config_error

    @property
    def ready(self) -> bool:
        return self.auth_ready and self.ingest_token is not None


PAGE = """<!doctype html>
<html lang="pt-BR"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow"><title>{title}</title>
<style>
body{{margin:0;min-height:100vh;display:grid;place-items:center;background:#efe6d5;color:#221911;
font-family:"DM Sans",system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;}}
main{{max-width:440px;margin:24px;padding:34px 34px 30px;background:#fbf6ec;border:1px solid #dccdb0;
border-radius:16px;box-shadow:0 18px 40px -28px rgba(60,40,10,.55);}}
p.k{{margin:0 0 10px;font-size:12px;letter-spacing:.16em;text-transform:uppercase;color:#735e49;}}
h1{{margin:0 0 12px;font:500 28px/1.15 "Spectral","Iowan Old Style","Palatino Linotype",Georgia,serif;}}
p{{margin:0 0 18px;font-size:15px;line-height:1.5;color:#5a4633;}}
a{{display:inline-block;padding:10px 18px;border-radius:999px;background:#2a1f15;color:#f8f1e3;
font-size:14px;font-weight:600;text-decoration:none;}}
</style></head><body><main><p class="k">{kicker}</p><h1>{heading}</h1><p>{body}</p>{action}</main></body></html>"""


def _escape(text: str) -> str:
    return (
        text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")
    )


class Handler(BaseHTTPRequestHandler):
    server_version = "boletim"
    sys_version = ""
    protocol_version = "HTTP/1.1"
    timeout = 30

    config: Config
    hub: StateHub
    index_html: bytes
    csp: str
    sse_slots: threading.BoundedSemaphore

    # ---- plumbing -------------------------------------------------------

    def log_message(self, format, *args):  # noqa: A002 - signature from the base class
        return

    def _log(self, status: int) -> None:
        path = urllib.parse.urlsplit(self.path).path[:120]
        sys.stderr.write("%s %s %s %d\n" % (time.strftime("%H:%M:%S"), self.command, path, status))

    def _send(self, status: int, body: bytes, content_type: str, extra=None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        if status != 204:
            self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self._security_headers()
        for name, value in extra or ():
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)
        self._log(status)

    def _security_headers(self) -> None:
        self.send_header("Content-Security-Policy", self.csp)
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Permissions-Policy", "camera=(), geolocation=(), microphone=()")
        if not self.config.preview:
            self.send_header("Strict-Transport-Security", "max-age=31536000")

    def _json(self, status: int, payload: Dict[str, Any], extra=None) -> None:
        body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")
        self._send(status, body, "application/json; charset=utf-8", extra)

    def _page(self, status: int, kicker: str, heading: str, body: str, action: str = "", extra=None) -> None:
        html = PAGE.format(
            title=_escape(self.config.app_title),
            kicker=_escape(kicker),
            heading=_escape(heading),
            body=_escape(body),
            action=action,
        )
        self._send(status, html.encode("utf-8"), "text/html; charset=utf-8", extra)

    def _redirect(self, location: str, extra=None, status: int = 302) -> None:
        self._send(status, b"", "text/plain; charset=utf-8", [("Location", location)] + list(extra or ()))

    def _cookies(self) -> Dict[str, str]:
        jar: Dict[str, str] = {}
        for header in self.headers.get_all("Cookie") or ():
            for piece in header.split(";"):
                name, _, value = piece.strip().partition("=")
                if name and name not in jar:
                    jar[name] = value
        return jar

    @staticmethod
    def _set_cookie(name: str, value: str, max_age: int) -> Tuple[str, str]:
        return (
            "Set-Cookie",
            "%s=%s; Path=/; Max-Age=%d; HttpOnly; Secure; SameSite=Lax" % (name, value, max_age),
        )

    def _viewer(self) -> Optional[Dict[str, Any]]:
        if self.config.preview:
            return {"name": "Pré-visualização local", "domain": "local", "exp": time.time() + 31536000}
        if not self.config.auth_ready:
            return None
        session = self.config.signer.verify("session", self._cookies().get(SESSION_COOKIE, ""))
        if not session or session.get("domain") not in self.config.allowed_domains:
            return None
        return session

    # ---- dispatch -------------------------------------------------------

    def do_GET(self) -> None:  # noqa: N802 - name from the base class
        try:
            self._route_get()
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            self.close_connection = True

    def do_HEAD(self) -> None:  # noqa: N802
        self.do_GET()

    def do_POST(self) -> None:  # noqa: N802
        try:
            self._route_post()
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            self.close_connection = True

    def _method_not_allowed(self) -> None:
        self.close_connection = True
        if self._viewer() is None:
            self._json(401, {"ok": False, "error": "unauthenticated"})
        else:
            self._json(405, {"ok": False, "error": "method_not_allowed"})

    do_PUT = do_DELETE = do_PATCH = do_OPTIONS = _method_not_allowed  # noqa: N815

    def _route_get(self) -> None:
        path = urllib.parse.urlsplit(self.path).path
        if path == "/favicon.ico":
            return self._send(204, b"", "image/x-icon")
        if BROWSER_ICON.fullmatch(path):
            return self._send(204, b"", "image/png")
        if path == "/robots.txt":
            return self._send(200, b"User-agent: *\nDisallow: /\n", "text/plain; charset=utf-8")
        if path in ("/", "/auth/login") and any(
            token in ("prefetch", "prerender")
            for name in ("Sec-Purpose", "Purpose")
            for value in self.headers.get_all(name) or ()
            for token in re.split(r"[\s,;]+", value.lower())
        ):
            return self._send(204, b"", "text/plain; charset=utf-8")
        if path == "/healthz":
            return self._json(200, {"ok": True})
        if path == "/readyz":
            ready = self.config.ready and self.hub.writable()
            if ready:
                return self._json(200, {"ok": True, "has_state": self.hub.state is not None})
            return self._json(503, {"ok": False})
        if path.startswith("/auth/"):
            return self._route_auth(path)
        viewer = self._viewer()
        if viewer is None:
            if path == "/" and self.config.auth_ready:
                return self._redirect("/auth/login")
            status = 401 if self.config.auth_ready else 503
            return self._json(status, {"ok": False, "error": "unauthenticated"})
        if path == "/":
            return self._send(200, self.index_html, "text/html; charset=utf-8")
        if path == "/api/snapshot":
            return self._json(
                200,
                {
                    "ok": True,
                    "revision": self.hub.revision,
                    "synced_at": self.hub.synced_at,
                    "viewer": {"name": viewer.get("name", ""), "domain": viewer.get("domain", "")},
                    "state": self.hub.state,
                },
            )
        if path == "/events":
            return self._events(viewer)
        return self._json(404, {"ok": False, "error": "not_found"})

    def _route_post(self) -> None:
        path = urllib.parse.urlsplit(self.path).path
        if path == "/api/sync":
            return self._sync()
        if path == "/auth/logout":
            return self._logout()
        self._drain()
        if self._viewer() is None:
            return self._json(401, {"ok": False, "error": "unauthenticated"})
        return self._json(404, {"ok": False, "error": "not_found"})

    def _drain(self) -> None:
        """Discard a request body we will not use, or close the connection."""
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = -1
        if 0 <= length <= 65536 and not self.headers.get("Transfer-Encoding"):
            if length:
                self.rfile.read(length)
        else:
            self.close_connection = True

    # ---- authentication -------------------------------------------------

    def _route_auth(self, path: str) -> None:
        if path == "/auth/logged-out":
            return self._page(
                200,
                self.config.app_title,
                "Sessão encerrada",
                "Você saiu com segurança. Para voltar, entre de novo com a conta corporativa.",
                '<a href="/auth/login">Entrar</a>',
            )
        if self.config.preview:
            return self._redirect("/")
        if not self.config.auth_ready:
            return self._page(
                503, self.config.app_title, "Indisponível", "O acesso ainda não está configurado neste ambiente."
            )
        if path == "/auth/login":
            return self._login()
        if path == "/auth/callback":
            return self._callback()
        return self._json(404, {"ok": False, "error": "not_found"})

    @staticmethod
    def _login_cookie_name(state: str) -> str:
        return LOGIN_COOKIE + "_" + state[:LOGIN_COOKIE_TAG_LENGTH]

    def _login_cookies(self) -> Dict[str, str]:
        return {
            name: value for name, value in self._cookies().items()
            if name == LOGIN_COOKIE or LOGIN_COOKIE_NAME.fullmatch(name)
        }

    def _read_login_ticket(self, name: str, value: str) -> Optional[Dict[str, Any]]:
        ticket = self.config.signer.verify_payload("login", value)
        if ticket is None:
            return None
        expires = ticket.get("exp")
        if type(expires) not in (int, float) or (type(expires) is float and not math.isfinite(expires)):
            return None
        for key in ("state", "nonce"):
            token = ticket.get(key)
            if not isinstance(token, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", token):
                return None
        if name != LOGIN_COOKIE and name != self._login_cookie_name(ticket["state"]):
            return None
        return ticket

    def _login(self) -> None:
        signer, client = self.config.signer, self.config.oidc_client
        try:
            query = urllib.parse.parse_qs(
                urllib.parse.urlsplit(self.path).query, keep_blank_values=True, max_num_fields=12
            )
        except ValueError:
            query = {}
        prompt = "login" if query.get("prompt", [""])[0] == "login" else None
        state, nonce = _random_token(24), _random_token(24)
        verifier = signer.derive("pkce", state + "." + nonce)
        try:
            location = client.authorization_url(state, nonce, verifier, prompt=prompt)
        except oidc.OIDCError:
            return self._page(
                503,
                self.config.app_title,
                "Login indisponível",
                "O provedor de identidade não respondeu. Tente de novo em instantes.",
            )
        now = time.time()
        active, discard = {}, []
        for name, value in self._login_cookies().items():
            ticket = self._read_login_ticket(name, value)
            if ticket is None or ticket["exp"] <= now:
                discard.append(name)
            else:
                active[name] = ticket["exp"]
        oldest = sorted(active, key=active.__getitem__)
        discard.extend(oldest[:max(0, len(active) - MAX_LOGIN_TICKETS + 1)])
        cookies = [self._set_cookie(name, "", 0) for name in discard]
        value = signer.sign("login", {"state": state, "nonce": nonce, "exp": now + LOGIN_TTL_SECONDS})
        cookies.append(self._set_cookie(self._login_cookie_name(state), value, LOGIN_TTL_SECONDS))
        self._redirect(location, cookies)

    def _deny(self, status: int, reason: str, login_cookie: Optional[str] = None) -> None:
        sys.stderr.write("auth refused (%d): %s\n" % (status, reason))
        heading = "Acesso negado" if status == 403 else "Não foi possível entrar"
        body = (
            "Esta área é restrita a contas corporativas autorizadas. Se você deveria ter acesso, fale com o responsável pelo painel."
            if status == 403
            else "A resposta do provedor de identidade não pôde ser validada. Comece o login de novo."
        )
        cookies = []
        if login_cookie is not None:
            cookies = [self._set_cookie(SESSION_COOKIE, "", 0), self._set_cookie(login_cookie, "", 0)]
        self._page(
            status,
            self.config.app_title,
            heading,
            body,
            '<a href="/auth/login">Tentar de novo</a> '
            '<a href="/auth/login?prompt=login">Entrar com Google Workspace</a>',
            cookies,
        )

    def _callback(self) -> None:
        signer, client = self.config.signer, self.config.oidc_client
        try:
            query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query, max_num_fields=12)
        except ValueError:
            return self._deny(401, "callback query is invalid")

        def first(name: str) -> str:
            return (query.get(name) or [""])[0]

        cookies = self._login_cookies()
        if not cookies:
            return self._deny(401, "login ticket cookie is missing")
        now = time.time()
        incoming_state = first("state").encode("utf-8")
        valid, active = False, False
        matched = None
        for name, value in cookies.items():
            ticket = self._read_login_ticket(name, value)
            if ticket is None:
                continue
            valid = True
            if ticket["exp"] <= now:
                continue
            active = True
            if hmac.compare_digest(ticket["state"].encode("ascii"), incoming_state):
                matched = name, ticket
        if not valid:
            return self._deny(401, "login ticket cookie is invalid")
        if not active:
            return self._deny(401, "login ticket is expired")
        if matched is None:
            return self._deny(401, "login state did not match any active ticket")
        login_cookie, ticket = matched
        if first("error"):
            return self._deny(401, "provider returned an error", login_cookie)
        if first("iss") and first("iss").rstrip("/") != client.issuer:
            return self._deny(401, "issuer parameter mismatch", login_cookie)
        code = first("code")
        if not code or len(code) > 2048:
            return self._deny(401, "authorization code is missing", login_cookie)
        state, nonce = ticket["state"], ticket["nonce"]
        verifier = signer.derive("pkce", state + "." + nonce)
        try:
            id_token = client.exchange_code(code, verifier)
            claims = client.verify(id_token, nonce)
        except oidc.ProviderUnavailable as exc:
            return self._deny(401, "provider unavailable: %s" % exc, login_cookie)
        except oidc.TokenInvalid as exc:
            return self._deny(401, "id_token rejected: %s" % exc, login_cookie)
        try:
            viewer = oidc.authorize(
                claims,
                self.config.allowed_domains,
                self.config.claim_namespace,
                self.config.sign_in_method,
                self.config.linked_domain_max_age_seconds,
            )
        except oidc.AccessDenied as exc:
            return self._deny(403, str(exc), login_cookie)
        now = time.time()
        session = signer.sign(
            "session",
            {
                "sub": viewer["sub"],
                "name": viewer["name"],
                "domain": viewer["domain"],
                "iat": int(now),
                "exp": int(now) + self.config.session_ttl,
            },
        )
        self._redirect(
            "/",
            [
                self._set_cookie(SESSION_COOKIE, session, self.config.session_ttl),
                self._set_cookie(login_cookie, "", 0),
            ],
        )

    def _logout(self) -> None:
        self._drain()
        origin = self.headers.get("Origin")
        if origin and not self.config.preview and origin.rstrip("/") != self.config.public_base_url:
            return self._json(403, {"ok": False, "error": "cross_origin"})
        cookies = [self._set_cookie(SESSION_COOKIE, "", 0), self._set_cookie(LOGIN_COOKIE, "", 0)]
        cookies.extend(self._set_cookie(name, "", 0) for name in self._login_cookies() if name != LOGIN_COOKIE)
        self._redirect(
            "/auth/logged-out",
            cookies,
            status=303,
        )

    # ---- ingest ---------------------------------------------------------

    def _sync(self) -> None:
        token = self.config.ingest_token
        header = self.headers.get("Authorization", "")
        supplied = header[7:] if header[:7].lower() == "bearer " else ""
        if token is None:
            self.close_connection = True
            return self._json(503, {"ok": False, "error": "unavailable"})
        if not supplied or not hmac.compare_digest(supplied.encode("utf-8"), token.encode("utf-8")):
            self.close_connection = True
            return self._json(401, {"ok": False, "error": "unauthorized"}, [("WWW-Authenticate", "Bearer")])
        if self.headers.get("Transfer-Encoding"):
            self.close_connection = True
            return self._json(411, {"ok": False, "error": "length_required"})
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            self.close_connection = True
            return self._json(411, {"ok": False, "error": "length_required"})
        if length < 2 or length > MAX_SYNC_BYTES:
            self.close_connection = True
            return self._json(413, {"ok": False, "error": "payload_too_large", "max_bytes": MAX_SYNC_BYTES})
        raw = self.rfile.read(length)
        if len(raw) != length:
            self.close_connection = True
            return self._json(400, {"ok": False, "error": "incomplete_body"})
        try:
            payload = json.loads(raw.decode("utf-8"), parse_constant=_reject_constant)
        except (ValueError, UnicodeDecodeError, RecursionError):
            return self._json(400, {"ok": False, "error": "invalid_json"})
        if not isinstance(payload, dict) or not isinstance(payload.get("schema"), str):
            return self._json(422, {"ok": False, "error": "invalid_state", "detail": "an object with a schema string is required"})
        try:
            pii_firewall.assert_clean(payload, self.config.email_allow_paths, self.config.allowed_domains)
        except pii_firewall.PIIRejected as exc:
            findings = [{"path": f.path, "kind": f.kind} for f in exc.findings]
            return self._json(422, {"ok": False, "error": "pii_firewall", "findings": findings})
        try:
            revision, changed = self.hub.replace(payload)
        except ValueError:
            return self._json(400, {"ok": False, "error": "invalid_json"})
        except OSError:
            return self._json(503, {"ok": False, "error": "storage_unavailable"})
        self._json(200, {"ok": True, "revision": revision, "changed": changed, "synced_at": self.hub.synced_at})

    # ---- server-sent events --------------------------------------------

    def _events(self, viewer: Dict[str, Any]) -> None:
        if not self.sse_slots.acquire(blocking=False):
            return self._json(503, {"ok": False, "error": "too_many_listeners"})
        try:
            self.close_connection = True
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("X-Accel-Buffering", "no")
            self.send_header("Connection", "close")
            self._security_headers()
            self.end_headers()
            self._log(200)
            if self.command == "HEAD":
                return
            hub = self.hub
            seen = -1
            self.wfile.write(b"retry: 3000\n\n")
            while True:
                with hub.condition:
                    if hub.sequence == seen:
                        hub.condition.wait(HEARTBEAT_SECONDS)
                    sequence, event = hub.sequence, hub.event
                if viewer.get("exp", 0) <= time.time():
                    self.wfile.write(b"event: expired\ndata: {}\n\n")
                    self.wfile.flush()
                    return
                if sequence != seen:
                    seen = sequence
                    self.wfile.write(event)
                else:
                    self.wfile.write(b": heartbeat\n\n")
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, TimeoutError, OSError):
            return
        finally:
            self.sse_slots.release()


def build_server(config: Config) -> ThreadingHTTPServer:
    hub = StateHub(config.data_dir, config.email_allow_paths, config.allowed_domains)
    with open(os.path.join(_HERE, "ui", "index.html"), "rb") as handle:
        index_html = handle.read()
    script, = re.findall(rb"<script>(.*?)</script>", index_html, re.DOTALL)
    digest = base64.b64encode(hashlib.sha256(script).digest()).decode("ascii")
    handler = type(
        "BoundHandler",
        (Handler,),
        {
            "config": config,
            "hub": hub,
            "index_html": index_html,
            "csp": CSP.format(digest=digest),
            "sse_slots": threading.BoundedSemaphore(MAX_SSE_CLIENTS),
        },
    )
    ThreadingHTTPServer.daemon_threads = True
    ThreadingHTTPServer.request_queue_size = 128
    server = ThreadingHTTPServer((config.host, config.port), handler)
    server.hub = hub
    server.config = config
    return server


def parse_args(argv=None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Private executive bulletin server")
    parser.add_argument("--host", default=os.environ.get("HOST", "0.0.0.0"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("PORT", "5177")))
    parser.add_argument("--data-dir", default=None)
    parser.add_argument(
        "--insecure-local-preview",
        action="store_true",
        help="serve without login, on 127.0.0.1 only (screenshots and tests)",
    )
    return parser.parse_args(argv)


def main(argv=None) -> int:
    args = parse_args(argv)
    if args.insecure_local_preview and args.host != "127.0.0.1":
        sys.stderr.write("refusing to start: --insecure-local-preview requires --host 127.0.0.1\n")
        return 2
    config = Config(args)
    server = build_server(config)
    if config.preview:
        sys.stderr.write("LOCAL PREVIEW: login is disabled on 127.0.0.1:%d\n" % server.server_address[1])
    elif not config.ready:
        sys.stderr.write(
            "not ready: %d secret(s) unavailable%s; every protected route fails closed\n"
            % (len(config.missing_secrets), "; " + config.config_error if config.config_error else "")
        )
    sys.stderr.write("listening on %s:%d\n" % (config.host, server.server_address[1]))
    sys.stderr.flush()
    try:
        server.serve_forever(poll_interval=0.25)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
