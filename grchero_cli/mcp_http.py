"""`grchero mcp --http`: the hosted MCP server behind grcHero's connector (ADR 0022 in grcHero).

It answers MCP over Streamable HTTP, statelessly: each `POST /mcp` carries one JSON-RPC message
and the caller's own connection token, and gets one JSON answer. The tools are exactly the local
server's; only where they get their sign-in changes. Every request runs in its own scope with the
caller's token and workspace, never a saved sign-in or project, and the token goes only to the
grcHero API this server was started with. Nothing is written to disk and no token is logged.

Without a token, or when grcHero refuses it, the answer is 401 with the address of grcHero's
protected resource metadata, so the AI app signs the person in (again). Every request's token is
checked with grcHero first, even one that needs no data (such as listing the tools); a token that
passed is trusted for a minute, kept only as a digest in memory. A request a browser
sends from another site (an `Origin` header) is refused, as the MCP transport requires.
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
import threading
import time
import urllib.parse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from uuid import UUID

from .auth import Credentials, OAuthRequestError, RequestScope, confirmation_mode, request_scope
from .mcp import CLIENT, Server
from .scope import CliError
from .workspace import NO_PROJECT, open_workspace

# The connection tokens grcHero issues: `grcm_` + the workspace id in hex + `_` + a secret.
_TOKEN = re.compile(r"grcm_([0-9a-f]{32})_[A-Za-z0-9_-]{32,}")
# Room for one evidence file (`mcp.FILE_LIMIT`, 5 MB) as base64 with the request around it.
BODY_LIMIT = 8 * 1_048_576
# How long a token grcHero accepted is trusted without asking again.
VERIFIED_SECONDS = 60
VERIFIED_LIMIT = 10_000


def _api_origin(value: str) -> str:
    """The grcHero API on the server's own network, such as http://backend:8000."""
    parsed = urllib.parse.urlsplit(value.rstrip("/"))
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.hostname
        or parsed.username
        or parsed.password
        or parsed.path not in {"", "/"}
        or parsed.query
        or parsed.fragment
    ):
        raise SystemExit("GRCHERO_API_URL must be an origin such as http://backend:8000.")
    return f"{parsed.scheme}://{parsed.netloc}"


def _metadata_url(value: str) -> str:
    parsed = urllib.parse.urlsplit(value)
    local = parsed.hostname in {"localhost", "127.0.0.1", "::1"}
    if parsed.scheme not in ({"http", "https"} if local else {"https"}) or not parsed.hostname:
        raise SystemExit("GRCHERO_MCP_METADATA_URL must be an HTTPS address.")
    return value


def _app_origin(value: str) -> str:
    """Where people open the workspace, such as https://app.grchero.dev (for links)."""
    if not value:
        return ""
    parsed = urllib.parse.urlsplit(value.rstrip("/"))
    local = parsed.hostname in {"localhost", "127.0.0.1", "::1"}
    if (
        parsed.scheme not in ({"http", "https"} if local else {"https"})
        or not parsed.hostname
        or parsed.username
        or parsed.password
        or parsed.path not in {"", "/"}
        or parsed.query
        or parsed.fragment
    ):
        raise SystemExit("GRCHERO_APP_URL must be an HTTPS origin such as https://app.grchero.dev.")
    return f"{parsed.scheme}://{parsed.netloc}"


def credentials_for(authorization: str, api_url: str, app_url: str = "") -> Credentials | None:
    """The caller's connection, from its bearer token; None when there is none."""
    scheme, _, token = authorization.partition(" ")
    match = _TOKEN.fullmatch(token.strip()) if scheme.lower() == "bearer" else None
    if match is None:
        return None
    organization = str(UUID(hex=match.group(1)))
    return Credentials(
        api_url=api_url,
        issuer_url="",
        client_id="connector",
        audience="connector",
        access_token=token.strip(),
        expires_at=0,
        organization_id=organization,
        organization_name=organization,
        app_url=app_url,
    )


def make_handler(
    server: Server, api_url: str, metadata_url: str, app_url: str = ""
) -> type[BaseHTTPRequestHandler]:
    challenge = f'Bearer resource_metadata="{metadata_url}"'
    verified: dict[str, float] = {}
    lock = threading.Lock()

    def accepted(credentials: Credentials) -> bool | None:
        """True when grcHero accepts the token, False when it refuses it, None when unreachable."""
        key = hashlib.sha256(credentials.access_token.encode()).hexdigest()
        now = time.monotonic()
        with lock:
            if now - verified.get(key, -VERIFIED_SECONDS) < VERIFIED_SECONDS:
                return True
        scope = RequestScope(credentials, client=CLIENT, agent="MCP app")
        reset = request_scope.set(scope)
        try:
            open_workspace(None, NO_PROJECT).get("/organizations/current")
        except OAuthRequestError:
            if scope.rejected:
                return False
            # Refused for another reason (agents turned off, say): the tools say so themselves.
        except CliError:
            return None
        finally:
            request_scope.reset(reset)
        with lock:
            if len(verified) >= VERIFIED_LIMIT:
                verified.clear()
            verified[key] = now
        return True

    class Handler(BaseHTTPRequestHandler):
        server_version = "grcHero-MCP"
        sys_version = ""

        def log_message(self, format: str, *args: Any) -> None:
            # Only the method, path and status: never headers, so never a token.
            status = args[1] if len(args) > 1 else ""
            sys.stderr.write(f"{self.command} {self.path.split('?', 1)[0]} {status}\n")

        def _send(self, status: int, body: object | None, **headers: str) -> None:
            raw = (
                b"" if body is None else json.dumps(body, ensure_ascii=False, default=str).encode()
            )
            self.send_response(status)
            if body is not None:
                self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            for name, value in headers.items():
                self.send_header(name.replace("_", "-"), value)
            self.end_headers()
            if raw:
                self.wfile.write(raw)

        def _unauthorized(self) -> None:
            self._send(
                HTTPStatus.UNAUTHORIZED,
                {"error": "invalid_token", "error_description": "Connect the agent again."},
                WWW_Authenticate=challenge,
            )

        def do_GET(self) -> None:  # noqa: N802 - the http.server method name
            if self.path == "/healthz":
                return self._send(HTTPStatus.OK, {"status": "ok"})
            if self.path.split("?", 1)[0] == "/mcp":
                # No server-initiated stream is offered.
                return self._send(HTTPStatus.METHOD_NOT_ALLOWED, None, Allow="POST")
            return self._send(HTTPStatus.NOT_FOUND, None)

        def do_DELETE(self) -> None:  # noqa: N802
            self._send(HTTPStatus.METHOD_NOT_ALLOWED, None, Allow="POST")

        def do_POST(self) -> None:  # noqa: N802
            if self.path.split("?", 1)[0] != "/mcp":
                return self._send(HTTPStatus.NOT_FOUND, None)
            if self.headers.get("Origin"):
                return self._send(HTTPStatus.FORBIDDEN, {"error": "origin_not_allowed"})
            credentials = credentials_for(self.headers.get("Authorization", ""), api_url, app_url)
            if credentials is None:
                return self._unauthorized()
            check = accepted(credentials)
            if check is False:
                return self._unauthorized()
            if check is None:
                return self._send(HTTPStatus.SERVICE_UNAVAILABLE, {"error": "grchero_unreachable"})
            try:
                length = int(self.headers.get("Content-Length") or "0")
            except ValueError:
                length = -1
            if length < 0 or length > BODY_LIMIT:
                return self._send(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, None)
            try:
                message = json.loads(self.rfile.read(length) or b"null")
            except (json.JSONDecodeError, UnicodeDecodeError):
                parse_error = {"code": -32700, "message": "Parse error"}
                return self._send(
                    HTTPStatus.BAD_REQUEST, {"jsonrpc": "2.0", "id": None, "error": parse_error}
                )
            scope = RequestScope(credentials, client=CLIENT, agent="MCP app")
            reset = request_scope.set(scope)
            try:
                response = server.handle(message)
            finally:
                request_scope.reset(reset)
            if scope.rejected:
                return self._unauthorized()
            if response is None:
                return self._send(HTTPStatus.ACCEPTED, None)
            return self._send(HTTPStatus.OK, response)

    return Handler


def serve_http(
    host: str,
    port: int,
    api_url: str,
    metadata_url: str,
    read_only: bool = False,
    app_url: str = "",
) -> int:
    """Serve MCP over HTTP until stopped. Tool calls never wait for a browser confirmation."""
    confirmation_mode.wait = False
    confirmation_mode.preset = ""
    handler = make_handler(
        Server(read_only), _api_origin(api_url), _metadata_url(metadata_url), _app_origin(app_url)
    )
    httpd = ThreadingHTTPServer((host, port), handler)
    httpd.daemon_threads = True
    print(
        f"grcHero MCP server over HTTP on {host}:{port}"
        f"{' (read only)' if read_only else ''}, calling {api_url}.",
        file=sys.stderr,
    )
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
    return 0
