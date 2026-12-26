"""OAuth device login and per-scan workspace authorization."""

from __future__ import annotations

import contextlib
import io
import json
import os
import re
import stat
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

from . import __version__
from .deployment import deployment_defaults
from .scope import CliError

DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code"
DEFAULT_TIMEOUT = 10


class OAuthRequestError(CliError):
    def __init__(
        self,
        message: str,
        oauth_error: str = "",
        code: str = "",
        details: dict[str, Any] | None = None,
        status: int = 0,
    ) -> None:
        # 3 waiting for the person to confirm, 4 not allowed, 1 any other refusal.
        exit_code = 3 if code == "confirmation_required" else 4 if status in {401, 403} else 1
        super().__init__(message, exit_code)
        self.oauth_error = oauth_error
        # grcHero's own error code and details, for example "confirmation_required".
        self.code = code
        self.details = details or {}
        self.status = status


CONFIRMATION_WAIT_SECONDS = 600
CONFIRMATION_POLL_SECONDS = 2


@dataclass
class ConfirmationMode:
    """How this run answers ``confirmation_required``.

    ``wait``: show the link and wait for the person (the default in a terminal). Otherwise the
    command stops with exit code 3 and the link, and is run again with ``--confirmation ID``
    (``preset``), which waits until that confirmation is answered and sends it with the one
    request that changes something.
    """

    wait: bool = True
    preset: str = ""


confirmation_mode = ConfirmationMode()


def _confirmation_link(value: object) -> str:
    """Open only a grcHero confirmation page over HTTPS (HTTP on loopback)."""
    parsed = urllib.parse.urlsplit(str(value))
    local = parsed.hostname in {"localhost", "127.0.0.1", "::1"}
    if (
        parsed.scheme not in ({"http", "https"} if local else {"https"})
        or not parsed.hostname
        or parsed.username
        or parsed.password
        or not parsed.path.startswith("/confirm/")
    ):
        raise CliError("grcHero sent an invalid confirmation link.")
    return str(value)


def _await_confirmation(url: str, token: str, organization_id: str, details: dict[str, Any]) -> str:
    """Show the confirmation link, wait for the person to answer it, return its ID.

    Decisions and administration from the CLI need the person to confirm that one request in
    the browser after signing in again. Nothing runs until they do.
    """
    confirmation = str(details.get("confirmation_id", ""))
    try:
        UUID(confirmation)
    except ValueError:
        raise CliError("grcHero asked for a confirmation without an ID.") from None
    link = _confirmation_link(details.get("confirm_url", ""))
    print(
        f"This needs your confirmation in the browser before it runs:\n  {link}",
        file=sys.stderr,
    )
    with contextlib.suppress(webbrowser.Error):
        webbrowser.open(link)
    if not confirmation_mode.wait:
        raise OAuthRequestError(
            "Waiting for confirmation in the browser. After confirming, run the same command "
            f"again with --confirmation {confirmation}.",
            "",
            "confirmation_required",
            {"confirmation_id": confirmation, "confirm_url": link},
            403,
        )
    print("Waiting for you to confirm…", file=sys.stderr)
    return _wait_until_confirmed(url, token, organization_id, confirmation)


def _wait_until_confirmed(url: str, token: str, organization_id: str, confirmation: str) -> str:
    base = url.split("/api/v1/", 1)[0]
    deadline = time.monotonic() + CONFIRMATION_WAIT_SECONDS
    while time.monotonic() < deadline:
        value = _request(
            f"{base}/api/v1/confirmations/{confirmation}",
            token=token,
            organization_id=organization_id,
        )
        state = value.get("state") if isinstance(value, dict) else None
        if state == "confirmed":
            return confirmation
        if state in {"declined", "expired", "used"}:
            raise CliError(f"Not done: the request was {state} in the browser.")
        time.sleep(CONFIRMATION_POLL_SECONDS)
    raise CliError("Not done: the request was not confirmed in time.")


def workspace_label(credentials: Credentials) -> str:
    """The workspace name, or a plain phrase when a token gave only its ID."""
    name = credentials.organization_name
    return "your workspace" if not name or name == credentials.organization_id else name


@dataclass(frozen=True)
class Credentials:
    api_url: str
    issuer_url: str
    client_id: str
    audience: str
    access_token: str
    expires_at: int
    organization_id: str
    organization_name: str
    # Where people open the workspace, when it differs from where the CLI calls the API: the
    # hosted MCP server calls grcHero inside the server but links people to the public address.
    app_url: str = ""

    @property
    def workspace_url(self) -> str:
        """The origin of links a person opens in the browser."""
        return self.app_url or self.api_url

    @property
    def is_api_token(self) -> bool:
        """grcHero API tokens act within explicit grants and cannot reach sign-in-only routes."""
        return self.access_token.startswith(API_TOKEN_PREFIX)


API_TOKEN_PREFIX = "grc_"
UPLOAD_TIMEOUT = 120


def credential_path() -> Path:
    configured = os.getenv("GRCHERO_CONFIG_DIR")
    root = Path(configured).expanduser() if configured else Path.home() / ".config" / "grchero"
    return root / "credentials.json"


_AGENT_LABEL = re.compile(r"[A-Za-z0-9 ._/()+:-]{1,60}")
# Set by `grchero mcp`: requests then come from the MCP server, driven by the AI agent.
_identity: dict[str, str] = {}


@dataclass
class RequestScope:
    """One request to the hosted MCP server (`grchero mcp --http`): the caller's own connection.

    While a scope is set, nothing reads the saved sign-in or the saved project, and the client
    and agent names belong to this request only. ``rejected`` records that grcHero refused the
    caller's token, so the server can answer 401 and the AI app can sign in again.
    """

    credentials: Credentials
    client: str = ""
    agent: str = ""
    rejected: bool = False


request_scope: ContextVar[RequestScope | None] = ContextVar("grchero_request_scope", default=None)


def identify(client: str, agent: str) -> None:
    """Name another client of this package (the MCP server) and the app driving it."""
    scope = request_scope.get()
    if scope is not None:
        scope.client, scope.agent = client, agent
        return
    _identity.update(client=client, agent=agent)


def client_headers() -> dict[str, str]:
    """Name this client, and the agent driving it, to grcHero.

    grcHero records them in its audit log and applies the workspace's agent setting; they
    never grant access. The agent comes from GRCHERO_AGENT, or is Claude Code when the CLI
    runs inside it (CLAUDECODE=1). Anything that is not a short printable name is left out.
    """
    scope = request_scope.get()
    if scope is not None:
        headers = {"X-Grchero-Client": scope.client or f"grchero/{__version__}"}
        agent = scope.agent
    else:
        headers = {"X-Grchero-Client": _identity.get("client") or f"grchero/{__version__}"}
        agent = _identity.get("agent") or os.getenv("GRCHERO_AGENT", "").strip()
        if not agent and os.getenv("CLAUDECODE") == "1":
            agent = "Claude Code"
    if _AGENT_LABEL.fullmatch(agent):
        headers["X-Grchero-Agent"] = agent
    return headers


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """grcHero and its sign-in server never redirect an API call. Following one would hand
    the sign-in token to wherever it points, so a redirect is an error, not a destination."""

    def redirect_request(self, *_args: Any, **_kwargs: Any) -> None:
        return None


urllib.request.install_opener(urllib.request.build_opener(_NoRedirect))


def _upload(url: str, path: Path | bytes, *, token: str, organization_id: str) -> dict[str, Any]:
    """POST one file as the raw request body, streamed, with the same error handling.

    Bytes are text this program wrote itself (an agent's report through `grchero mcp`); a path
    is a file the person chose and confirmed with `grchero evidence add`.
    """
    size = len(path) if isinstance(path, bytes) else path.stat().st_size
    with io.BytesIO(path) if isinstance(path, bytes) else path.open("rb") as stream:
        request = urllib.request.Request(
            url,
            data=stream,
            method="POST",
            headers={
                "Accept": "application/json",
                "User-Agent": "grcHero-CLI",
                "Content-Type": "application/octet-stream",
                "Content-Length": str(size),
                "Authorization": f"Bearer {token}",
                "X-Organization-ID": organization_id,
                **client_headers(),
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=UPLOAD_TIMEOUT) as response:
                result = json.loads(response.read(1_048_577))
        except urllib.error.HTTPError as cause:
            try:
                payload = json.loads(cause.read(65_537))
                error = payload.get("error", {}) if isinstance(payload, dict) else {}
                message = error.get("message", "") if isinstance(error, dict) else ""
            except (json.JSONDecodeError, UnicodeError, ValueError):
                message = ""
            raise OAuthRequestError(
                str(message) or "grcHero rejected the upload.", "", status=cause.code
            ) from None
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, UnicodeError):
            raise CliError(
                "Cannot reach grcHero. Check your connection and try again.", 1
            ) from None
    if not isinstance(result, dict):
        raise CliError("grcHero returned an invalid upload response.")
    return result


def _origin(value: str, label: str) -> str:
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
        raise CliError(f"{label} must be an HTTPS origin (HTTP is allowed only on loopback).")
    return value.rstrip("/")


def _request(
    url: str,
    *,
    data: dict[str, str] | None = None,
    json_body: dict[str, Any] | None = None,
    token: str = "",
    organization_id: str = "",
    method: str | None = None,
    limit: int = 1_048_576,
    timeout: int = DEFAULT_TIMEOUT,
    confirmation: str = "",
) -> dict[str, Any]:
    if data is not None and json_body is not None:
        raise ValueError("Choose form or JSON data, not both")
    body = (
        urllib.parse.urlencode(data).encode()
        if data is not None
        else json.dumps(json_body).encode()
        if json_body is not None
        else None
    )
    headers = {"Accept": "application/json", "User-Agent": "grcHero-CLI"}
    if data is not None:
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    if json_body is not None:
        headers["Content-Type"] = "application/json"
    if token:
        # Only grcHero receives a token; the sign-in server does not need these names.
        headers["Authorization"] = f"Bearer {token}"
        headers.update(client_headers())
    if organization_id:
        headers["X-Organization-ID"] = organization_id
    if (
        not confirmation
        and confirmation_mode.preset
        and token
        and method in {"POST", "PUT", "PATCH", "DELETE"}
    ):
        # A rerun with --confirmation: the one request that changes something carries it, once
        # the person has confirmed it. A different request is refused by grcHero.
        preset, confirmation_mode.preset = confirmation_mode.preset, ""
        confirmation = _wait_until_confirmed(url, token, organization_id, preset)
    if confirmation:
        headers["X-Grchero-Confirmation"] = confirmation
    request = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read(limit + 1)
            if len(raw) > limit:
                raise ValueError("response too large")
            # 204 No Content (for example, linking evidence) is a success with nothing to read.
            if response.status == 204 or not raw.strip():
                return {}
            result = json.loads(raw)
            # `null`: the request worked and there is nothing to tell.
            if result is None:
                return {}
        if not isinstance(result, dict) and not isinstance(result, list):
            raise ValueError
        return result  # type: ignore[return-value]
    except urllib.error.HTTPError as cause:
        scope = request_scope.get()
        if cause.code == 401 and token and scope is not None:
            scope.rejected = True
        api_code = ""
        details: dict[str, Any] = {}
        try:
            payload = json.loads(cause.read(65_537))
            code = payload.get("error", "") if isinstance(payload, dict) else ""
            if isinstance(code, dict):
                message = code.get("message", "")
                api_code = str(code.get("code", ""))
                details = code.get("details") if isinstance(code.get("details"), dict) else {}
            else:
                message = (
                    payload.get("error_description", code) if isinstance(payload, dict) else ""
                )
        except (json.JSONDecodeError, UnicodeError, ValueError):
            code = ""
            message = ""
        if api_code == "confirmation_required" and token and not confirmation:
            confirmed = _await_confirmation(url, token, organization_id, details)
            return _request(
                url,
                data=data,
                json_body=json_body,
                token=token,
                organization_id=organization_id,
                method=method,
                limit=limit,
                timeout=timeout,
                confirmation=confirmed,
            )
        raise OAuthRequestError(
            str(message) or "grcHero rejected the authentication request.",
            code if isinstance(code, str) else "",
            api_code,
            details,
            cause.code,
        ) from None
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, UnicodeError, ValueError):
        raise CliError("Cannot reach grcHero. Check your connection and try again.", 1) from None


def _save(credentials: Credentials) -> None:
    path = credential_path()
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.parent.chmod(stat.S_IRWXU)
    descriptor, temporary_name = tempfile.mkstemp(prefix=".credentials-", dir=path.parent)
    temporary = Path(temporary_name)
    try:
        os.fchmod(descriptor, stat.S_IRUSR | stat.S_IWUSR)
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            json.dump(credentials.__dict__, stream, indent=2)
            stream.write("\n")
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def _issuer_for(token: str) -> str:
    """API tokens never talk to the identity provider, so they need no issuer URL."""
    configured = os.getenv("GRCHERO_ISSUER_URL", "")
    if token.startswith(API_TOKEN_PREFIX) and not configured:
        return ""
    return _origin(configured, "Issuer URL")


def load_credentials() -> Credentials:
    scope = request_scope.get()
    if scope is not None:
        return scope.credentials
    environment_token = os.getenv("GRCHERO_API_TOKEN", "") or os.getenv("GRCHERO_ACCESS_TOKEN", "")
    if environment_token:
        organization_id = os.getenv("GRCHERO_ORGANIZATION_ID", "")
        try:
            UUID(organization_id)
        except ValueError:
            raise CliError("GRCHERO_ORGANIZATION_ID must be a valid workspace UUID.") from None
        return Credentials(
            # A release already knows its server, so CI needs only the token and workspace.
            api_url=_origin(
                os.getenv("GRCHERO_API_URL", "") or deployment_defaults().get("api_url", ""),
                "API URL",
            ),
            issuer_url=_issuer_for(environment_token),
            client_id=os.getenv("GRCHERO_CLIENT_ID", "environment"),
            audience=os.getenv("GRCHERO_AUDIENCE", "environment"),
            access_token=environment_token,
            expires_at=int(time.time()) + 60,
            organization_id=organization_id,
            organization_name=os.getenv("GRCHERO_ORGANIZATION_NAME", organization_id),
        )
    path = credential_path()
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        credentials = Credentials(**raw)
    except (OSError, TypeError, ValueError, json.JSONDecodeError):
        raise CliError("Sign in first with `grchero login`.") from None
    if credentials.expires_at <= int(time.time()) + 30:
        raise CliError("Your grcHero session expired. Run `grchero login` again.")
    _origin(credentials.api_url, "API URL")
    _origin(credentials.issuer_url, "Issuer URL")
    try:
        UUID(credentials.organization_id)
    except ValueError:
        raise CliError("Saved workspace is invalid. Run `grchero login` again.") from None
    return credentials


def _organizations(credentials: Credentials) -> list[dict[str, Any]]:
    value = _request(f"{credentials.api_url}/api/v1/organizations", token=credentials.access_token)
    if not isinstance(value, list):
        raise CliError("grcHero returned an invalid workspace list.")
    return [item for item in value if isinstance(item, dict)]


def login(
    api_url: str,
    issuer_url: str,
    client_id: str,
    audience: str,
    organization: str = "",
) -> Credentials:
    api_url = _origin(api_url, "API URL")
    issuer_url = _origin(issuer_url, "Issuer URL")
    if not client_id or not audience:
        raise CliError("CLI client ID and audience are required.")
    scope = f"openid email profile urn:zitadel:iam:org:project:id:{audience}:aud"
    device = _request(
        f"{issuer_url}/oauth/v2/device_authorization",
        data={"client_id": client_id, "scope": scope},
        method="POST",
    )
    try:
        device_code = str(device["device_code"])
        user_code = str(device["user_code"])
        verification_uri = str(device["verification_uri"])
        complete = str(device.get("verification_uri_complete", verification_uri))
        expires_at = time.monotonic() + min(int(device.get("expires_in", 300)), 900)
        interval = max(2, min(int(device.get("interval", 5)), 15))
    except (KeyError, TypeError, ValueError):
        raise CliError("The identity service returned an invalid login response.") from None
    # Flushed at once: an agent running this without a terminal must see the code to pass on.
    print(f"Open {verification_uri} and enter code {user_code}.", flush=True)
    if not webbrowser.open(complete):
        print("The browser did not open automatically. Use the link above.")
    token: dict[str, Any] | None = None
    while time.monotonic() < expires_at:
        time.sleep(interval)
        try:
            token = _request(
                f"{issuer_url}/oauth/v2/token",
                data={
                    "grant_type": DEVICE_GRANT,
                    "device_code": device_code,
                    "client_id": client_id,
                },
                method="POST",
            )
            break
        except CliError as cause:
            oauth_error = cause.oauth_error if isinstance(cause, OAuthRequestError) else ""
            if oauth_error == "authorization_pending":
                continue
            if oauth_error == "slow_down":
                interval = min(interval + 5, 20)
                continue
            if oauth_error == "access_denied":
                raise CliError("Sign-in was cancelled.") from None
            raise
    if token is None:
        raise CliError("Sign-in expired. Run `grchero login` again.")
    try:
        access_token = str(token["access_token"])
        token_expires_at = int(time.time()) + int(token["expires_in"])
    except (KeyError, TypeError, ValueError):
        raise CliError("The identity service returned an invalid token response.") from None
    partial = Credentials(
        api_url, issuer_url, client_id, audience, access_token, token_expires_at, "", ""
    )
    workspaces = _organizations(partial)
    if not workspaces:
        webbrowser.open(f"{api_url}/onboarding")
        raise CliError("Finish workspace setup in the browser, then run `grchero login` again.")
    selected = choose_workspace(workspaces, organization)
    credentials = partial.__class__(
        **{
            **partial.__dict__,
            "organization_id": str(selected["id"]),
            "organization_name": str(selected.get("name", "Workspace")),
        }
    )
    _save(credentials)
    return credentials


def choose_workspace(workspaces: list[dict[str, Any]], organization: str | None) -> dict[str, Any]:
    """The workspace `--organization` names (ID, slug, or a name only one has, in any case),
    the only one, or the one the person picks. Without a terminal to ask, say how to name it."""
    names = ", ".join(str(item.get("name", item.get("id"))) for item in workspaces)
    if organization:
        exact = [
            item
            for item in workspaces
            if str(item.get("id")) == organization or item.get("slug") == organization
        ]
        wanted = organization.strip().casefold()
        named = [item for item in workspaces if str(item.get("name", "")).casefold() == wanted]
        matches = exact or named
        if len(matches) > 1:
            raise CliError("More than one workspace has that name. Use its slug or ID.")
        if not matches:
            raise CliError(f"No workspace of yours is called that. Yours: {names}.")
        return matches[0]
    if len(workspaces) == 1:
        return workspaces[0]
    print("Choose a workspace:")
    for index, item in enumerate(workspaces, 1):
        print(f"  {index}. {item.get('name', item.get('id', 'Workspace'))}")
    try:
        choice = int(input("Workspace number: "))
        if choice < 1:
            raise IndexError
        return workspaces[choice - 1]
    except (ValueError, IndexError, EOFError):
        raise CliError(
            f"No workspace was chosen. Name one with `grchero login --organization NAME`. "
            f"Yours: {names}."
        ) from None


def logout() -> None:
    path = credential_path()
    try:
        path.unlink()
    except FileNotFoundError:
        pass
    except OSError as cause:
        raise CliError("Cannot remove the saved grcHero session.") from cause


def authorize_scan(cli_version: str) -> dict[str, Any]:
    credentials = load_credentials()
    value = _request(
        f"{credentials.api_url}/api/v1/cli/scan-authorizations",
        json_body={"request_id": str(uuid4()), "cli_version": cli_version},
        token=credentials.access_token,
        organization_id=credentials.organization_id,
        method="POST",
    )
    if not isinstance(value, dict) or value.get("allowed") is not True:
        raise CliError("This workspace cannot start a CLI scan.")
    return value
