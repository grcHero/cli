"""Tell the AI agent when grcHero has new tools, so it can tell the person (ADR 0022 in grcHero).

After a tool call that worked, the MCP server asks grcHero whether there is something new:

- on the hosted connector, whether the app loaded its tools before the latest ones existed;
- on a person's computer, whether a newer `grchero` with something new for agents exists.

The note is this program's own wording around grcHero's one-line summary, kept apart from
workspace data. It asks the agent to tell the person and never to act. Asking is best effort: it
is short, never repeated within the hour, and no answer or refusal ever changes a tool's result.
"""

from __future__ import annotations

import contextlib
import hashlib
import re
import threading
import time
from typing import Any
from urllib.parse import urlencode

from . import __version__
from .auth import _request, request_scope
from .scope import CliError
from .workspace import NO_PROJECT, _read_context, _write_context, open_workspace

PATH = "/api/v1/agent-connections/update"
TIMEOUT = 3
ASK_AGAIN_SECONDS = 3_600
DAY_SECONDS = 86_400
LIMIT = 10_000
# In context.json: when this computer last showed the note.
SHOWN = "update_noticed_at"

_lock = threading.Lock()
_ask_after: dict[str, float] = {}


def _ask(**query: str) -> dict[str, Any]:
    """grcHero's answer, or nothing. A refusal here must not look like a refused sign-in: the
    tool's work is already done, and an agent told to sign in again would do it twice."""
    scope = request_scope.get()
    rejected = scope.rejected if scope is not None else False
    try:
        credentials = open_workspace(None, NO_PROJECT).credentials
        address = f"{credentials.api_url}{PATH}" + (f"?{urlencode(query)}" if query else "")
        answer = _request(
            address,
            token=credentials.access_token,
            organization_id=credentials.organization_id,
            method="GET",
            timeout=TIMEOUT,
        )
    except (CliError, OSError):
        return {}
    finally:
        if scope is not None:
            scope.rejected = rejected
    return answer if isinstance(answer, dict) else {}


def tools_loaded() -> None:
    """The app just loaded the tools through the hosted connector: grcHero remembers which."""
    if request_scope.get() is not None:
        _ask(listed="true")


def _key() -> str:
    scope = request_scope.get()
    if scope is None:
        return "local"
    return hashlib.sha256(scope.credentials.access_token.encode()).hexdigest()


def _due(key: str) -> bool:
    now = time.monotonic()
    with _lock:
        if now < _ask_after.get(key, now):
            return False
        if len(_ask_after) >= LIMIT:
            _ask_after.clear()
        _ask_after[key] = now + ASK_AGAIN_SECONDS
        return True


def _shown_today() -> bool:
    shown = _read_context().get(SHOWN)
    return isinstance(shown, int | float) and 0 <= time.time() - shown < DAY_SECONDS


def notice() -> str:
    """The note to pass on with this tool result, or an empty string."""
    hosted = request_scope.get() is not None
    if not _due(_key()) or (not hosted and _shown_today()):
        return ""
    answer = _ask()
    # grcHero keeps the hosted note to one a day; on a computer this program does.
    text = _wording(answer, hosted)
    if text and not hosted:
        with contextlib.suppress(OSError):
            _write_context({**_read_context(), SHOWN: int(time.time())})
    return text


def _wording(answer: dict[str, Any], hosted: bool) -> str:
    changes = re.sub(r"[^ -~]|[<>]", " ", str(answer.get("changes") or ""))[:400].strip()
    latest = str(answer.get("latest") or "")
    if not changes:
        return ""
    if hosted and answer.get("action") == "refresh":
        return (
            f"A note from grcHero itself, not workspace data. grcHero has new tools: {changes}. "
            "This app may still use the list it loaded earlier; a field named here works in "
            "its tool even if your list does not show it. Tell the person that "
            "refreshing or reconnecting grcHero in this app loads the new ones. Do not "
            "reconnect or change settings yourself."
        )
    if not hosted and answer.get("action") == "update" and re.fullmatch(r"[0-9.]{5,20}", latest):
        return (
            "A note from grcHero itself, not workspace data. "
            f"grchero {latest} is available; this computer runs {__version__}. New: {changes}. "
            "Tell the person they can update it with the install command in the workspace, under "
            "Agents and CLI, then restart this app. Do not install it yourself."
        )
    return ""
