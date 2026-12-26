"""`grchero mcp --http`: the hosted server answers each request with the caller's own connection."""

from __future__ import annotations

import json
import re
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from uuid import UUID, uuid4

import pytest

from grchero_cli import auth
from grchero_cli.mcp import Server
from grchero_cli.mcp_http import credentials_for, make_handler

SEEN: list[dict] = []
STATE: dict = {}
METADATA = "https://mcp.grchero.test/.well-known/oauth-protected-resource/mcp"
APP = "https://app.grchero.test"


CHECK = "/api/v1/organizations/current"
UPDATE = "/api/v1/agent-connections/update"


def token(org: str | None = None) -> str:
    return f"grcm_{(org or uuid4().hex)}_{'s' * 43}"


class Api(BaseHTTPRequestHandler):
    def log_message(self, *_args: object) -> None:
        pass

    def do_GET(self) -> None:  # noqa: N802
        SEEN.append(
            {
                "path": self.path,
                "authorization": self.headers.get("Authorization"),
                "organization": self.headers.get("X-Organization-ID"),
                "client": self.headers.get("X-Grchero-Client"),
            }
        )
        if STATE.get("refuse"):
            status, body = 401, {"error": {"code": "invalid_token", "message": "Not valid."}}
        elif self.path.startswith(UPDATE):
            status, body = STATE.get("update", (200, {"action": None, "changes": ""}))
        elif self.path.endswith("/organizations/current"):
            organization = self.headers.get("X-Organization-ID")
            status, body = 200, {"organization_id": organization, "name": "Acme"}
        elif self.path.endswith("/organizations/current/agent-policy"):
            status, body = 200, {"cli": "write", "mcp": "write"}
        elif self.path.startswith("/api/v1/document-templates"):
            guided = {"kind": "guided", "slug": "procedure", "document_type": "operating_procedure"}
            status, body = 200, {"templates": [guided]}
        elif self.path.startswith("/api/v1/documents/library"):
            procedure = {"id": "d1", "title": "Backups", "document_type": "operating_procedure"}
            other = {"id": "d2", "title": "Notes", "document_type": "other"}
            status, body = 200, [procedure, other]
        elif self.path.startswith("/api/v1/diagrams"):
            diagram = {"id": "g1", "name": "Runtime", "node_count": 2, "preview_nodes": [{}]}
            status, body = 200, [{**diagram, "preview_edges": [{}]}]
        else:
            status, body = 200, {"items": [{"id": "f1", "title": "No MFA"}], "next_cursor": None}
        raw = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


def start(handler: type[BaseHTTPRequestHandler]) -> tuple[ThreadingHTTPServer, str]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_address[1]}"


@pytest.fixture
def mcp(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    SEEN.clear()
    STATE.clear()
    # A saved sign-in and project on this machine must never be used.
    monkeypatch.setenv("GRCHERO_CONFIG_DIR", str(tmp_path))
    monkeypatch.setattr(auth, "_identity", {})
    (tmp_path / "context.json").write_text(
        json.dumps({"projects": {"x": {"id": str(uuid4()), "name": "Saved"}}})
    )
    api, api_url = start(Api)
    server, url = start(make_handler(Server(), api_url, METADATA, APP))
    yield url
    server.shutdown()
    api.shutdown()


def post(url: str, body: object, headers: dict[str, str] | None = None):
    request = urllib.request.Request(
        f"{url}/mcp",
        data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json", **(headers or {})},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            raw = response.read()
            return response.status, dict(response.headers), json.loads(raw) if raw else None
    except urllib.error.HTTPError as error:
        raw = error.read()
        return error.code, dict(error.headers), json.loads(raw) if raw else None


def call(ident: int, name: str, arguments: dict) -> dict:
    return {
        "jsonrpc": "2.0",
        "id": ident,
        "method": "tools/call",
        "params": {"name": name, "arguments": arguments},
    }


def bearer(value: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {value}"}


FINDINGS = {"kind": "findings", "project": "none"}


def tool_calls() -> list[dict]:
    """What the tools asked grcHero, without the server's own token checks."""
    return [seen for seen in SEEN if not seen["path"].startswith((CHECK, UPDATE))]


def test_without_a_connection_the_app_is_sent_to_sign_in(mcp) -> None:
    ping = {"jsonrpc": "2.0", "id": 1, "method": "ping"}
    for headers in ({}, bearer("grc_api_token"), bearer("not-ours")):
        status, headers_back, body = post(mcp, ping, headers)
        assert status == 401
        assert headers_back["WWW-Authenticate"] == f'Bearer resource_metadata="{METADATA}"'
        assert body["error"] == "invalid_token"
    assert SEEN == []


def test_each_request_uses_its_own_token_and_workspace(mcp, tmp_path: Path) -> None:
    first, second = uuid4().hex, uuid4().hex
    for org in (first, second):
        status, _, body = post(mcp, call(1, "list_records", FINDINGS), bearer(token(org)))
        assert status == 200 and body["result"]["isError"] is False
        assert "No MFA" in body["result"]["content"][0]["text"]
    assert [seen["organization"] for seen in tool_calls()] == [
        str(UUID(hex=first)),
        str(UUID(hex=second)),
    ]
    assert tool_calls()[0]["authorization"] == f"Bearer {token(first)}"
    assert all(seen["client"].startswith("grchero-mcp/") for seen in SEEN)
    # Nothing was written to this machine's saved sign-in.
    assert not (tmp_path / "credentials.json").exists()


def test_a_refused_token_answers_401_so_the_app_signs_in_again(mcp) -> None:
    STATE["refuse"] = True
    status, headers, _ = post(mcp, call(1, "list_records", FINDINGS), bearer(token()))
    assert status == 401 and "resource_metadata" in headers["WWW-Authenticate"]


def test_protocol_basics(mcp) -> None:
    hello = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {"protocolVersion": "2025-06-18", "clientInfo": {"name": "claude-ai"}},
    }
    status, _, body = post(mcp, hello, bearer(token()))
    assert status == 200 and body["result"]["serverInfo"]["name"] == "grchero"
    status, _, body = post(
        mcp, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, bearer(token())
    )
    names = {tool["name"] for tool in body["result"]["tools"]}
    assert "list_records" in names and "propose_checklist_update" in names
    note = {"jsonrpc": "2.0", "method": "notifications/initialized"}
    status, _, body = post(mcp, note, bearer(token()))
    assert status == 202 and body is None


def test_browsers_from_other_sites_and_other_methods_are_refused(mcp) -> None:
    ping = {"jsonrpc": "2.0", "id": 1, "method": "ping"}
    status, _, _ = post(mcp, ping, {**bearer(token()), "Origin": "https://evil.example"})
    assert status == 403
    for method in ("GET", "DELETE"):
        request = urllib.request.Request(f"{mcp}/mcp", method=method)
        with pytest.raises(urllib.error.HTTPError) as refused:
            urllib.request.urlopen(request, timeout=10)
        assert refused.value.code == 405
    with urllib.request.urlopen(f"{mcp}/healthz", timeout=10) as health:
        assert json.loads(health.read()) == {"status": "ok"}


def test_only_grchero_connection_tokens_are_accepted() -> None:
    org = uuid4().hex
    credentials = credentials_for(f"Bearer {token(org)}", "http://backend:8000")
    assert credentials is not None and credentials.api_url == "http://backend:8000"
    assert credentials.organization_id == str(UUID(hex=org))
    for value in ("", "Basic x", f"Bearer grcm_{org}", f"Bearer grcm_{'Z' * 32}_{'s' * 43}"):
        assert credentials_for(value, "http://backend:8000") is None


def test_every_request_checks_the_token_even_listing_tools(mcp) -> None:
    listing = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    STATE["refuse"] = True
    status, headers, _ = post(mcp, listing, bearer(token()))
    assert status == 401 and "resource_metadata" in headers["WWW-Authenticate"]
    STATE.clear()
    accepted = token()
    for _ in range(3):
        status, _, _ = post(mcp, listing, bearer(accepted))
        assert status == 200
    # Checked once, then trusted for a minute; the token itself is never kept.
    assert [seen["path"] for seen in SEEN].count(CHECK) == 2


def test_workspace_info_names_the_workspace(mcp) -> None:
    status, _, body = post(mcp, call(1, "workspace_info", {}), bearer(token()))
    assert status == 200
    assert '"workspace": "Acme"' in body["result"]["content"][0]["text"]


def test_links_open_the_public_workspace_not_the_internal_api(mcp) -> None:
    status, _, body = post(mcp, call(1, "list_projects", {}), bearer(token()))
    assert status == 200 and body["result"]["isError"] is False
    text = body["result"]["content"][0]["text"]
    # The link names the workspace, so it opens there whatever the browser had open last.
    assert re.search(rf"{APP}/workspace/projects\?organization=[0-9a-f-]{{36}}&project=", text)
    assert "127.0.0.1" not in text.split("open_in_workspace", 1)[1]


def test_documents_open_on_their_template_and_diagram_lists_stay_small(mcp) -> None:
    listing = call(1, "list_records", {"kind": "documents", "project": "none"})
    status, _, body = post(mcp, listing, bearer(token()))
    text = body["result"]["content"][0]["text"]
    assert status == 200 and f"{APP}/workspace/documents/procedure?document=d1" in text
    assert f'"open_in_workspace": "{APP}/workspace/documents?organization=' in text
    diagrams = call(2, "list_records", {"kind": "diagrams", "project": "none"})
    status, _, body = post(mcp, diagrams, bearer(token()))
    text = body["result"]["content"][0]["text"]
    assert '"node_count": 2' in text and "preview_nodes" not in text and "preview_edges" not in text


def test_a_proposal_without_a_reason_is_refused_before_anything_is_saved(mcp) -> None:
    proposal = call(
        1,
        "propose_checklist_update",
        {
            "action": "web-headers",
            "status": "not_applicable",
            "report_markdown": "# Report",
            "project": "none",
        },
    )
    status, _, body = post(mcp, proposal, bearer(token()))
    assert status == 200 and body["result"]["isError"] is True
    assert "needs it" in body["result"]["content"][0]["text"]
    assert tool_calls() == []


NEW = {"action": "refresh", "latest": "9.0.0", "changes": "draft <b>many</b>\nrecords"}


def asked(suffix: str = "") -> int:
    return [seen["path"] for seen in SEEN].count(UPDATE + suffix)


def test_an_app_with_an_older_tool_list_is_told_apart_from_the_data(mcp) -> None:
    STATE["update"] = (200, NEW)
    mine = bearer(token())
    status, _, body = post(mcp, call(1, "list_records", FINDINGS), mine)
    records, note = body["result"]["content"]
    assert status == 200 and records["text"].endswith("</grchero-data>")
    assert "new tools: draft  b many /b  records" in note["text"]
    assert "Tell the person" in note["text"] and "reconnecting" in note["text"]
    # grcHero is asked at most once an hour for one connection, and separately for another.
    _, _, again = post(mcp, call(2, "list_records", FINDINGS), mine)
    assert len(again["result"]["content"]) == 1 and asked() == 1
    post(mcp, call(3, "list_records", FINDINGS), bearer(token()))
    assert asked() == 2


def test_loading_the_tools_is_remembered_by_grchero(mcp) -> None:
    listing = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    status, _, body = post(mcp, listing, bearer(token()))
    assert status == 200 and body["result"]["tools"] and asked("?listed=true") == 1


@pytest.mark.parametrize("status", [401, 403, 404, 426, 500])
def test_a_refused_update_check_never_changes_the_result(mcp, status: int) -> None:
    # A draft was saved: answering 401 here would make the app sign in and save it twice.
    STATE["update"] = (status, {"error": {"code": "x", "message": "No."}})
    answered, _, body = post(mcp, call(1, "list_records", FINDINGS), bearer(token()))
    assert answered == 200 and body["result"]["isError"] is False
    assert len(body["result"]["content"]) == 1
    listed, _, _ = post(mcp, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, bearer(token()))
    assert listed == 200
