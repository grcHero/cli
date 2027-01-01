# Contributor instructions

Require a live grcHero account and workspace authorization before every scan,
including scope previews. Analysis still runs locally: never upload source files,
execute reviewed source or include detected credentials in terminal/JSON/SARIF output.
`grchero evidence add` uploads one file the person names, of a type the workspace accepts as
evidence (never source code or folders), after a preview and confirmation (`--yes` in CI). The
only other file upload is the MCP tool `add_evidence_file`: contents the agent sends itself (at
most `mcp.FILE_LIMIT`), never a path, named from what it shows plus a type the workspace accepts,
refused when the text looks like a credential. Both land as unreviewed evidence; never mark one
reviewed.
`grchero deps` sends only 4-hex-character prefixes of sha256(normalized package name),
grouped by ecosystem; never send package names, versions or lockfiles, and match
advisories to versions locally.
Every authenticated request to grcHero sends `X-Grchero-Client` and, when known,
`X-Grchero-Agent` (from `GRCHERO_AGENT`, or Claude Code when `CLAUDECODE=1`); never send them to
the sign-in server, and never treat them as a permission.
When grcHero answers `confirmation_required`, open only its `/confirm/` HTTPS link, wait for the
person's answer and repeat the identical request once with `X-Grchero-Confirmation`; never
confirm on the person's behalf. `grchero api` paths stay relative to the workspace API.
Workspace commands (`grchero <area> <verb>`) live in the `COMMANDS` catalog in
`grchero_cli/commands.py`, which builds both the parser and `grchero help --json`; never add one
outside it. Each command's tier must match grcHero's `action_tier()` for its request (the backend
lists every CLI call in `tests/test_agent_access.py`). Keep exit codes fixed (0 done, 1 failed, 2
usage, 3 waiting for confirmation, 4 not allowed), keep `--json` output as grcHero returns it,
strip control characters from server text in terminal output, and never prompt outside a
terminal. Workflow verbs send the record's current version; never retry a refused version.
`context.json` holds only workspace and project IDs and names, and when an update note was last
shown.
Area modules (`commands.py`, `assurance.py`, `operations.py`, `admin.py`) import only from
`catalog.py`. Never create API tokens from the CLI or print an invitation link or any other
secret grcHero returns. Review decisions answer the newest submission.
`grchero mcp` (`grchero_cli/mcp.py`) writes only protocol messages to stdout (everything else
to stderr), names itself `grchero-mcp/VERSION` with the app's name (from the handshake, or from
each request in MCP 2026-07-28), and never waits for a browser confirmation. No tool decides,
administers, reads a local file or takes an address to send data to, and none deletes except
`withdraw_evidence` and `withdraw_finding`, which take back only unchecked, unused evidence and
unchecked, unchanged findings an agent added for the same person (grcHero enforces that). Every draft tool
leaves something a person must accept: a checklist action is only ever proposed
(`POST .../proposals`), a diagram only proposed (`POST /diagram-proposals`), and records are
created as drafts or open. `update_draft` changes only an asset, incident, audit or finding an agent drafted for
the same person and nobody has checked; grcHero enforces that, so never work around a refusal.
A source file is a name and a fingerprint the agent states, never a path outside the project and
never the file. Every request a tool sends must be listed in grcHero's
`backend/app/agent_access/rules.py` (`MCP_REQUESTS`), or grcHero refuses it. Arguments are
checked against the tool's schema before anything is sent; every result is marked as untrusted
data with `<` escaped, secret-looking fields are left out and the size limits stay. HTTP
redirects are never followed (`auth._NoRedirect`), so the sign-in token goes only to the
configured grcHero address.
`grchero mcp --http` (`grchero_cli/mcp_http.py`) runs the same tools for grcHero's hosted
connector: each request runs in its own `auth.RequestScope` with the caller's `grcm_` token and
workspace, never the saved sign-in or project, keeps no session, refuses a browser `Origin`, and
answers 401 with the resource metadata address when there is no token or grcHero refuses it.
Never log a request's headers, and never let a tool see another request's scope.
Keep help, rule documentation and existing-report reading available without login.
Preserve bounded file reads, symlink exclusions, explicit source scope and
non-overwriting report creation.

The grcHero backend consumes this package's scanner from a pinned commit. Treat
scanner signatures, rule identifiers and report schema as integration contracts.
Document compatibility changes and run the CLI tests before publishing.

Use Conventional Commits. Before every push, review this file and the README for
necessary updates. Do not copy private application history, credentials, local
reports, or backend implementation into this public repository.
