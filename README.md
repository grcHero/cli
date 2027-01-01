# grcHero CLI

Review selected project files locally with deterministic security checks. A grcHero account and workspace authorization are required before each scan. Source files remain local; the authorization request contains no source, paths, findings or file hashes.

Python 3.11 or newer is required. The scanner itself has no third-party runtime dependencies.

## Install

```bash
# macOS and Linux
curl -fsSL https://grchero.dev/install.sh | sh
# Windows PowerShell
irm https://grchero.dev/install.ps1 | iex

grchero login
```

The installer needs no Python setup or administrator rights, checks every download against
its published SHA-256 sum and re-running it updates. Release builds already know where to
sign in, so `grchero login` takes no options. The installer and release files are served by
the grcHero deployment, not GitHub (grcHero ADR 0014).

### Verify a release

Each release's `SHA256SUMS` is signed with [minisign](https://jedisct1.github.io/minisign/).
The installer checks it where it can (minisign, or OpenSSL on macOS and Linux), but it comes
from the same server as the files, so for a sensitive machine or a CI image check the release
yourself with this key, which you got from GitHub rather than from that server:

```text
RWQ5Vt6y2ka+SfiqHO2p58I1bwqUvRGlyTwFpz4dqu/0/iS2Ii+9yc3l
```

```bash
curl -fsSLO https://grchero.dev/cli/SHA256SUMS
curl -fsSLO https://grchero.dev/cli/SHA256SUMS.minisig
minisign -Vm SHA256SUMS -P RWQ5Vt6y2ka+SfiqHO2p58I1bwqUvRGlyTwFpz4dqu/0/iS2Ii+9yc3l
sha256sum --ignore-missing -c SHA256SUMS   # after downloading the file you want
```

Key ID `49BE46DAB2DE5639`. A change of key will be announced here and in the grcHero
documentation before releases are signed with it.

### From source (contributors)

```bash
git clone https://github.com/grcHero/cli.git
cd cli
python3 -m venv .venv
. .venv/bin/activate
python -m pip install .
grchero doctor
```

On Windows PowerShell, activate with `.venv\Scripts\Activate.ps1`. A source install has no
built-in sign-in values: pass them to `grchero login` as shown below.

## First review

```bash
# Source installs only; an installed release needs just `grchero login`
grchero login \
  --api-url https://app.example.com \
  --issuer https://auth.example.com \
  --client-id '<native device client ID>' \
  --audience '<grcHero project ID>'
grchero scan /path/to/project --dry-run
grchero scan /path/to/project
grchero scan /path/to/project --output review.json --fail-on medium
grchero report review.json
grchero rules
```

Login uses OAuth 2.0 Device Authorization in the browser. The access token is
written to the user-only CLI configuration file. Run `grchero logout` to remove
it, or `grchero whoami` to see the selected workspace. Expired sessions require a
new login. Production distributions will provide the trusted endpoint and client
configuration; explicit flags keep development and self-hosted installations clear.

CI should use a grcHero API token: create a service token under Settings, API tokens
with the "Command line scans" permission, then provide `GRCHERO_API_TOKEN`,
`GRCHERO_ORGANIZATION_ID` and `GRCHERO_API_URL` through its secret store. No issuer URL
is needed. A token can run scans and `whoami`; `submit` needs a signed-in person and
refuses a token. Mask the token and never commit it. `GRCHERO_ACCESS_TOKEN` with
`GRCHERO_ISSUER_URL` still works for a signed-in user's access token.

The default scope includes Dockerfiles (`Dockerfile`, `*.Dockerfile`, `Dockerfile.*`) and GitHub Actions workflows. Environment and source files require an explicit `--include`, for example `--include 'src/auth.ts'`. A `.grchero.json` at the project root can hold repeatable `include` and `exclude` arrays. Patterns use Python `fnmatch`, not gitignore semantics; exclusions always win.

Limits: 40 files, 256 KiB per file, 1 MiB total UTF-8 text, and 100 observations. Symlinks and common dependency/generated directories are skipped. The scanner does not execute project code or install project dependencies.

## More commands

```bash
# Code scanning: SARIF for GitHub and other tools; fail only on new observations
grchero scan . --format sarif > grchero.sarif
grchero scan . --baseline baseline.json --fail-on medium

# Your assigned work from the workspace
grchero work

# Add a file as evidence for a control (unreviewed until a person reviews it)
grchero evidence add test-results.pdf --control CC6.1 --note "Nightly test run"
```

## Workspace commands

Work in your grcHero workspace as `grchero <area> <verb>`, like `gh`. `grchero help` lists every
command and `grchero COMMAND --help` its options.

| Area               | Verbs                                                                                            |
| ------------------ | ------------------------------------------------------------------------------------------------ |
| `org`              | `list`, `view`, `use`                                                                            |
| `project`          | `list`, `view`, `create`, `use`                                                                  |
| `inbox`            | `list`, `read`                                                                                   |
| `finding`          | `list`, `view`, `create`, `edit`, `start`, `submit`, `reopen`, `close`, `decide`                 |
| `risk`             | `list`, `view`, `create`                                                                         |
| `evidence`         | `list`, `search`, `link`, `add`                                                                  |
| `evidence-request` | `list`, `view`, `create`, `submit`, `decide`                                                     |
| `exception`        | `list`, `view`, `create`, `submit`, `withdraw`, `approve`, `reject`, `revoke`                    |
| `change`           | `list`, `view`, `create`, `submit`, `approve`, `reject`, `implement`, `issue`, `close`, `cancel` |
| `asset`            | `list`, `view`, `create`, `edit`                                                                 |
| `control`          | `list`, `view`, `create`, `evidence`                                                             |
| `framework`        | `list`, `requirements`                                                                           |
| `vendor`           | `list`, `view`, `create`                                                                         |
| `vendor-review`    | `list`, `view`, `decide`                                                                         |
| `document`         | `list`, `view`, `versions`                                                                       |
| `document-review`  | `list`, `view`, `decide`, `publish`                                                              |
| `questionnaire`    | `list`, `questions`                                                                              |
| `audit`            | `list`, `create`, `findings`, `summary` (`assessment` is the earlier name)                       |
| `access-review`    | `list`, `view`, `start`, `decide`, `complete`                                                    |
| `incident`         | `list`, `view`, `create`, `investigate`, `contain`, `resolve`, `reopen`, `note`, `decide`        |
| `continuity`       | `list`, `create`, `exercises`, `exercise`                                                        |
| `privacy`          | `list`, `create`, `processors`                                                                   |
| `member`           | `list`, `invite`, `role`, `remove`                                                               |
| `token`            | `list`, `revoke`                                                                                 |
| `agents`           | `view`, `set`                                                                                    |

```bash
grchero project use "Customer portal"      # later commands use this project
grchero finding list --mine
grchero change create --title "Release 2.4" --type release --risk medium \
  --summary "New billing page" --release v2.4.0 --env production
grchero change submit ID
grchero exception approve ID --note "Reviewed with the owner"   # confirmed in the browser
```

- **Workspace and project.** `grchero org use` switches your sign-in to another of your
  workspaces; `grchero project use` saves a default project for the workspace (in
  `context.json` next to your credentials: IDs and names only). `--org` and `--project` override
  them for one command, and `--project none` acts on the whole workspace.
- **Versions.** Workflow verbs read the record and send its current version, so a change made in
  the meantime is refused, never overwritten. `--version N` acts only if the record is still the
  version you reviewed.
- **Owners.** New exceptions and change records are owned by you unless `--owner` names someone.
- **Drafts.** New records start as drafts; nothing is approved until a person decides.
- **Reviews.** A review decision answers the newest submission, so an older one is never
  accepted by mistake.
- **Administration.** Members, tokens, the agent setting and access reviews need your browser
  confirmation and are never open to agents. Create API tokens in the workspace, so a secret is
  never printed in a terminal; invitation links go by email and are never printed either.
- **Everything else.** Anything without a named command (diagrams, questionnaire answers, trust
  center sharing, integrations, billing) is reachable with `grchero api`.

## Dependency check

```bash
grchero deps                      # the current folder
grchero deps path/to/project --fail-on high
grchero deps . --format sarif > deps.sarif
grchero deps . --output deps.json # JSON report, never overwrites
```

`grchero deps` reads exact versions from lockfiles: `package-lock.json`,
`npm-shrinkwrap.json`, `yarn.lock` (v1 and Berry), `pnpm-lock.yaml`, `requirements*.txt`
(`name==version` pins only), `poetry.lock`, `uv.lock`, `Pipfile.lock`, `go.sum`,
`Cargo.lock`, `Gemfile.lock`, `composer.lock` and NuGet `packages.lock.json`. A
`package.json` without a lockfile is listed as "versions unknown" and skipped, never guessed.
Discovery follows the scan rules: no symlinks, dependency and build folders skipped, at most
200 lockfiles of 20 MiB each.

Only the first four hex characters of the SHA-256 of each normalized package name leave the
machine, grouped by ecosystem. grcHero returns every advisory in those buckets (OSV.dev data),
and the CLI keeps the ones for your packages and compares versions locally. Package names,
versions and lockfiles are never sent. When a version cannot be compared with an advisory's
data, the advisory is shown as possibly affected rather than dropped. Malicious packages are
always reported as critical.

`--fail-on low|medium|high|critical` exits `1` for advisories at or above that severity,
including possibly affected ones; advisories without a severity count only at `low`. The
check needs a signed-in workspace or API token, like `scan`. JSON output is
`{"schema_version": 1, "kind": "dependency-check", ...}`. A clean result means only that no
known advisory matched the locked versions.

## Reports and CI

`--format json` writes report schema version 1 to stdout. `--output FILE` creates a JSON report without overwriting an existing file. Reports include selected relative paths, applicable rule IDs, observations and file hashes; they exclude source text and detected credential values. A report may still reveal sensitive project information. Keep it private unless you deliberately choose to share it.

Exit codes: `0` completed below threshold, `1` observations at/above `--fail-on`, `2` invalid input or I/O, `130` interrupted. The threshold defaults to `none`.

There are ten narrow text heuristics (rules `2026.2`): credential-like assignments in environment or source files, dynamic evaluation, production debug settings, broad workflow permissions, privileged pull-request workflow events, Dockerfile user review and, since 0.13.0, three more. In an environment file, a variable whose name suggests a protection is switched off (`DISABLE_AUTH=true`, `CSRF_ENABLED=false`): only the name is read. In a source file you include, cross-origin access allowed from any site, and a file that declares routes (FastAPI, Flask or Express style) and names no authentication, session or permission check. The route check is a prompt to look: protection is often applied where the routes are mounted, which this check cannot see. A clean result means only that these rules found nothing in the selected files. It does not establish security or compliance.

## Workspace compatibility

The report's `schema_version` and `rules_version` are explicit so the grcHero API can validate observations without receiving source code. Each scan obtains a short server authorization for the selected workspace. Report upload remains a separate, explicit action: `grchero submit review.json [--project UUID] [--title TEXT]` previews the workspace, project, paths and observations, asks for confirmation (or `--yes`), then prints the draft URL. File hashes, source and detected values are never sent. Retrying the same command is safe because the import ID is derived from the workspace and content. Browser import still works, and nothing is uploaded unless you run `submit`. See [the report contract](docs/REPORT_FORMAT.md).

## Any API call

`grchero api METHOD PATH` calls any grcHero endpoint for the signed-in workspace and prints
the JSON, like `gh api`. Add text fields with `-f key=value`, typed ones with
`-F key=JSON`, or a whole body with `--input FILE`:

```bash
grchero api GET /exceptions
grchero api POST /exceptions/ID/decisions -f decision=approve -F expected_version=3
```

Reading and writing run at once. Anything that decides (approve, reject, close, publish) or
administers (members, tokens, settings) needs you to confirm that one request in the browser:
the CLI prints and opens a link, you check what it will do and sign in again, and the CLI then
repeats the identical request once. A declined or expired request does nothing. API tokens
cannot decide or administer.

Outside a terminal (scripts and agents), or with `--no-wait`, the CLI does not wait: it prints
the link, exits with code 3 and, with `--json`, prints the confirmation ID. After the person
confirms, run the same command again with `--confirmation ID`; the CLI waits until that
confirmation is answered and sends it with the request.

## AI agents (MCP)

`grchero mcp` serves your workspace to an AI agent, in Claude Desktop, Claude Code or an IDE,
over the Model Context Protocol on standard input and output. It uses your CLI sign-in.

```json
{ "mcpServers": { "grchero": { "command": "grchero", "args": ["mcp"] } } }
```

In Claude Code: `claude mcp add grchero -- grchero mcp`. Add `--read-only` to offer read tools
only.

- **Your workspace decides.** Agents may read and draft by default. An owner or admin can set
  "AI agents connected through MCP" in workspace Settings, AI agents, to off, read only or read
  and draft. Every request names the agent, for the audit log.
- **New tools.** When grcHero has new tools for agents, a tool result ends with a short note so
  the agent can tell you: at most one a day. Locally it says a newer `grchero` is available; on
  the hosted connector it says to refresh or reconnect the app. Nothing updates by itself. A
  version of `grchero` before 0.15.0 cannot show it.
- **Choose the project.** `grchero project use "Payments API"` sets the project the agent works
  in; each tool also takes `project`.
- **Read tools:** `workspace_info`, `search`, `list_records`, `get_record`, `my_work`,
  `list_projects`, `project_status`, `project_questions` (the questions that shape a project's
  checklist, with every choice), `list_checklist`, `get_checklist_action` (an action with
  the brief written for an agent, what is still missing on it and how earlier proposals for it
  were answered), `past_proposals` (checklist proposals a person accepted or dismissed, with
  the note they left for the agent), `waiting_for_a_person` (answers, proposals, diagrams and
  records an agent created that nobody has checked, each with its link), `document_templates` and `questionnaire_questions`.
  When grcHero has newer guidance for a project, `list_checklist` and `project_status` end with a
  note that says which actions it adds. A person reviews and uses it in the workspace; an agent
  cannot.
- **Draft tools:** every one leaves a draft for a person.
  - `propose_project_answers` answers a project's questions from what the agent sees in the
    code, with a reason for each. The answers wait: a person checks or changes them on "Check
    your answers" and uses them to build the checklist, or dismisses them.
  - `propose_checklist_update` proposes where a checklist action stands, with what was done,
    what is still missing and evidence. The action does not change: a person accepts or
    dismisses the proposal in the workspace. With anything missing it is saved as in progress
    and shown as incomplete.
  - Its answer, like `project_status`, suggests a next step where one is plain, such as the
    next open action or a project without assets. It never asks for incidents, risks or findings.
  - `propose_checklist_update` can suggest a day to look at the action again (`check_again_on`,
    `check_again_note`) for a fix that must be watched before it counts; it becomes the
    action's follow-up only when a person accepts the proposal.
  - `add_evidence_link` can mark a link as a code change (`code_change`: `open`, `merged` or
    `released`). grcHero never opens the link, so the state is shown as stated, not checked.
  - `propose_checklist_action` proposes an action the project's checklist is missing (a title,
    what to do, why and what done looks like). A person adds it, and it then counts like any
    action, or dismisses it.
  - `propose_checklist_update` can cite documents from `draft_document` (`document_ids`); each
    is recorded as a link back to the document.
  - `report_finding_work` reports what the agent did to fix a finding: a note, what it
    changed, how it checked the fix, what is still missing and evidence (a link to the pull
    request, a file, a report). The finding does not change: its owner accepts the report,
    which links the evidence, fills in the fix and how it was checked where those are empty and
    moves an open finding to in progress, or dismisses it. Review and closing stay with people.
    A newer report on the same finding becomes the one to decide; earlier ones stay on it.
    A report can also propose the affected asset (its id), the control (code or id) and a
    reviewer; accepting fills each only where the finding has none. `finding_people` lists who
    may review a finding (never its owner), so the agent asks you which one to name.
  - `add_evidence_file` stores a file the agent read itself (a screenshot, PDF, log or export,
    up to 5 MB) as evidence marked not reviewed. The agent sends the contents; the tool never
    opens a path. `restricted` keeps a file, such as a penetration test report, to the person
    until they name others. Only the workspace's evidence types are taken, never source code, grcHero
    scans the file for malware, and text that looks like a key or token is refused.
  - `save_agent_report` stores a report as a Markdown evidence file marked not reviewed, and
    `add_evidence_link` records an address (grcHero never opens it). `link_evidence` links
    evidence to a control.
  - `propose_diagram` hands over a Mermaid flowchart. It becomes a diagram only when a person
    opens it in the editor, where it is marked "AI draft, not reviewed".
  - `draft_audit` records an audit someone ran, internal or external (a penetration test, a
    compliance audit, a code review), with what it covers, who did it, the days and the stored
    report. `draft_finding` records one finding with the auditor's number and rating beside your
    own severity, the day it was found, affected assets, related incidents and risks, evidence
    and a suggested owner. A person completes the audit.
  - `report_retest` reports what the auditor said after testing a fix again. It waits until a
    person records it; the finding does not change before that.
  - `draft_risk`, `draft_asset`, `draft_control`, `draft_vendor`,
    `draft_change_record`, `draft_exception` and `draft_document` (from a guided template).
    grcHero marks each as written by an agent until a person checks it.
  - `draft_incident` records something observed as a detected incident, with when it happened,
    the assets it affects, related incidents and evidence. A person triages it and leads the
    response; the tool cannot progress or close it.
  - `draft_records` drafts up to 25 assets, incidents, audits or findings in one call, for example
    every finding in an audit report, and answers for each one. A likely duplicate (the same name, the same source file or,
    for incidents, the same incident number in the title) is held back rather than saved, so the agent can compare first; the single draft tools do the same. A finding is
    also compared by its number in the same audit, and an audit by its report.
  - `update_draft` corrects or adds to an asset, incident, audit or finding an agent drafted for the same
    person, only while nobody has checked or changed it and, for an incident, before the
    response starts. It can also name the draft's source file, once. Every change is in the
    audit log, and an incident's activity shows what changed.
  - `happened_at` takes a time with a timezone, or only the day (`2026-03-04`) when the time is
    not known.
  - `withdraw_evidence` takes back a file, report or link an agent added for the same person by
    mistake, only while nobody has checked it and nothing uses it. The history keeps that it was
    withdrawn. `withdraw_finding` does the same for a finding an agent drafted, while nobody has
    checked or changed it. They are the only things an agent can remove.
  - Drafts of records and documents take `source_file` and `source_sha256`: the name of the file a record
    comes from and its fingerprint. Only those are sent, never the file, and grcHero shows them
    as stated by the agent. `get_record` returns both as stored, so the agent can compare them with
    what it sent.
  - A draft's result says what can still be added (when it happened, the source file), so an app
    that loaded its tools before these fields existed can use them too.
  - `draft_questionnaire_answer` saves an answer marked AI-assisted. grcHero refuses it over
    an answer a person wrote, and while the questionnaire is with a reviewer or was accepted.
- **No decisions.** There is no tool to accept, approve, review, close, publish or
  administer, and none to delete your records: each record carries an `open_in_workspace` link for the person who decides.
- **No local files.** No tool reads a file from your computer or takes a path. An agent adds a
  file only by sending its contents to `add_evidence_file`, so the agent's own file
  permissions decide what it can read; `grchero evidence add FILE` stays the way to add a file
  yourself or anything over 5 MB. A report or file that looks like it holds a key or token is
  refused.
- **Held to its tools.** grcHero refuses any request from the MCP server that is not one its
  tools send, and limits how fast an agent may call it.
- **Records are data.** Results are marked as untrusted text for the app, long text is
  shortened, a result is at most 60,000 characters, and secret-looking fields are left out.
  Nothing is sent anywhere but your grcHero workspace, and a redirect is never followed.
- **Protocol.** MCP 2026-07-28 (no handshake) and the earlier versions back to 2024-11-05.

### Hosted connector

`grchero mcp --http` is the same server over HTTP, as grcHero runs it behind its "Connect your
AI agent" connector for chat apps such as claude.ai. People do not run it themselves: in the
workspace they add the connector's address to their AI app and sign in. Each `POST /mcp`
carries the person's own connection token and gets one JSON answer; the server keeps no session,
never reads a saved sign-in or project, and sends the token only to the grcHero API it was
started with (`GRCHERO_API_URL`). Links it gives people open the public workspace
(`GRCHERO_APP_URL`), not that internal address. Without a token, or when grcHero refuses it, it answers 401
with the protected resource metadata address (`GRCHERO_MCP_METADATA_URL`) so the app signs the
person in again. Every request's token is checked with grcHero first, even one that needs no
data such as listing the tools; a token that passed is trusted for a minute, kept only as a
digest in memory. Requests with a browser `Origin` are refused.

## Agents

AI agents can run the CLI like a person. Every request to grcHero names the client
(`grchero/VERSION`) and, when known, the agent driving it, so the workspace audit log and CLI
page show who acted and through what. Set `GRCHERO_AGENT` to name the agent, for example
`GRCHERO_AGENT="Release pipeline"`; inside Claude Code it is named automatically. These names
never grant access: owners choose in workspace Settings what agents may do (off, read only, or
read and draft). An agent can ask a person to confirm a decision, and never administers.

What an agent needs:

- `grchero help --json` describes every command: its arguments, choices, tier (read, write,
  decide, administer or local) and an example.
- `--json` on workspace commands prints the record or list exactly as grcHero returns it. On
  failure it prints `{"error": {"code", "message", "details"}, "exit_code"}` with grcHero's own
  error code.
- Exit codes are fixed: 0 done, 1 failed (grcHero refused the request or could not be reached),
  2 usage or local problem, 3 waiting for the person to confirm in the browser, 4 not allowed for
  this sign-in, role or agent setting.
- No command prompts outside a terminal.

## Development

```bash
python -m pip install -e '.[dev]'
python -m pytest
ruff check .
ruff format --check .
```

`python scripts/build_release.py --deployment values.json [--native]` builds the release
files (single-file app, native program with PyInstaller as a build tool, checksums and
manifest). `values.json` holds the deployment's public `api_url`, `issuer_url`, `client_id`
and `audience`. The `Release` workflow builds every platform on a `v*` tag, reading those
values from repository variables.

The scanner and report contract are maintained here. Backend integration should consume a pinned release and test rule parity before upgrading. See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).
