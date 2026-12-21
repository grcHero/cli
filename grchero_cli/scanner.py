"""Bounded checks. Source text is discarded after this function returns."""

# ruff: noqa: E501

import hashlib
import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Protocol


class SelectedFile(Protocol):
    @property
    def path(self) -> str: ...

    @property
    def content(self) -> str: ...


@dataclass(frozen=True)
class Observation:
    rule_id: str
    title: str
    severity: str
    path: str
    line: int
    observation: str
    recommendation: str
    file_sha256: str


SECRET_NAME = re.compile(r"(?:SECRET|TOKEN|PASSWORD|PRIVATE_KEY|API_KEY)$", re.I)
ASSIGNMENT = re.compile(r"^\s*([A-Za-z][A-Za-z0-9_]*)\s*=\s*(.+?)\s*$")
PLACEHOLDER = re.compile(
    r"^(?:['\"]?)(?:example|sample|placeholder|changeme|your[-_].*|<.*>|\$\{.*\}|\*+)(?:['\"]?)$",
    re.I,
)
SOURCE_SUFFIXES = (".py", ".js", ".jsx", ".ts", ".tsx")


def is_dockerfile(path: str) -> bool:
    """`Dockerfile`, `api.Dockerfile` or `Dockerfile.prod`: the names Docker builds use."""
    name = path.replace("\\", "/").rsplit("/", 1)[-1].lower()
    return name == "dockerfile" or name.endswith(".dockerfile") or name.startswith("dockerfile.")


LITERAL_CREDENTIAL = re.compile(
    r"\b([A-Za-z_][A-Za-z0-9_]*(?:SECRET|TOKEN|PASSWORD|API_KEY))\s*(?::[^=]+)?=\s*(['\"])([^'\"]{8,})\2",
    re.I,
)
RULE_AREAS = {
    "secret-in-env": "secrets",
    "literal-credential": "secrets",
    "dynamic-evaluation": "code",
    "production-debug": "configuration",
    "security-switch-off": "configuration",
    "workflow-write-all": "ci",
    "workflow-pull-request-target": "ci",
    "docker-user-review": "container",
    "routes-auth-review": "code",
    "cors-any-origin": "code",
}
# The rules a report was made with. A report keeps the version it was written under, so one
# from an earlier CLI is still read with the rules that existed then.
RULES_VERSION = "2026.2"
RULES_VERSIONS = ("2026.1", "2026.2")
ADDED_IN = {
    "security-switch-off": "2026.2",
    "routes-auth-review": "2026.2",
    "cors-any-origin": "2026.2",
}
ENV_SUFFIXES = (".env", ".env.production", ".env.prod", ".env.local")

# A route declared in a source file: FastAPI and Flask decorators, Express-style calls.
ROUTE = re.compile(
    r"^\s*(?:@\w+(?:\.\w+)*\.(?:get|post|put|patch|delete|route|api_route)\s*\("
    r"|(?:app|router|api|server)\.(?:get|post|put|patch|delete|all)\s*\(\s*['\"`]/)",
    re.I,
)
# Any sign that the file knows about authentication. Its absence is a prompt to look, never
# proof: protection is often applied where the routes are mounted.
AUTH_HINT = re.compile(
    r"auth|login_required|current_user|permission|jwt|session|verify_?token|api_?key|"
    r"require_|guard|protect|credential|oauth|bearer",
    re.I,
)
CORS_ANY = re.compile(
    r"allow_origins\s*=\s*\[\s*['\"]\*['\"]"
    r"|Access-Control-Allow-Origin['\"]?\s*[:,]\s*['\"]\*['\"]"
    r"|\borigin\s*:\s*['\"]\*['\"]"
    r"|CORS_ALLOW_ALL_ORIGINS\s*=\s*True",
    re.I,
)
# A variable whose name says a protection is switched off, by name alone.
SWITCH_OFF_NAME = re.compile(
    r"^(?:DISABLE|SKIP|BYPASS|NO|IGNORE)_?"
    r"(?:AUTH|AUTHENTICATION|AUTHORIZATION|CSRF|TLS|SSL|CERT|VERIFY|SIGNATURE|SECURITY)\w*$",
    re.I,
)
SWITCH_ON_NAME = re.compile(
    r"^\w*(?:AUTH|AUTHENTICATION|CSRF|TLS_VERIFY|SSL_VERIFY|VERIFY_SSL|VERIFY_TLS|"
    r"SIGNATURE_CHECK|WEBHOOK_VERIFY)\w*_?(?:ENABLED|REQUIRED|ENFORCED)$",
    re.I,
)
TRUTHY = re.compile(r"^(?:true|1|yes|on)$", re.I)
FALSY = re.compile(r"^(?:false|0|no|off)$", re.I)


def applicable_rule_ids(
    paths: Sequence[str],
    enabled_areas: Sequence[str] | None = None,
    rules_version: str = RULES_VERSION,
) -> tuple[str, ...]:
    areas = set(enabled_areas) if enabled_areas is not None else set(RULE_AREAS.values())
    applicable: set[str] = set()
    for path in paths:
        lower = path.replace("\\", "/").lower()
        if lower.endswith(ENV_SUFFIXES):
            applicable.update(("secret-in-env", "security-switch-off"))
        if lower.endswith((".env.production", ".env.prod")):
            applicable.add("production-debug")
        if lower.endswith((".yml", ".yaml")) and ".github/workflows/" in f"/{lower}":
            applicable.update(("workflow-write-all", "workflow-pull-request-target"))
        if is_dockerfile(lower):
            applicable.add("docker-user-review")
        if lower.endswith(SOURCE_SUFFIXES):
            applicable.update(
                (
                    "literal-credential",
                    "dynamic-evaluation",
                    "routes-auth-review",
                    "cors-any-origin",
                )
            )
    return tuple(
        sorted(
            rule
            for rule in applicable
            if RULE_AREAS[rule] in areas and ADDED_IN.get(rule, "2026.1") <= rules_version
        )
    )


def inspect_files(
    files: Sequence[SelectedFile], enabled_areas: Sequence[str] | None = None
) -> list[Observation]:
    findings: list[Observation] = []
    for file in files:
        path = file.path.replace("\\", "/")
        lower_path = path.lower()
        digest = hashlib.sha256(file.content.encode("utf-8")).hexdigest()
        lines = file.content.splitlines()
        routes: list[int] = []
        for number, line in enumerate(lines, 1):
            if lower_path.endswith(SOURCE_SUFFIXES) and not line.lstrip().startswith(
                ("#", "//", "*")
            ):
                if ROUTE.match(line):
                    routes.append(number)
                if CORS_ANY.search(line):
                    findings.append(
                        Observation(
                            "cors-any-origin",
                            "Cross-origin requests allowed from any site",
                            "medium",
                            path,
                            number,
                            "This line allows cross-origin requests from every origin.",
                            "List the origins that need access. Never combine any-origin access with cookies or other credentials.",
                            digest,
                        )
                    )
            if lower_path.endswith(ENV_SUFFIXES):
                switch = ASSIGNMENT.match(line)
                if switch:
                    name, value = switch.group(1), switch.group(2).strip().strip("'\"")
                    if (SWITCH_OFF_NAME.match(name) and TRUTHY.match(value)) or (
                        SWITCH_ON_NAME.match(name) and FALSY.match(value)
                    ):
                        findings.append(
                            Observation(
                                "security-switch-off",
                                "A setting appears to switch a protection off",
                                "medium",
                                path,
                                number,
                                f"{name} is set in a way its name suggests turns a protection off. Only the name was read.",
                                "Confirm what this setting does. If it disables a protection, keep it out of production and record why it exists.",
                                digest,
                            )
                        )
            if lower_path.endswith(SOURCE_SUFFIXES) and not line.lstrip().startswith(
                ("#", "//", "*")
            ):
                literal = LITERAL_CREDENTIAL.search(line)
                if literal and not PLACEHOLDER.fullmatch(literal.group(3)):
                    findings.append(
                        Observation(
                            "literal-credential",
                            "Credential-like literal in source code",
                            "high",
                            path,
                            number,
                            f"{literal.group(1)} is assigned a non-placeholder literal. The value was not retained.",
                            "Move the value to a managed secret, rotate it if exposed, and review repository history.",
                            digest,
                        )
                    )
                if re.search(r"\beval\s*\(", line):
                    findings.append(
                        Observation(
                            "dynamic-evaluation",
                            "Review dynamic code evaluation",
                            "medium",
                            path,
                            number,
                            "A dynamic evaluation call was detected; whether it is exploitable needs review.",
                            "Avoid evaluating untrusted input as code. Review the call site and its input source.",
                            digest,
                        )
                    )
            if lower_path.endswith(ENV_SUFFIXES):
                match = ASSIGNMENT.match(line)
                if match and SECRET_NAME.search(match.group(1)):
                    value = match.group(2).strip().strip("'\"")
                    if len(value) >= 8 and not PLACEHOLDER.fullmatch(value):
                        findings.append(
                            Observation(
                                "secret-in-env",
                                "Credential-like value in an environment file",
                                "high",
                                path,
                                number,
                                f"{match.group(1)} has a non-placeholder value. The value was not retained.",
                                "Confirm this file is excluded from version control. If the value was committed, rotate it and remove it from history.",
                                digest,
                            )
                        )
            if lower_path.endswith((".yml", ".yaml")) and ".github/workflows/" in f"/{lower_path}":
                if re.match(r"^\s*permissions\s*:\s*write-all\s*(?:#.*)?$", line):
                    findings.append(
                        Observation(
                            "workflow-write-all",
                            "Workflow grants broad write permissions",
                            "medium",
                            path,
                            number,
                            "The workflow declares permissions: write-all.",
                            "Grant only the permissions each job needs and review events that can trigger it.",
                            digest,
                        )
                    )
                if re.match(r"^\s*pull_request_target\s*:\s*(?:\[|\{|$)", line):
                    findings.append(
                        Observation(
                            "workflow-pull-request-target",
                            "Review privileged pull-request workflow",
                            "medium",
                            path,
                            number,
                            "The workflow uses pull_request_target, which runs with base-repository context.",
                            "Review token permissions and ensure untrusted pull-request code is not executed in this workflow.",
                            digest,
                        )
                    )
            if lower_path.endswith((".env.production", ".env.prod")) and re.match(
                r"^\s*DEBUG\s*=\s*(?:true|1|yes)\s*(?:#.*)?$", line, re.I
            ):
                findings.append(
                    Observation(
                        "production-debug",
                        "Production debug mode appears enabled",
                        "medium",
                        path,
                        number,
                        "The selected production environment file enables DEBUG.",
                        "Disable debug output in production and confirm error responses do not expose internals.",
                        digest,
                    )
                )
        if routes and not AUTH_HINT.search(file.content):
            count = len(routes)
            findings.append(
                Observation(
                    "routes-auth-review",
                    "Routes with no authentication reference in this file",
                    "low",
                    path,
                    routes[0],
                    f"This file declares {count} route{'s' if count != 1 else ''} and names no authentication, session or permission check. Protection may be applied where the routes are mounted.",
                    "Confirm each route is meant to be public, or that authentication is enforced before requests reach this file.",
                    digest,
                )
            )
        if (
            is_dockerfile(lower_path)
            and re.search(r"(?im)^\s*FROM\s+", file.content)
            and not re.search(r"(?im)^\s*USER\s+", file.content)
        ):
            findings.append(
                Observation(
                    "docker-user-review",
                    "Container user needs review",
                    "low",
                    path,
                    1,
                    "No USER directive was found in this selected Dockerfile. The base image may define one.",
                    "Confirm the runtime user in the final image and set an unprivileged user where practical.",
                    digest,
                )
            )
    # Keep high-severity observations visible when a noisy workflow reaches the cap.
    severity = {"high": 0, "medium": 1, "low": 2}
    enabled = set(applicable_rule_ids([file.path for file in files], enabled_areas))
    return sorted(
        (item for item in findings if item.rule_id in enabled),
        key=lambda item: (severity[item.severity], item.path, item.line),
    )[:100]
