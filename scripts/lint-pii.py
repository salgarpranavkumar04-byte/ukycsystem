#!/usr/bin/env python3
"""Fail the build if a PII-shaped field name appears where personal data must never go.

Rationale
---------
Audit records, domain events and logs are required to be PII-free
(docs/phase-1/11-events-audit-data-model-cache.md §31.2, §32.7; Phase 0 NFR
"no PII-shaped field can reach a log line unscrubbed"). Relying on reviewers to
remember that does not scale, so this runs in CI.

What it checks
--------------
1. OpenAPI: property names of audit/event/notice schemas in
   packages/shared-schemas/openapi/**.yaml
2. Go: structured-logging attribute keys in sensitive packages, i.e. string
   literals passed to slog-style key/value calls.

What it deliberately does not check
-----------------------------------
Schemas that legitimately *describe* personal data (Identity Block claims, OVD
records). Those are encrypted payload classes; naming them is fine. Only the
PII-free surfaces are policed.

Exit code 0 when clean, 1 with a report otherwise.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent

# Field-name fragments that must never appear on a PII-free surface.
DENY = [
    "name", "dob", "birth", "phone", "mobile", "email", "address",
    "pan", "aadhaar", "passport", "document_number", "template",
    "embedding", "image", "frame", "similarity", "distance", "score_value",
]

# Names that contain a denied fragment but are not personal data.
ALLOW_EXACT = {
    # structural / provenance identifiers
    "audit_type", "event_type", "check_type", "evidence_type", "decision_type",
    "session_type", "document_type", "link_type", "actor_type", "target_type",
    "source_type", "notice_type", "signal_type", "purpose_code", "reason_codes",
    "schema_version", "claim_schema_version", "feature_schema_version",
    "credential_schema_version", "artefact_version", "event_schema_version",
    # model provenance, not biometric content
    "model_id", "model_version", "template_model_id", "template_model_version",
    "template_format", "weights_digest", "provider_id", "provider_version",
    # counts and structural references
    "claim_names", "changed_claim_names", "disclosed_claims", "requested_claims",
    "display_name", "legal_entity_ref",
}

# Schemas whose property names are policed (PII-free by contract).
POLICED_SCHEMA = re.compile(r"(AuditEvent|DomainEvent|Notice|Outbox|Checkpoint)", re.I)

# Go packages where logging must use an allowlist, never free-form PII.
SENSITIVE_GO_DIRS = [
    "services/api-gateway/internal/crypto",
    "services/api-gateway/internal/providers",
    "services/api-gateway/internal/holderchannel",
    "services/api-gateway/internal/verifier",
    "services/api-gateway/internal/domain/credential",
    "services/api-gateway/internal/domain/identityblock",
]

LOG_CALL = re.compile(r'\.(?:Debug|Info|Warn|Error)(?:Context)?\s*\(')
STRING_LIT = re.compile(r'"([a-z0-9_]{2,40})"')


def denied(field: str) -> str | None:
    f = field.lower()
    if f in ALLOW_EXACT:
        return None
    for frag in DENY:
        if frag in f:
            return frag
    return None


def check_openapi() -> list[str]:
    problems: list[str] = []
    spec_dir = REPO / "packages" / "shared-schemas" / "openapi"
    for path in sorted(spec_dir.rglob("*.yaml")):
        lines = path.read_text(encoding="utf-8").splitlines()
        schema, schema_indent, in_props = None, 0, False
        for n, line in enumerate(lines, 1):
            stripped = line.strip()
            indent = len(line) - len(line.lstrip())
            m = re.match(r"^([A-Z][A-Za-z0-9]*):\s*$", stripped)
            if m and indent <= 4:
                schema, schema_indent, in_props = m.group(1), indent, False
                continue
            if schema is None:
                continue
            if indent <= schema_indent and stripped and not stripped.startswith("-"):
                if not re.match(r"^([A-Z][A-Za-z0-9]*):\s*$", stripped):
                    schema = None
                continue
            if not POLICED_SCHEMA.search(schema):
                continue
            if stripped == "properties:":
                in_props = True
                props_indent = indent
                continue
            if in_props:
                p = re.match(r"^([a-z][a-z0-9_]*):\s*$", stripped)
                if p and indent == props_indent + 2:
                    frag = denied(p.group(1))
                    if frag:
                        rel = path.relative_to(REPO)
                        problems.append(
                            f"{rel}:{n}: schema {schema} declares PII-shaped property "
                            f"'{p.group(1)}' (matched '{frag}'). Audit/event surfaces must be PII-free."
                        )
                elif indent <= props_indent:
                    in_props = False
    return problems


def check_go_logging() -> list[str]:
    problems: list[str] = []
    for d in SENSITIVE_GO_DIRS:
        base = REPO / d
        if not base.exists():
            continue
        for path in sorted(base.rglob("*.go")):
            if path.name.endswith("_test.go"):
                continue
            for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                if not LOG_CALL.search(line):
                    continue
                for lit in STRING_LIT.findall(line):
                    frag = denied(lit)
                    if frag:
                        rel = path.relative_to(REPO)
                        problems.append(
                            f"{rel}:{n}: log key '{lit}' (matched '{frag}') in a sensitive "
                            f"package. Use an allowlisted key or omit the value."
                        )
    return problems


def main() -> int:
    problems = check_openapi() + check_go_logging()
    if problems:
        print("PII lint failed:\n")
        for p in problems:
            print("  " + p)
        print(f"\n{len(problems)} problem(s). See docs/phase-1/11-events-audit-data-model-cache.md §31.2.")
        return 1
    print("PII lint: clean")
    return 0


if __name__ == "__main__":
    sys.exit(main())
