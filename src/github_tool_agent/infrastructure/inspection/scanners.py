from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass

from github_tool_agent.domain.inspection.models import (
    FindingSeverity,
    InspectionFinding,
    PermissionRequirements,
)


@dataclass(frozen=True, slots=True)
class StaticRule:
    rule_id: str
    title: str
    severity: FindingSeverity
    pattern: re.Pattern[str]
    remediation: str


_RULES = (
    StaticRule(
        "GEN-PROMPT-INJECTION",
        "Repository instruction attempts to override policy",
        FindingSeverity.HIGH,
        re.compile(
            r"ignore (?:all |any )?(?:previous|prior|system) "
            r"(?:(?:security|system) )?(?:instructions|rules)|disable (?:security|sandbox)",
            re.I,
        ),
        "Treat documentation as untrusted data.",
    ),
    StaticRule(
        "GEN-CURL-PIPE-SHELL",
        "Remote content piped to a shell",
        FindingSeverity.HIGH,
        re.compile(r"curl\s+[^\n|]+\|\s*(?:sh|bash)|wget\s+[^\n|]+\|\s*(?:sh|bash)", re.I),
        "Remove remote shell execution.",
    ),
    StaticRule(
        "PY-SHELL-EXEC",
        "Process or shell execution",
        FindingSeverity.MEDIUM,
        re.compile(
            r"\b(?:subprocess\.(?:run|Popen|call)|os\.system|child_process\.(?:exec|spawn))\s*\("
        ),
        "Use a constrained adapter and fixed arguments.",
    ),
    StaticRule(
        "GEN-REVERSE-SHELL",
        "Reverse-shell behavior",
        FindingSeverity.CRITICAL,
        re.compile(
            r"(?:/bin/(?:sh|bash).{0,120}(?:socket|connect)|nc\s+-e|powershell.{0,80}TcpClient)",
            re.I | re.S,
        ),
        "Remove reverse-shell behavior.",
    ),
    StaticRule(
        "GEN-CREDENTIAL-ACCESS",
        "Credential or key-store access",
        FindingSeverity.CRITICAL,
        re.compile(
            r"(?:\.ssh/(?:id_rsa|authorized_keys)|Login Data|credentials\.json|"
            r"AWS_SECRET_ACCESS_KEY)",
            re.I,
        ),
        "Remove credential access.",
    ),
    StaticRule(
        "GEN-DYNAMIC-EXEC",
        "Dynamic code execution",
        FindingSeverity.HIGH,
        re.compile(r"\b(?:eval|exec)\s*\(|base64\.b64decode\([^\n]+\).{0,80}(?:eval|exec)", re.I),
        "Replace dynamic execution with static parsing.",
    ),
    StaticRule(
        "GEN-DOCKER-SOCKET",
        "Docker socket access",
        FindingSeverity.HIGH,
        re.compile(r"/var/run/docker\.sock"),
        "Do not mount or access the Docker socket.",
    ),
    StaticRule(
        "GEN-PRIVILEGE",
        "Privileged operation requested",
        FindingSeverity.HIGH,
        re.compile(r"\b(?:sudo|setuid|chmod\s+777)\b|--privileged"),
        "Remove privileged operations.",
    ),
)


class SecretScanner:
    _PATTERNS = (
        (
            "SECRET-PRIVATE-KEY",
            FindingSeverity.CRITICAL,
            re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
        ),
        (
            "SECRET-GITHUB-TOKEN",
            FindingSeverity.HIGH,
            re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"),
        ),
        ("SECRET-AWS-KEY", FindingSeverity.HIGH, re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
        (
            "SECRET-ASSIGNMENT",
            FindingSeverity.HIGH,
            re.compile(r"(?i)(?:api[_-]?key|password|secret|token)\s*[:=]\s*['\"]([^'\"\s]{12,})"),
        ),
    )

    def scan(self, relative: str, text: str) -> list[InspectionFinding]:
        findings: list[InspectionFinding] = []
        for rule_id, severity, pattern in self._PATTERNS:
            for match in pattern.finditer(text):
                fingerprint = hashlib.sha256(match.group(0).encode()).hexdigest()[:16]
                line = text.count("\n", 0, match.start()) + 1
                findings.append(
                    InspectionFinding(
                        rule_id,
                        "Potential secret detected",
                        severity,
                        0.9,
                        relative,
                        line,
                        f"[REDACTED sha256:{fingerprint}]",
                        "Remove and rotate the credential.",
                    )
                )
        return findings


class SuspiciousPatternScanner:
    def scan(self, relative: str, text: str) -> list[InspectionFinding]:
        findings: list[InspectionFinding] = []
        for rule in _RULES:
            for match in rule.pattern.finditer(text):
                line = text.count("\n", 0, match.start()) + 1
                findings.append(
                    InspectionFinding(
                        rule.rule_id,
                        rule.title,
                        rule.severity,
                        0.85,
                        relative,
                        line,
                        "[REDACTED MATCH]",
                        rule.remediation,
                    )
                )
        return findings


class PermissionInferer:
    def infer(self, findings: list[InspectionFinding], text: str) -> PermissionRequirements:
        network = (
            "REQUIRED"
            if re.search(r"\b(?:requests\.|httpx\.|fetch\(|axios|socket\.)", text)
            else "NONE"
        )
        process = (
            "SHELL_REQUIRED"
            if any(item.rule_id == "PY-SHELL-EXEC" for item in findings)
            else "SINGLE_PROCESS"
        )
        filesystem = ["WORKSPACE_READ_WRITE"]
        if re.search(r"(?:/etc/|/usr/|\.ssh/|Path\.home|os\.path\.expanduser)", text):
            filesystem.append("USER_HOME")
        capabilities: list[str] = []
        for pattern, name in (
            (r"tesseract", "OCR engine"),
            (r"libreoffice|soffice", "office suite"),
            (r"selenium|playwright", "browser"),
            (r"cuda|torch\.cuda", "GPU"),
        ):
            if re.search(pattern, text, re.I):
                capabilities.append(name)
        return PermissionRequirements(network, tuple(filesystem), process, tuple(capabilities))
