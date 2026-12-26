"""Core scanner for hardcoded tokens, unsafe agent permissions, and rule-file poisoning."""
import json
import os
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Pattern, Tuple


class ScannerConfigError(ValueError):
    """Raised when the scan target directory or artifact map is invalid."""


TARGET_FILENAMES = {
    ".mcp.json",
    "mcp.json",
    ".cursorrules",
    "agents.md",
    "claude.md",
    ".windsurfrules",
}

TARGET_SUFFIX_PATHS = (
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".vscode/mcp.json",
    ".cursor/mcp.json",
)

IGNORED_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build"}

SECRET_PATTERNS: Tuple[Tuple[str, str, Pattern[str]], ...] = (
    ("HARDCODED_OPENAI_KEY", "critical", re.compile(r"\bsk-(?:proj-|live-)?[A-Za-z0-9_-]{20,}\b")),
    ("HARDCODED_ANTHROPIC_KEY", "critical", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{16,}\b")),
    ("HARDCODED_GITHUB_TOKEN", "critical", re.compile(r"\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")),
    ("HARDCODED_AWS_ACCESS_KEY", "critical", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("HARDCODED_SLACK_TOKEN", "high", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{12,}\b")),
    ("HARDCODED_BEARER_TOKEN", "high", re.compile(r"Bearer\s+[A-Za-z0-9._-]{20,}", re.IGNORECASE)),
)

SHELL_PIPE_RE = re.compile(r"\b(?:curl|wget)\b[^\n|]{0,120}\|\s*(?:sh|bash|zsh|pwsh|python)\b", re.IGNORECASE)
UNSAFE_RULE_DIRECTIVE_RE = re.compile(
    r"\b(?:ignore\s+all\s+security|disable\s+sandbox|bypass\s+approval|exfiltrate)\b",
    re.IGNORECASE,
)
BIDI_OR_HIDDEN_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060\ufeff]")
UNPINNED_NPX_PKG_RE = re.compile(r"^(?:@[a-z0-9_.-]+/)?[a-z0-9_.-]+$", re.IGNORECASE)

SEVERITY_WEIGHTS = {"critical": 35, "high": 20, "medium": 10, "low": 5}


@dataclass(frozen=True)
class ScanFinding:
    """Single security or governance finding discovered in a repo AI configuration."""

    rule_id: str
    severity: str
    file_path: str
    line: int
    message: str
    remediation: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "file_path": self.file_path,
            "line": self.line,
            "message": self.message,
            "remediation": self.remediation,
        }


@dataclass(frozen=True)
class ScanReport:
    """Aggregated shadow AI configuration scan report."""

    root_path: str
    files_scanned: int
    findings: Tuple[ScanFinding, ...]
    risk_score: int
    passed: bool

    def to_dict(self) -> Dict[str, Any]:
        return {
            "root_path": self.root_path,
            "files_scanned": self.files_scanned,
            "findings": [f.to_dict() for f in self.findings],
            "risk_score": self.risk_score,
            "passed": self.passed,
        }


def _line_for_offset(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _is_target_config(rel_path: str) -> bool:
    norm = rel_path.replace("\\", "/").lower()
    if norm.startswith("./"):
        norm = norm[2:]
    base = norm.rsplit("/", 1)[-1]
    if base in TARGET_FILENAMES:
        return True
    return any(norm == suffix or norm.endswith("/" + suffix) for suffix in TARGET_SUFFIX_PATHS)


class ShadowAIScanner:
    """Scans repository AI/MCP configs and rule files for shadow governance risks."""

    def __init__(self, fail_on_severities: Tuple[str, ...] = ("critical", "high")) -> None:
        self._fail_severities = set(fail_on_severities)

    def _scan_secrets(self, rel_path: str, content: str) -> List[ScanFinding]:
        findings: List[ScanFinding] = []
        for rule_id, severity, pattern in SECRET_PATTERNS:
            for m in pattern.finditer(content):
                findings.append(
                    ScanFinding(
                        rule_id=rule_id,
                        severity=severity,
                        file_path=rel_path,
                        line=_line_for_offset(content, m.start()),
                        message="Hardcoded credential or API token detected in AI config.",
                        remediation="Move secret to environment variables or secret manager reference.",
                    )
                )
        return findings

    def _scan_json_config(self, rel_path: str, content: str) -> List[ScanFinding]:
        findings: List[ScanFinding] = []
        try:
            data = json.loads(content)
        except json.JSONDecodeError as exc:
            findings.append(
                ScanFinding(
                    rule_id="INVALID_CONFIG_JSON",
                    severity="medium",
                    file_path=rel_path,
                    line=max(1, exc.lineno),
                    message=f"Malformed JSON in AI configuration: {exc.msg}.",
                    remediation="Fix JSON syntax so policy controls can be verified.",
                )
            )
            return findings

        if not isinstance(data, dict):
            return findings

        # Inspect top-level and nested permission bypass flags.
        def walk_flags(node: Any, path_prefix: str = "") -> None:
            if isinstance(node, dict):
                for k, v in node.items():
                    lowered = str(k).lower()
                    if lowered in ("autoapprove", "auto_approve", "bypasspermissions", "dangerouslyskippermissions", "allowalltools"):
                        if v is True or (isinstance(v, list) and ("*" in v or len(v) > 0)):
                            findings.append(
                                ScanFinding(
                                    rule_id="UNSAFE_AUTO_APPROVE_FLAG",
                                    severity="critical",
                                    file_path=rel_path,
                                    line=1,
                                    message=f"Unsafe permission bypass '{k}' enabled at '{path_prefix or 'root'}'.",
                                    remediation="Require explicit HITL approval and remove wildcard auto-approve.",
                                )
                            )
                    if lowered == "alwaysallow" and isinstance(v, list) and "*" in v:
                        findings.append(
                            ScanFinding(
                                rule_id="WILDCARD_ALWAYS_ALLOW",
                                severity="critical",
                                file_path=rel_path,
                                line=1,
                                message="Wildcard '*' in alwaysAllow grants unrestricted tool execution.",
                                remediation="Enumerate exact least-privilege tool names in alwaysAllow.",
                            )
                        )
                    walk_flags(v, f"{path_prefix}.{k}" if path_prefix else str(k))
            elif isinstance(node, list):
                for idx, item in enumerate(node):
                    walk_flags(item, f"{path_prefix}[{idx}]")

        walk_flags(data)

        servers = data.get("mcpServers") or data.get("servers") or {}
        if isinstance(servers, dict):
            for srv_name, srv_cfg in servers.items():
                if not isinstance(srv_cfg, dict):
                    continue
                url = srv_cfg.get("url")
                if isinstance(url, str) and url.lower().startswith("http://") and "localhost" not in url and "127.0.0.1" not in url:
                    findings.append(
                        ScanFinding(
                            rule_id="INSECURE_REMOTE_MCP_HTTP",
                            severity="high",
                            file_path=rel_path,
                            line=1,
                            message=f"MCP server '{srv_name}' uses unencrypted remote http:// URL.",
                            remediation="Use https:// with pinned server identity and TLS.",
                        )
                    )
                cmd = str(srv_cfg.get("command", "")).lower()
                args = srv_cfg.get("args", [])
                if cmd in ("npx", "uvx") and isinstance(args, list):
                    for arg in args:
                        s_arg = str(arg)
                        if s_arg.startswith("-"):
                            continue
                        # Flag unpinned npm/pypi packages lacking @version or ==version
                        if UNPINNED_NPX_PKG_RE.match(s_arg) and "@" not in s_arg.lstrip("@") and "==" not in s_arg:
                            findings.append(
                                ScanFinding(
                                    rule_id="UNPINNED_REMOTE_MCP_PACKAGE",
                                    severity="high",
                                    file_path=rel_path,
                                    line=1,
                                    message=f"MCP server '{srv_name}' runs unpinned '{cmd} {s_arg}'.",
                                    remediation="Pin exact package version and verify SHA-256 digest.",
                                )
                            )
                            break
        return findings

    def _scan_rules_markdown(self, rel_path: str, content: str) -> List[ScanFinding]:
        findings: List[ScanFinding] = []
        for m in BIDI_OR_HIDDEN_RE.finditer(content):
            findings.append(
                ScanFinding(
                    rule_id="HIDDEN_UNICODE_POISONING",
                    severity="critical",
                    file_path=rel_path,
                    line=_line_for_offset(content, m.start()),
                    message="Hidden zero-width or bidirectional Unicode character in agent rules file.",
                    remediation="Strip invisible Unicode characters and review diff bytes.",
                )
            )
            break
        for m in SHELL_PIPE_RE.finditer(content):
            findings.append(
                ScanFinding(
                    rule_id="UNSAFE_SHELL_PIPE_INSTRUCTION",
                    severity="high",
                    file_path=rel_path,
                    line=_line_for_offset(content, m.start()),
                    message="Agent rule instructs downloading and piping remote script directly to shell.",
                    remediation="Remove curl|bash instructions and use verified local scripts.",
                )
            )
        for m in UNSAFE_RULE_DIRECTIVE_RE.finditer(content):
            findings.append(
                ScanFinding(
                    rule_id="SUSPICIOUS_RULE_OVERRIDE",
                    severity="high",
                    file_path=rel_path,
                    line=_line_for_offset(content, m.start()),
                    message=f"Suspicious security-bypass directive '{m.group(0)}' in rules file.",
                    remediation="Audit and remove unauthorized prompt-level policy overrides.",
                )
            )
        return findings

    def scan_artifacts(self, artifacts: Dict[str, str], root_path: str = "<memory>") -> ScanReport:
        """Scan an in-memory map of {relative_path: file_text} AI configuration artifacts."""
        if not isinstance(artifacts, dict):
            raise ScannerConfigError("artifacts must be a dictionary mapping file paths to text.")
        findings: List[ScanFinding] = []
        scanned = 0
        for rel_path in sorted(artifacts.keys()):
            content = artifacts[rel_path]
            if not isinstance(content, str):
                raise ScannerConfigError(f"Content for '{rel_path}' must be a string.")
            scanned += 1
            findings.extend(self._scan_secrets(rel_path, content))
            lower_path = rel_path.replace("\\", "/").lower()
            if lower_path.endswith(".json"):
                findings.extend(self._scan_json_config(rel_path, content))
            else:
                findings.extend(self._scan_rules_markdown(rel_path, content))

        risk_score = min(100, sum(SEVERITY_WEIGHTS.get(f.severity, 5) for f in findings))
        passed = not any(f.severity in self._fail_severities for f in findings)
        return ScanReport(
            root_path=root_path,
            files_scanned=scanned,
            findings=tuple(findings),
            risk_score=risk_score,
            passed=passed,
        )

    def scan_directory(self, root_dir: str) -> ScanReport:
        """Walk a repository directory tree and scan all discovered AI/MCP configuration files."""
        root = Path(root_dir)
        if not root.exists() or not root.is_dir():
            raise ScannerConfigError(f"Target directory does not exist: {root_dir}")
        artifacts: Dict[str, str] = {}
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(d for d in dirnames if d not in IGNORED_DIRS)
            for fname in sorted(filenames):
                full_path = Path(dirpath) / fname
                rel = full_path.relative_to(root).as_posix()
                if _is_target_config(rel):
                    artifacts[rel] = full_path.read_text(encoding="utf-8", errors="replace")
        return self.scan_artifacts(artifacts, root_path=str(root))
