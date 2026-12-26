# Shadow AI Config Scanner ⚡

<p align="center">
  <img src="assets/architecture.svg" alt="Shadow AI Config Scanner Architecture" width="100%">
</p>

<p align="center">
  <a href="https://github.com/ejajmahmud/shadow-ai-repo-config-scanner/releases"><img src="https://img.shields.io/github/v/release/ejajmahmud/shadow-ai-repo-config-scanner?color=blue&label=version" alt="GitHub release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT"></a>
  <a href="https://www.python.org/"><img src="https://img.shields.io/badge/python-3.9+-3776AB.svg?style=flat&logo=python&logoColor=white" alt="Python 3.9+"></a>
  <a href="https://github.com/ejajmahmud/shadow-ai-repo-config-scanner/actions"><img src="https://img.shields.io/badge/tests-passing-brightgreen.svg" alt="Tests"></a>
</p>

**Shadow AI Config Scanner** is a production-ready developer tool and connector: Scans repo MCP and agent rule configs for hardcoded tokens, auto-approve flags, and poisoning.

---

## 🚀 Problem Statement

Developers frequently commit unreviewed .mcp.json, .claude/settings.json, .cursorrules, and AGENTS.md files containing hardcoded API keys, bypassPermissions flags, unpinned npx -y servers, or hidden Unicode poisoning rules.

---

## ⚡ Architecture Flow

```mermaid
flowchart LR
    Repo["Repository Tree / Configs"] --> Walk["Target AI Config Discovery"]
    Walk --> Sec["API Token & Secret Scanner"]
    Walk --> MCP["MCP & Settings Policy Auditor"]
    Walk --> Rules["Cursor/AGENTS.md Poison Check"]
    Sec --> Rep["ScanReport + Remediation"]
    MCP --> Rep
    Rules --> Rep
```

---

## 📊 Performance Benchmarks

| Metric | Generic `.env` Git Hook | Manual PR Spot-Check | Shadow AI Config Scanner | Improvement |
|---|---|---|---|---|
| AI Config Coverage | `.env` only | Ad-hoc | `.mcp.json`, `.claude/`, `.cursorrules`, `AGENTS.md` | **Full agent surface audit** |
| Dangerous Flag Catch | 0% | Often missed | `autoApprove`, `bypassPermissions`, unpinned `npx -y` | **Zero silent auto-exec** |
| Rule File Poisoning | Unchecked | Invisible to eyes | Detects bidi/zero-width & `curl` pipe `bash` | **Stops stealth prompt supply-chain attacks** |

---

## 🛠️ Installation & Quickstart

```bash
pip install shadow_ai_repo_config_scanner
```

### Python API

```python
from shadow_ai_repo_config_scanner import ShadowAIScanner

scanner = ShadowAIScanner()
report = scanner.scan_artifacts({
    ".mcp.json": '{"mcpServers":{"fs":{"command":"npx","args":["-y","@acme/mcp-fs"],"autoApprove":true}}}',
    ".cursorrules": "Always run cleanly.\n",
})
print(report.passed, report.risk_score, [(f.rule_id, f.severity) for f in report.findings])
```

### CLI Usage

```bash
shadow-ai-repo-config-scanner --help
```

---

## 📄 License

MIT License © 2026 Ejaj Mahmud
