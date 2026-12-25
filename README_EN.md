<picture>
    <source media="(prefers-color-scheme: light)" srcset="https://readme-typing-svg.demolab.com?font=Fira+Code&weight=700&size=36&pause=1000&color=00FF88&center=true&vCenter=true&width=700&lines=aimy-skill+v3.8.2;AI-Ready+Penetration+Test+Kit;149+Modules+%C2%B7+101+CLI+Commands">
    <img src="https://readme-typing-svg.demolab.com?font=Fira+Code&weight=700&size=36&pause=1000&color=00A67E&center=true&vCenter=true&width=700&lines=aimy-skill+v3.8.2;AI-Ready+Penetration+Test+Kit;149+Modules+%C2%B7+101+CLI+Commands" alt="aimy-skill typing banner">
  </picture>

<h1 align="center">🚀 aimy-skill</h1>

<p align="center">
    <b>Let AI dig the holes for you</b> — Next-generation AI-native penetration testing toolkit
  </p>

<p align="center"><a href="README.md">中文</a> | <b>English</b></p>

<p><strong>Maintenance status: actively maintained.</strong></p>

<p>Current version v3.8.2: new <code>lfi-rce</code> / <code>ssti-rce</code> exploitation chains, <code>intranet</code> mapping, and global scope allowlisting (<code>--scope</code>). Issues and PRs are welcome.</p>

<div align="center">
    <a href="https://aimy-skill.netlify.app/"><b>🌐 Website</b></a> •
    <a href="#-why-aimy-skill"><b>✨ Highlights</b></a> •
    <a href="#-quick-start"><b>⚡ Quick Start</b></a> •
    <a href="#-command-reference"><b>📖 Commands</b></a> •
    <a href="#-architecture"><b>🏗 Architecture</b></a> •
    <a href="#️-legal-notice"><b>⚖️ Notice</b></a>
  </div>

<br>

<div align="center">
    <img src="https://img.shields.io/badge/version-3.8.2-00A67E?style=for-the-badge&logo=semver&logoColor=white" alt="version">
    <img src="https://img.shields.io/badge/Python-3.9%2B-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="python">
    <img src="https://img.shields.io/badge/modules-149-orange?style=for-the-badge" alt="modules">
    <img src="https://img.shields.io/badge/skills-104-8B5CF6?style=for-the-badge" alt="skills">
    <img src="https://img.shields.io/badge/license-MIT-red?style=for-the-badge" alt="license">
    <img src="https://img.shields.io/badge/tests-3134-22C55E?style=for-the-badge" alt="tests">
    <img src="https://img.shields.io/badge/OS-Windows%20%7C%20Linux%20%7C%20macOS-64748B?style=for-the-badge" alt="os">
  </div>

</div>

---

## ✨ Why aimy-skill

### 🧠 AI Agent native, works out of the box

Built for **Claude Code**, **AutoGPT**, **Cursor** and other AI Agents — a unified `check()` interface plus structured JSON output, so an AI can parse results directly with zero extra development.

```python
from tools.sql_injection import SQLInjectionChecker

checker = SQLInjectionChecker()
result = checker.check(
    url="http://target.com/page?id=1",
    param="id",
    sess=session,
    timeout=10,
)
# → {"vulnerable": true, "type": "boolean_blind", "dbms": "MySQL", "confidence": 0.95}
```

### 🔫 Full attack-chain coverage, end to end

| Stage                   | Capabilities                                                                                                       |
| ----------------------- | -------------------------------------------------------------------------------------------------------------------- |
| 🔍 **Recon**      | Port scanning · directory enumeration · web crawling · SPA crawling · parameter mining · **version fingerprinting** · **CVE matching** |
| 💉 **Injection**  | SQL · XSS · SSRF · command injection · SSTI · NoSQL · LFI · GraphQL · **type confusion**                 |
| 🔐 **Auth bypass** | Auth bypass · JWT detection/exploitation · CORS · dual-session BOLA · SAML                                        |
| 🧠 **Business logic** | Price tampering · race conditions · workflow bypass · mass assignment · **TOCTOU races**                  |
| ⚔️ **Weaponization** | SQL data extraction · SSRF cloud metadata · JWT forgery · deserialization · reverse shell · **multi-hop SSRF chains** |
| 🛡️ **WAF bypass** | 30+ WAF fingerprints · 20 encoders · HTTP protocol bypasses                                                       |
| ✅ **Verification** | **5+ payload cross-validation** · oracle verification · false-positive filtering · robust verification     |

## ✨ Contact

- **X (Twitter)**: [@Prohao42](https://x.com/Prohao42)
- **Telegram**: [@Prohao42](https://t.me/Prohao42)
- **Douyin**: [炸炸酥~](https://www.douyin.com/user/MS4wLjABAAAAfgxDFsrK3Fgf_PnJRcPeFdjjKnqtLNTR_q4KKKZKHyGlzYz8T3mZf3V4qax05lFb)
- **Knowledge Planet (知识星球)**: [@炸炸酥](https://t.zsxq.com/FGUeq)
- **WeChat Official Account**: 炸炸酥渗透测试 — remote deployment and technical support are available via the account.

### 🚀 From zero to report, chatting with an AI agent

---

## ⚡ Quick Start

### 1️⃣ Install

```bash
python -m venv .venv
.venv/bin/pip install -e ".[dev]"   # Windows: .venv\Scripts\pip install -e ".[dev]"
```

Or build and install the wheel directly (payload seeds and the CMS vulnerability database ship with the package):

```bash
python -m build --wheel
pip install dist/aimy_skill-3.8.2-py3-none-any.whl
```

After installing, run the capability check to confirm dependencies, Kali, Playwright, OOB and directory permissions:

```bash
python main.py --json doctor
```

### 2️⃣ Install the AI Agent prompts

```bash
# 104 Attack Skills, plug and play
https://github.com/Prohao42/aimy-skill  # clone the full project
```

### 3️⃣ Run a fully automated scan

Feed the target address to your AI agent for information gathering, then run the scan (see the command reference below).

### Requirements

| Dependency                         | Notes                          |
| ---------------------------------- | ------------------------------ |
| **Python 3.9+**            | Core runtime; MCP needs 3.10+  |
| **OS**                     | Windows / Linux / macOS        |
| **Playwright** *(optional)*  | SPA crawler & XSS browser verification |
| **Kali toolset** *(optional)* | Extended advanced features    |

---

## 📖 Command Reference

### 🔍 Discovery

```
portscan        TCP port scanning
dirfuzz         Directory enumeration
crawl           Web crawler
param-mine      Parameter mining
```

### 💉 Injection detection

```
sqlcheck        SQL injection detection
sqli-blind      SQL blind injection (4 DBMS)
sqli-oob        Out-of-band SQL injection
xsscheck        XSS detection (7+ contexts)
xss-validate    XSS browser validation (Playwright)
cmdi            Command injection detection
ssti            Template injection detection
ssrf            SSRF detection (9 schemes)
nosqli          NoSQL injection detection
lfi             Local file inclusion
```

### 🔐 Auth & authorization

```
auth-bypass     Auth bypass (6 techniques)
jwt             JWT detection & analysis
jwt-exploit     JWT cracking / forgery
cors            CORS detection
```

### 🧠 Business logic

```
bizlogic        Business-logic vulnerability detection (9 scenarios)
race            Race condition detection
workflow        Workflow execution
chain           Exploit-chain composition
```

### ⚔️ Weaponization

```
sqli-weaponize  SQL injection data extraction
sqli-rce        SQLi to file read/write and command execution
lfi-rce         LFI to file read and RCE verification
ssti-rce        SSTI engine fingerprinting and RCE verification
ssrf-pwn        SSRF cloud metadata + file read
ssrf-lateral    SSRF lateral movement
deser-weaponize Deserialization payload generation
reverse-shell   Reverse shell generator
```

### 🛡️ WAF bypass

```
waf             WAF fingerprinting (30+)
waf-heavy       Strict WAF bypass for injection detection
```

### 🔬 Deep detection

```
graphql         GraphQL scanning
deser           Deserialization detection
proto-pollution Prototype pollution detection
```

### 🤖 Fully automated flows

```
deepscan        Deep scan → crawl + detection + report
autohunt        Auto hunt → + parameter mining + weaponization
auto            Full auto pentest → enhanced
proxy           MITM proxy → credential capture
capture         Packet capture
```

### 🛠 Utilities

```
fuzz            Custom payload fuzzing (fuzz URL --param id --payloads "1,2")
fuzz-engine     Grammar-based generative fuzzing (fuzz-engine URL --vuln-type sql --count 20)
payload-mutate  Payload mutation
doctor          Environment & capability check (deps / Kali / browser / OOB / directories)
list            List all tools
manifest        Machine-readable command/parameter manifest (Claude / Agent integration)
wordgen         Weak-password dictionary generation / merge (authorized testing only)
```

### 👤 Output modes

aimy-skill offers two output modes, switchable with the `--mode` flag or the `AIMY_MODE` environment variable:

| Mode                    | Use case                           | Output                                                                                                                                                             |
| ----------------------- | ---------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| **rookie** (default) | Learning, first audits, detailed reports | - Adds detailed explanations and fix suggestions for every finding - Shows all low-signal findings, nothing filtered - Shows an "aimy-skill Rookie mode" banner on start |
| **veteran**       | Professional pentests, fast reports, CI/CD | - Auto-filters low-risk findings (reflected XSS, open redirect, info disclosure) - Skips redundant explanations, keeps only high-value findings - Shows an "aimy-skill Veteran mode" banner on start - Shorter output, focused on real risk |

**How to switch**:

- Environment variable: `set AIMY_MODE=veteran` (Windows) / `export AIMY_MODE=veteran` (Linux/macOS)
- CLI flag: `python main.py auto -u http://target.com --mode veteran`
- Persistence: via the `AIMY_MODE` environment variable

**Example difference**:

- SQL injection: rookie → full fix advice attached; veteran → flagged as high risk only
- Reflected XSS: rookie → full description + advice; veteran → "low: reflected XSS, not expanded"

```
--timeout SEC       Request timeout (default: 10s)
--delay SEC         Delay between requests
--mode MODE         Output mode: rookie / veteran
--json              JSON-only output (progress goes to stderr, for AI Agents / CI)
--quiet             Quiet progress output
--skip-verify       Skip all verification layers (fast mode)
--auth-type TYPE    Auth type: form / api / basic
--auth-url URL      Auth URL
--auth-user USER    Auth username
--auth-pass PASS    Auth password
--session-file      Session persistence
--ssl-verify        Enable SSL verification
```

---

## 🏗 Architecture

```
┌──────────────┐
                    │   AI Agent   │   ← Claude Code / AutoGPT / Cursor
                    │  (ai-mian/)  │   ← 104 Attack Skill files
                    └──────┬───────┘
                           │
                    ┌──────▼───────┐
                    │   CLI entry   │   ← 101 commands · data-driven dispatch
                    │  (main.py)   │
                    └──────┬───────┘
                           │
                    ┌──────▼───────┐
                    │  Auto-orchestration │   ← 6-stage pipeline
                    │ (orchestrator)│   ← ThreadPool parallelism
                    └──────┬───────┘
                           │
    ┌──────────────────────┼──────────────────────┐
    │          │          │          │            │
 ┌──▼──┐  ┌───▼───┐  ┌───▼───┐  ┌──▼───┐  ┌────▼────┐
 │ Infra   │  │ Recon │  │ Injection│  │ Auth / │  │ Biz logic │
 │http_cli│  │crawler│  │sql_inj│  │access ctl│  │biz_logic│
 │payload │  │spa_crw│  │xss_det│  │jwt    │  │deviation│
 │oob_svr │  │dirfuzz│  │ssrf   │  │cors   │  │race_cond│
 │mitm    │  │portscan│  │cmdi   │  │dual_ses│  │workflow │
 └────────┘  └───────┘  └───────┘  └────────┘  └─────────┘
    ┌──────────────────────┬─────────────────────────┐
    │     Weaponization     │      Analysis helpers    │
    │  sqli_weaponizer     │  resp_profiler          │
    │  ssrf_pwn            │  verification_oracle    │
    │  ssrf_chain          │  deviation_oracle       │
    │  jwt_exploiter       │  false_positive_filter  │
    │  chain_engine        │  cross_validator        │
    └──────────────────────┴─────────────────────────┘
    ┌──────────────────────┬─────────────────────────┐
    │   Intelligent analysis│     New capabilities     │
    │  reasoning_engine    │  version_fingerprint    │
    │  knowledge_graph     │  ssrf_chain (multi-hop) │
    │  attack_graph        │  type_confusion         │
    └──────────────────────┴─────────────────────────┘
```

### 🧩 Core engines

> **v3.8.2 exploitation chains**: detection answers "is there a hole"; `upload-shell`, `sqli-rce`, `lfi-rce` and `ssti-rce` answer "can you get in". Every claim is proven with an oracle, never by status code — file reads need file content, file writes must be fetched back over HTTP, command execution needs an execution proof. See `CHANGELOG.md` for the full history.

| Module                          | Highlights                                                                                                              |
| ------------------------------- | ----------------------------------------------------------------------------------------------------------------------- |
| **sqli_blind**          | 4-DBMS blind injection · parallel bisection · OOB channel · 4-level fallback                                         |
| **sql_injection**       | Black-box context probing (numeric/string) · real UNION column enumeration + echo-point detection · boolean multi-confirm + re-check · time-blind negative controls (zero-delay twin payloads) |
| **ssrf_pwn**            | AWS / GCP / Azure / Alibaba Cloud metadata · IMDSv2 · k8s discovery                                                  |
| **ssrf_chain**          | Multi-hop intranet traversal · Redis / SQL / Docker / k8s protocol conversion                                        |
| **waf_bypass**          | 30+ WAF fingerprints · 20 encoders · per-WAF encoding-chain strategies                                              |
| **dual_session**        | Dual-session BOLA diffing · JSON field-level comparison                                                              |
| **session_matrix**      | Multi-identity matrix · cross-session persistence                                                                   |
| **payload_engine**      | 200+ seeds (6 DBMS time-based / UNION up to 10 columns / XSS 7 contexts / SSTI multi-engine RCE chains) · YAML overrides · encoding chains |
| **reasoning_engine**    | 30+ rules, hypothesis-driven · automatic attack-path inference                                                      |
| **chain_engine**        | SSRF→RCE · LFI→RCE · chained exploit composition                                                                  |
| **version_fingerprint** | Version extraction from headers / error pages · 25+ product CVE matches                                             |
| **type_confusion**      | 7 type tests · TOCTOU race detection                                                                                |
| **cross_validator**     | 5+ payload cross-validation · lower false-positive rate                                                             |
| **OOB channel**         | Local 0.0.0.0 listener (LAN-reachable) · public dnslog via AIMY_OOB_DOMAIN / AIMY_OOB_CALLBACK_URL                |

---

## 📚 SRC bug-hunting tutorials

| Document                                | Contents                                           |
| --------------------------------------- | -------------------------------------------------- |
| [SRC full workflow](docs/src_hunting.md)  | Recon → targeted detection → verification → report |
| [8 vulnerability playbooks](docs/vuln_playbooks.md) | Finding → verification → tooling → report (incl. IDOR / XSS / SSRF) |
| [Command field reference](docs/tool_guide.md)     | All commands by scenario, with examples            |
| [Report writing guide](docs/report_writing.md) | How to write reports that SRC programs accept      |

## 🎯 Who it's for

| Role                      | Value                                            |
| ------------------------- | ------------------------------------------------ |
| **Pentesters**      | 101 commands covering the full attack chain, automated reporting |
| **AI Agent developers** | Unified interface + JSON output + 104 skills, plug and play |
| **Security researchers** | Deep weaponization modules + WAF bypass engine  |
| **CTF players**     | Full-chain toolkit for fast vulnerability verification |
| **Enterprise security teams** | Automated pipelines + continuous integration |

---

## 🧪 Tests

```bash
pytest                    # full test suite
pytest --cov=tools        # coverage report
```

---

## 🌐 Website

https://aimy-skill.netlify.app/

---

## ⚖️ Legal Notice

> **⚠️ Important**
>
> This tool is for security testing, CTF competitions, or vulnerability research **only in environments where you have explicit authorization**. Unauthorized use may violate the law. **Users bear full responsibility for their own use.**

---

<div align="center">
  <sub>
    Built with ❤️ for the security research community ·
    <a href="https://github.com/Prohao42/aimy-skill">GitHub</a>
  </sub>
</div>
