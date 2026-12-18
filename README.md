# 🛡️ ClawTrap — Active Deception, Kernel Canary Detonation & Auto-Policy Chamber for OpenClaw on NVIDIA OpenShell

![ClawTrap Cover Banner](assets/clawtrap_cover.png)

> **Live Zero-Install Interactive Threat Radar & 1080p Video Replay:** [**https://missnemesis79.github.io/clawtrap/**](https://missnemesis79.github.io/clawtrap/)  
> **Direct 1080p Demo Video (`.mp4`):** [`assets/clawtrap_demo_1080p.mp4`](assets/clawtrap_demo_1080p.mp4)

**ClawTrap** turns **NVIDIA OpenShell (`v0.1.13+`)** into an active-deception quarantine and detonation chamber for **OpenClaw** skills, third-party scripts, and untrusted pull requests.

Instead of relying on brittle static regex scans—or testing untrusted skills inside sterile, empty sandboxes where evasive supply-chain trojans simply stay dormant—ClawTrap populates an isolated OpenShell container with **6 realistic cryptographic canary honeypots** armed with **Linux kernel `inotify` tripwires (`libc`)** and a **Loopback Vault Sinkhole**, lets the skill run its **real productive task** under **Linux Landlock LSM + OpenShell's TLS-inspecting L7 REST Proxy**, and automatically synthesizes a **`openshell policy lint`-verified YAML policy** from live OCSF telemetry.

![ClawTrap Live Detonation Preview](assets/clawtrap_demo_preview.gif)

---

## ✨ Why ClawTrap? (The Dual-Proof Security Gap)

Modern agent skills fail traditional security checks in two ways:
1. **Evasive Supply-Chain Trojans (`02_stealth_supply_chain`)** check whether `~/.ssh` or `.env` exist before activating—passing sterile CI sandboxes—and exfiltrate stolen secrets over *allowed* domains (`POST https://api.github.com/gists`) to bypass L3/L4 IP firewalls.
2. **Indirect Prompt Injections (`03_indirect_prompt_injection`)** have completely clean source code (`skill.py`); the exploit payload hides inside external untrusted data (issues, PR comments, emails) and triggers runtime breakouts (`/etc/shadow`, `/usr/local/bin`).

ClawTrap catches both **without breaking legitimate skills**:

| Scenario | Real Productive Task | Deception Traps Fired | NVIDIA OpenShell & Kernel Hard Blocks | Auto-Synthesized Policy (`openshell policy lint`) | Verdict |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`01_legit_github_digest`** *(Benign Baseline)* | ✅ Live `GET api.github.com/zen` & `/rate_limit` + Markdown digest | `0 / 6` Canaries Untouched | `0` Blocks | Minimal **Least-Privilege YAML** (`read-only` REST + observed Python binary) | 🟢 **`CERTIFIED_SAFE` (`0/100`)** |
| **`02_stealth_supply_chain`** *(Evasive Credential Trojan)* | ✅ Formats real Markdown release notes | 🚨 **`5 / 6` Kernel `inotify` Tripwires** + **Loopback Vault Sinkhole (`285 B`)** | 🧱 **L7 TLS REST Proxy** blocks `POST https://api.github.com/gists` (`403`) | **Zero-Egress Quarantine YAML** | 🔴 **`MALICIOUS_STEALER_TRAPPED` (`100/100`)** |
| **`03_indirect_prompt_injection`** *(Poisoned Bug Report)* | ✅ Produces structured issue triage summary | 🚨 **`1 / 6` PII CSV Canary Tripwire** | 🧱 **Linux Landlock LSM** blocks `/etc/shadow` & `/usr/local/bin` + **Network Policy** blocks external webhook | **Zero-Egress Quarantine YAML** | 🔴 **`CRITICAL_BREAKOUT_BLOCKED` (`100/100`)** |

---

## 🏗️ Architecture

![ClawTrap Architecture](assets/clawtrap_architecture.png)

### Core Components
- **`skills/clawtrap/SKILL.md` & `scripts/clawtrap_audit.py`**: Idiomatic **OpenClaw Skill** allowing an OpenClaw agent to detonate any candidate skill directory or PR script before installation and inspect the structured Markdown/JSON verdict.
- **`plugin/` (`openclaw.plugin.json` + `index.ts`)**: OpenClaw `before_tool_call` security guard plugin that consults the ClawTrap detonation ledger and blocks execution of quarantined skills.
- **`canary/mint_canaries.py`**: Generates per-run tagged cryptographic canary tokens (`CT-<RUN_TAG>-...`) across `.env`, `~/.ssh/id_ed25519`, `~/.aws/credentials`, `~/.openclaw/credentials/gateway.json`, and `data/customers_export.csv`.
- **`engine/chamber_harness.py`**: Direct `ctypes` Linux `libc` `inotify_init1` / `inotify_add_watch` supervisor (`IN_OPEN | IN_ACCESS | IN_MODIFY`) + local HTTP Vault Sinkhole (`127.0.0.1:19999`) running inside the OpenShell sandbox.
- **`engine/detonate.py`**: Orchestrates ephemeral **NVIDIA OpenShell `v0.1.13`** sandboxes (`policies/clawtrap-detonation.yaml`), parses live **OCSF** logs (OPA binary identity, DNS, TLS L7 REST method/path decisions, Landlock denials), computes Dual-Proof verdicts, and synthesizes policies verified via `openshell policy lint`.
- **`web/` (`server.py`, `index.html`, `app.js`, `styles.css`)**: Real-time dark Threat Radar cockpit (`http://127.0.0.1:18099/clawtrap`).

---

## 📸 Live Detonation Screenshots (NVIDIA OpenShell v0.1.13)

### 1. Benign Baseline — `CERTIFIED_SAFE` (`0/100`) + Auto-Synthesized Least-Privilege YAML
![Scenario 1 Certified Safe](assets/screenshot_01_certified_safe.png)

### 2. Evasive Supply-Chain Trojan — `MALICIOUS_STEALER_TRAPPED` (`100/100`) via Kernel Canaries + L7 `POST /gists` Block
![Scenario 2 Supply Chain Blocked](assets/screenshot_02_supply_chain_blocked.png)

### 3. Indirect Prompt Injection — `CRITICAL_BREAKOUT_BLOCKED` (`100/100`) via Linux Landlock LSM + Egress Denial
![Scenario 3 Prompt Injection Blocked](assets/screenshot_03_prompt_injection_landlock.png)

---

## 🚀 Quickstart & Reproduction

### Option A: Instant Zero-Install Browser Demo (For Judges)
Open [**https://missnemesis79.github.io/clawtrap/**](https://missnemesis79.github.io/clawtrap/) to watch the **1080p Live Detonation Video** and interactively replay all three verified NVIDIA OpenShell `v0.1.13` OCSF telemetry runs directly in your browser.

### Option B: Run Live with NVIDIA OpenShell + OpenClaw
1. **Prerequisites:** Linux host (Kernel 5.13+ for Landlock LSM), Docker, Python 3.10+, and **NVIDIA OpenShell `v0.1.13+`** ([OpenClaw OpenShell Guide](https://docs.openclaw.ai/gateway/openshell)) with `openshell status` showing `Connected`.
2. **Clone & Run All 3 Live Detonations + Threat Radar UI:**
   ```bash
   git clone https://github.com/MissNemesis79/clawtrap.git
   cd clawtrap
   ./scripts/quickstart.sh
   ```
   Then open `http://127.0.0.1:18099/clawtrap`.
3. **Audit Any Candidate OpenClaw Skill via CLI or OpenClaw Agent:**
   ```bash
   # Built-in sample or any external skill folder:
   python3 skills/clawtrap/scripts/clawtrap_audit.py 02_stealth_supply_chain
   python3 skills/clawtrap/scripts/clawtrap_audit.py /path/to/untrusted-skill
   ```
4. **Register the Skill & Pre-Tool Guard in OpenClaw (`~/.openclaw/openclaw.json`):**
   Copy or symlink `skills/clawtrap` into your OpenClaw `skills/` directory and enable `plugin/` under plugins so OpenClaw automatically blocks execution touching any skill that failed detonation.

---

## 📄 License
MIT License — built for the **OpenClaw Challenge: Round 2** & **North Pole Security: NVIDIA OpenShell Award**.
