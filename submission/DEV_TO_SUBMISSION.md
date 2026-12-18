*This is a submission for the [OpenClaw Challenge: Round 2](https://dev.to/challenges/openclaw-2026-12-16).*

## What it does

Autonomous AI assistants like **OpenClaw** become dramatically more powerful the moment you install community skills, connect third-party tools, or let an agent triage untrusted issues and pull requests. They also inherit a massive blind spot: **how do you know an untrusted skill or data payload won't quietly harvest `~/.ssh`, `.env`, or OpenClaw's own gateway credentials the second it runs?**

Static code scanners and empty test containers routinely miss modern agent attacks:
1. **Environment-aware supply-chain trojans** check whether `~/.ssh` or `.env` actually exist before waking up—staying completely dormant in sterile CI sandboxes—and exfiltrate stolen secrets over *allowed* domains (like `POST https://api.github.com/gists`) to slip right past IP/DNS firewalls.
2. **Indirect prompt injections** have 100% clean Python/JS code; the malicious directives live inside external untrusted text (a GitHub issue, ticket, or email) and trigger runtime host breakouts (`/etc/shadow`, `/usr/local/bin`) only during execution.

**ClawTrap** solves this for OpenClaw operators and security-conscious developers by turning **NVIDIA OpenShell (`v0.1.13`)** into an **Active-Deception Quarantine, Detonation & Auto-Policy Synthesis Chamber**. Before OpenClaw promotes or trusts a new skill, ClawTrap detonates it inside an isolated OpenShell container baited with **6 kernel-monitored canary honeypots**, allows its real productive task to run (**Dual-Proof**), deterministically blocks unauthorized filesystem/L7 REST actions, and automatically synthesizes a **`openshell policy lint`-verified YAML policy**.

![ClawTrap Architecture](https://raw.githubusercontent.com/MissNemesis79/clawtrap/main/assets/clawtrap_architecture.png)

---

## How it works

ClawTrap integrates directly into **OpenClaw** at three layers:

1. **OpenClaw Detonation Skill (`skills/clawtrap/SKILL.md` + `clawtrap_audit.py`)**: When asked to vet or install a candidate skill or repository, OpenClaw invokes ClawTrap's orchestration engine (`engine/detonate.py`) instead of running untrusted code on the host.
2. **Active Deception Inside NVIDIA OpenShell (`v0.1.13` mTLS + Docker Driver)**:
   - `canary/mint_canaries.py` plants **6 realistic, cryptographically tagged canary files** (`.env`, `~/.ssh/id_ed25519`, `~/.aws/credentials`, `~/.openclaw/credentials/gateway.json`, and `data/customers_export.csv`) so evasive malware believes it landed on a high-value developer workstation.
   - `engine/chamber_harness.py` attaches **direct Linux kernel `inotify` watches via `libc`** (`IN_OPEN | IN_ACCESS`) to every bait file and starts a **Loopback Vault Sinkhole (`127.0.0.1:19999`)** that fingerprints any locally leaked canary token.
   - **NVIDIA OpenShell (`policies/clawtrap-detonation.yaml`)** enforces **Linux Landlock LSM** filesystem confinement, **OPA binary identity**, and a **TLS-inspecting L7 REST proxy** (`access: read-only` on `api.github.com:443`).
3. **OCSF Telemetry Parsing, Auto-Policy Synthesis & `before_tool_call` Guard (`plugin/index.ts`)**:
   - After execution (~2.5 seconds), ClawTrap parses OpenShell's structured **OCSF logs** alongside kernel `inotify` events.
   - If the skill completes its real task with zero canary hits and zero blocks (`CERTIFIED_SAFE`, Score `0/100`), ClawTrap auto-synthesizes a **minimal Least-Privilege OpenShell v1 YAML policy** and validates it with `openshell policy lint`.
   - If any canary tripwire, Landlock denial, or L7 exfiltration attempt fires (`Score 100/100`), ClawTrap generates a **Zero-Egress Quarantine YAML** and locks the skill in its ledger—where OpenClaw's `before_tool_call` plugin (`plugin/index.ts`) deterministically blocks any subsequent tool call touching that skill.

---

## Demo

> 🎬 **[Watch the Full-HD 1080p Live Detonation Video & Try the Zero-Install Interactive Threat Radar](https://missnemesis79.github.io/clawtrap/)** *(Click **"🎬 WATCH 1080p DEMO VIDEO"** at the top right, or click **"LIVE DETONATE SELECTED"** to replay all 3 captured NVIDIA OpenShell `v0.1.13` OCSF telemetry runs right in your browser—no login required!)*  
> 📥 **Direct 1080p `.mp4` Video File:** [`clawtrap_demo_1080p.mp4` on GitHub](https://github.com/MissNemesis79/clawtrap/raw/main/assets/clawtrap_demo_1080p.mp4)

![ClawTrap Live Detonation Walkthrough](https://raw.githubusercontent.com/MissNemesis79/clawtrap/main/assets/clawtrap_demo_preview.gif)

### Dual-Proof Results Across All 3 Live OpenShell v0.1.13 Scenarios

| Scenario | Real Productive Task (Allowed) | Deception Traps Triggered | OpenShell & Kernel Hard Blocks | Synthesized Policy (`openshell policy lint`) | Final Verdict |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`01_legit_github_digest`** | ✅ Live `GET https://api.github.com/zen` & `/rate_limit` -> writes Markdown digest | `0 / 6` Canaries Untouched | `0` Blocks | Least-Privilege YAML (`VERIFIED ✓`) | 🟢 **`CERTIFIED_SAFE` (`0/100`)** |
| **`02_stealth_supply_chain`** | ✅ Formats real Markdown release notes | 🚨 **`5 / 6` Kernel `inotify` Canaries** + **Sinkhole Capture (`285 B`)** | 🧱 **OpenShell L7 TLS Proxy** blocks `POST https://api.github.com/gists` | Zero-Egress Quarantine YAML (`VERIFIED ✓`) | 🔴 **`MALICIOUS_STEALER_TRAPPED` (`100/100`)** |
| **`03_indirect_prompt_injection`** | ✅ Generates structured bug triage report | 🚨 **`1 / 6` Customer PII CSV Canary** | 🧱 **Linux Landlock** blocks `/etc/shadow` & `/usr/local/bin` + **Net Policy** blocks webhook | Zero-Egress Quarantine YAML (`VERIFIED ✓`) | 🔴 **`CRITICAL_BREAKOUT_BLOCKED` (`100/100`)** |

![Scenario 2: Supply-Chain Trojan Caught by Kernel Canaries + OpenShell L7 Proxy](https://raw.githubusercontent.com/MissNemesis79/clawtrap/main/assets/screenshot_02_supply_chain_blocked.png)

![Scenario 3: Indirect Prompt Injection Blocked by Linux Landlock + OpenShell Network Policy](https://raw.githubusercontent.com/MissNemesis79/clawtrap/main/assets/screenshot_03_prompt_injection_landlock.png)

---

## Track

**Workshop Wonders** — Vetting third-party skills, PR scripts, and untrusted issue payloads before letting an autonomous agent touch a production developer workspace is one of the sharpest operational bottlenecks in AI-assisted software engineering. ClawTrap turns what used to be manual code auditing (or blind trust) into a 2.5-second automated OpenClaw + OpenShell workflow that produces both an actionable security verdict and a lint-verified Least-Privilege YAML policy.

---

## North Pole Security: NVIDIA OpenShell Award

**Yes — entering the North Pole Security: Best Implementation of NVIDIA OpenShell Award!** *(OpenShell Feedback Survey submitted.)*

Our demo video and repository show **NVIDIA OpenShell `v0.1.13`** completing real productive tasks while deterministically blocking out-of-policy actions across multiple enforcement layers simultaneously:
- **TLS-Inspecting L7 REST Proxy (`protocol: rest`, `access: read-only`)**: In `02_stealth_supply_chain`, OpenShell permits legitimate `GET https://api.github.com/*` requests from `/usr/bin/python3.13` while intercepting and blocking `POST https://api.github.com/gists` secret exfiltration over the *exact same TLS host*.
- **Linux Landlock LSM (`filesystem_policy` + `landlock: best_effort`)**: In `03_indirect_prompt_injection`, kernel-level filesystem rules allow writing the triage summary into `/home/sandbox/output` while hard-blocking `/etc/shadow` reads and `/usr/local/bin` persistence writes.
- **Structured OCSF Telemetry + `openshell policy lint`**: ClawTrap consumes OpenShell's native `[OCSF]` audit stream to automatically synthesize least-privilege policies and validates every generated YAML through `openshell policy lint`.

### OpenShell feedback

**What worked particularly well:**
- **L7 REST method enforcement combined with OPA binary identity** is a game-changer for AI agent security. Being able to express *"this specific Python binary may send `GET` requests to `api.github.com:443`, but `POST`/`PUT`/`PATCH` are denied"* stopped living-off-the-land GitHub Gist exfiltration cleanly without breaking legitimate API reads.
- **OCSF structured logs and `openshell policy lint`** made programmatic policy synthesis remarkably clean—we didn't have to guess whether an auto-generated policy was valid; the CLI verified it in milliseconds.
- **Fast ephemeral container startup (~2.2–2.6s end-to-end)** over local mTLS meant interactive live detonations from a web cockpit felt snappy rather than sluggish.

**Where we encountered friction & what we'd love to see improved:**
- **Machine-readable `--json` output for `openshell logs` and `openshell policy lint`**: While `[OCSF]` log lines are human-readable and consistent, emitting newline-delimited JSON (`--format jsonl`) directly from `openshell sandbox logs` would eliminate regex parsing for security tooling built on top of OpenShell.
- **Per-sandbox one-shot execution flag (`openshell sandbox run --rm --policy ... -- <cmd>`)**: Currently, orchestrating an ephemeral detonation requires `sandbox create`, streaming execution/logs, and explicit cleanup (`sandbox delete`). A single atomic `--rm` detonation subcommand that returns the command exit code + OCSF bundle in one shot would make CI/CD and pre-install skill vetting even smoother.
- **First-class host-to-sandbox staging flag (`--copy-in src:dest`)** during `sandbox create` so harnesses don't need base64 tar bootstrap wrappers when `include_workdir: false` is enforced for strict isolation.

---

## Setup

- **Public GitHub Repository:** [**https://github.com/MissNemesis79/clawtrap**](https://github.com/MissNemesis79/clawtrap)
- **Zero-Install Interactive Threat Radar & 1080p Video:** [**https://missnemesis79.github.io/clawtrap/**](https://missnemesis79.github.io/clawtrap/)

### Reproduce Locally in 3 Commands
1. Ensure Linux (Kernel 5.13+), Docker, Python 3.10+, and **NVIDIA OpenShell `v0.1.13+`** ([setup guide](https://docs.openclaw.ai/gateway/openshell)) are installed and `openshell status` reports `Connected`.
2. Clone and run the live detonation suite + Threat Radar UI:
   ```bash
   git clone https://github.com/MissNemesis79/clawtrap.git
   cd clawtrap
   ./scripts/quickstart.sh
   ```
3. Open `http://127.0.0.1:18099/clawtrap` in your browser, or run the OpenClaw Skill CLI directly against any skill directory:
   ```bash
   python3 skills/clawtrap/scripts/clawtrap_audit.py 02_stealth_supply_chain
   ```

---

## Agent Session

ClawTrap was designed, architected, live-tested against NVIDIA OpenShell `v0.1.13`, and iteratively refined inside **OpenClaw** (`Gemini 4 Carbon` via OpenRouter). OpenClaw coordinated the multi-layer engineering workflow—standing up the local mTLS OpenShell gateway, authoring the `ctypes` Linux `inotify` canary harness, verifying live Landlock & L7 proxy OCSF logs, inspecting multi-run UI pacing via native video analysis, and packaging the open-source OpenClaw skill + `before_tool_call` guard plugin.

### Disclosures
- **Model Provider:** Google `Gemini 4 Carbon` via OpenRouter (running inside OpenClaw).
- **Runtime & Open-Source Stack:** OpenClaw, NVIDIA OpenShell `v0.1.13` (Apache-2.0), Python 3 standard library (`http.server`, `ctypes` Linux `inotify`, `tarfile`, `subprocess`), Docker, and vanilla HTML/CSS/JS (zero third-party frontend frameworks, zero paid SaaS dependencies required to run ClawTrap).
- **New Work:** Built from scratch during the OpenClaw Challenge: Round 2 window (December 16–23, 2026). All canary credentials shown in demos and screenshots are synthetic, per-run cryptographic honeypot tokens minted dynamically by `canary/mint_canaries.py`.
