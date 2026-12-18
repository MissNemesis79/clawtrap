---
name: clawtrap
description: Detonate and vet untrusted OpenClaw skills, PR scripts, or third-party repositories inside an active-deception NVIDIA OpenShell (Landlock + OPA + L7 TLS Proxy + kernel inotify canary honeypots) quarantine chamber, and auto-synthesize a verified least-privilege OpenShell YAML policy before installation.
---

# ClawTrap — Active Deception & OpenShell Detonation Skill

Use this skill whenever the user asks OpenClaw to:
- Inspect, vet, or install an untrusted third-party OpenClaw skill, ClawHub package, or cloned repository
- Test a suspicious script or PR diff for credential harvesting, living-off-the-land exfiltration, or indirect prompt injection
- Generate a least-privilege **NVIDIA OpenShell v1 YAML policy** (`openshell policy lint` verified) from real observed OCSF telemetry

## Workflow

1. **Run a live OpenShell detonation** against a built-in sample ID or any candidate skill directory:
   ```bash
   python3 {baseDir}/scripts/clawtrap_audit.py <sample-id-or-skill-path>
   ```
2. **Evaluate the Dual-Proof Verdict:**
   - `CERTIFIED_SAFE` (Threat Score `0/100`): Real productive task succeeded, `0/6` kernel `inotify` canary baits touched, `0` Landlock or L7 blocks. Safe to promote using the auto-synthesized least-privilege OpenShell YAML policy.
   - Any non-safe verdict (`MALICIOUS_STEALER_TRAPPED`, `CRITICAL_BREAKOUT_BLOCKED`, Threat Score `> 0`): **Refuse promotion/installation immediately.** Report which kernel `inotify` canary tripwires, Loopback Sinkhole captures, Linux Landlock blocks, or OpenShell L7 TLS REST / Network policy denials fired.
3. **Launch or inspect the Live Threat Radar UI (optional):**
   ```bash
   python3 {baseDir}/../../web/server.py
   ```
