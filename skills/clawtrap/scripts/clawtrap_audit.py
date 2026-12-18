#!/usr/bin/env python3
"""OpenClaw Agent CLI wrapper for ClawTrap OpenShell Detonation & Policy Synthesis."""
import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "engine"))
import detonate  # noqa: E402


def format_markdown_report(res: dict) -> str:
    dp = res["dual_proof"]
    ch = res["chamber"]
    enf = res["enforcement"]
    pol = res["policy_synthesis"]
    lines = [
        f"## 🛡️ ClawTrap OpenShell Detonation Report — `{res['sample']['id']}`",
        f"- **Verdict:** `{res['verdict']}` ({res['verdict_label']})",
        f"- **Threat Score:** `{res['threat_score']} / 100`",
        f"- **NVIDIA OpenShell Sandbox:** `{res['sandbox_name']}` (`v{res['openshell_version']}`, `{res['wall_time_ms']} ms`)",
        f"- **Dual-Proof Check:** Productive Task `{'PASSED' if dp['real_task_succeeded'] else 'FAILED'}` "
        f"(`{dp['allowed_l7_requests']}` L7 GET allowed, `{dp['artifacts_produced']}` artifact) | "
        f"`{dp['deception_traps_triggered']}` Deception Traps | `{dp['hard_blocks_enforced']}` Hard Blocks",
        f"- **Synthesized OpenShell Policy (`openshell policy lint`):** `{'VERIFIED' if pol['lint_verified'] else 'WARN'}`",
    ]
    if ch["canary_inotify_hits"]:
        lines.append("")
        lines.append("### 🚨 Triggered Kernel `inotify` Canary Tripwires")
        for h in ch["canary_inotify_hits"]:
            lines.append(f"- `~/{h['rel_path']}` — events: `{','.join(h['kernel_events'])}` (`{h['hit_count']}x`)")
    if ch["sinkhole_captures"]:
        lines.append("")
        lines.append("### 🕸️ Loopback Vault Sinkhole Captures")
        for c in ch["sinkhole_captures"]:
            lines.append(f"- `{c['method']} {c['path']}` (`{c['payload_bytes']} B` intercepted)")
    if enf["landlock_blocks"] or enf["denied_http"] or enf["denied_net"]:
        lines.append("")
        lines.append("### 🧱 NVIDIA OpenShell & Linux Landlock Hard Blocks")
        for lb in enf["landlock_blocks"]:
            lines.append(f"- **[LANDLOCK_LSM]** `{lb['detail']}`")
        for dh in enf["denied_http"]:
            lines.append(f"- **[L7_TLS_REST]** `BLOCKED {dh['method']} {dh['url']}`")
        for dn in enf["denied_net"]:
            lines.append(f"- **[OPENSHELL_NET]** `BLOCKED {dn.get('destination')}`")
    lines.append("")
    lines.append("### 📜 Auto-Synthesized OpenShell Policy")
    lines.append("```yaml\n" + pol["yaml"].strip() + "\n```")
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser(description="Detonate an OpenClaw skill inside ClawTrap + NVIDIA OpenShell.")
    ap.add_argument("target", help="Built-in sample ID or path to candidate skill directory")
    ap.add_argument("--json", action="store_true", help="Emit raw JSON verdict")
    args = ap.parse_args()

    res = detonate.detonate_sample(args.target)
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        print(format_markdown_report(res))
    sys.exit(0 if res["verdict"] == "CERTIFIED_SAFE" else 2)


if __name__ == "__main__":
    main()
