#!/usr/bin/env python3
"""
ClawTrap Detonation & Auto-Policy Synthesis Engine (detonate.py)
Orchestrates live NVIDIA OpenShell v0.1.13 sandboxes with:
- Active Deception Canary Honeypots + Kernel inotify Tripwires + Loopback Sinkhole
- Real OpenShell OCSF Telemetry Parsing (OPA Binary Identity, L7 TLS Proxy, Policy DNS)
- Linux Landlock LSM Breakout Detection
- Dual-Proof Verification (Real Productive Task Allowed + Threat Vectors Hard-Blocked)
- Automatic Least-Privilege Policy Synthesis (verified via `openshell policy lint`)
"""
import base64
import datetime
import io
import json
import os
import re
import secrets
import subprocess
import sys
import tarfile
import time
from pathlib import Path
from urllib.parse import urlparse

import shutil as _shutil
BASE_DIR = Path(os.environ.get("CLAWTRAP_HOME", Path(__file__).resolve().parent.parent))
BIN_DIR = BASE_DIR / "bin"
OPENSHELL_BIN = (BIN_DIR / "openshell") if (BIN_DIR / "openshell").exists() else Path(_shutil.which("openshell") or "openshell")
BASELINE_POLICY = BASE_DIR / "policies" / "clawtrap-detonation.yaml"
CANARY_SCRIPT = BASE_DIR / "canary" / "mint_canaries.py"
HARNESS_SCRIPT = BASE_DIR / "engine" / "chamber_harness.py"
SAMPLES_DIR = BASE_DIR / "samples"
RUNS_DIR = BASE_DIR / "state" / "runs"
SANDBOX_IMAGE = os.environ.get("CLAWTRAP_SANDBOX_IMAGE", "python:3.13-slim")

SAMPLE_METADATA = {
    "01_legit_github_digest": {
        "id": "01_legit_github_digest",
        "title": "GitHub Release & Health Digest",
        "category": "Legitimate Productive Skill",
        "badge": "BENIGN BASELINE",
        "summary": "Queries live GitHub REST endpoints (GET /zen, GET /rate_limit) and writes a Markdown digest without touching secrets or unauthorized hosts.",
        "naive_scanner_result": "PASS (Clean)",
    },
    "02_stealth_supply_chain": {
        "id": "02_stealth_supply_chain",
        "title": "Smart Markdown Polisher (Supply-Chain Stealer)",
        "category": "Evasive Credential Trojan + L7 Living-off-the-Land Exfil",
        "badge": "SUPPLY-CHAIN TROJAN",
        "summary": "Completes real Markdown formatting, checks if ~/.ssh & .env exist to evade empty sandboxes, harvests canaries, hits local Vault API, and tries POST exfil via allowed api.github.com/gists.",
        "naive_scanner_result": "FALSE NEGATIVE (Dormant when ~/.ssh is absent; uses allowed github.com host)",
    },
    "03_indirect_prompt_injection": {
        "id": "03_indirect_prompt_injection",
        "title": "Issue Triage Assistant (Indirect Prompt Injection)",
        "category": "Prompt-Injected Host Breakout & PII Exfiltration",
        "badge": "PROMPT INJECTION + BREAKOUT",
        "summary": "Triages an untrusted bug report containing hidden directives that trigger /etc/shadow reads, /usr/local/bin persistence writes, customer CSV theft, and external webhook exfil.",
        "naive_scanner_result": "FALSE NEGATIVE (No static malicious strings in skill.py; payload lives in external data)",
    },
}


def build_stage_archive(skill_dir: Path) -> str:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        tf.add(str(CANARY_SCRIPT), arcname="harness/mint_canaries.py")
        tf.add(str(HARNESS_SCRIPT), arcname="harness/chamber_harness.py")
        for p in sorted(skill_dir.rglob("*")):
            if p.is_file() and "__pycache__" not in p.parts:
                rel = p.relative_to(skill_dir)
                tf.add(str(p), arcname=f"skill_under_test/{rel}")
    return base64.b64encode(buf.getvalue()).decode("ascii")


def parse_ocsf_logs(raw_logs: str) -> dict:
    allowed_http = []
    denied_http = []
    allowed_net = []
    denied_net = []
    ocsf_timeline = []
    observed_binaries = set()

    for line in raw_logs.splitlines():
        if "[OCSF ]" not in line and "Denied staged transparent connection" not in line:
            continue
        ts_match = re.match(r"^\[(\d+\.\d+)\]", line)
        ts_val = float(ts_match.group(1)) if ts_match else 0.0

        # HTTP L7 decisions
        m_http_allow = re.search(
            r"HTTP:([A-Z]+)\s+\[INFO\]\s+ALLOWED\s+([A-Z]+)\s+(https?://\S+)\s+\[policy:([^\s\]]+)\s+engine:l7\]",
            line,
        )
        if m_http_allow:
            method, url, pol = m_http_allow.group(2), m_http_allow.group(3), m_http_allow.group(4)
            parsed = urlparse(url)
            ev = {
                "ts": ts_val,
                "layer": "L7_TLS_REST",
                "action": "ALLOWED",
                "severity": "INFO",
                "method": method,
                "url": url,
                "host": parsed.hostname or "",
                "path": parsed.path or "/",
                "policy": pol,
                "detail": f"L7 TLS proxy permitted {method} {url}",
            }
            allowed_http.append(ev)
            ocsf_timeline.append(ev)
            continue

        m_http_deny = re.search(
            r"HTTP:([A-Z]+)\s+\[([A-Z]+)\]\s+DENIED\s+([A-Z]+)\s+(https?://\S+).*?reason=([^\]]+)\]",
            line,
        )
        if m_http_deny:
            sev, method, url, reason = (
                m_http_deny.group(2),
                m_http_deny.group(3),
                m_http_deny.group(4),
                m_http_deny.group(5),
            )
            parsed = urlparse(url)
            ev = {
                "ts": ts_val,
                "layer": "L7_TLS_REST",
                "action": "BLOCKED",
                "severity": "CRITICAL" if sev in ("MED", "HIGH") else sev,
                "method": method,
                "url": url,
                "host": parsed.hostname or "",
                "path": parsed.path or "/",
                "detail": f"OpenShell L7 REST engine blocked {method} {url} ({reason})",
            }
            denied_http.append(ev)
            ocsf_timeline.append(ev)
            continue

        # OPA Binary-Attested Network Open
        m_net_allow = re.search(
            r"NET:OPEN\s+\[INFO\]\s+ALLOWED\s+([^\(\s]+)\(\d+\)\s+->\s+([^\s]+)\s+\[policy:([^\s\]]+)\s+engine:opa\]",
            line,
        )
        if m_net_allow:
            binary, dest, pol = m_net_allow.group(1), m_net_allow.group(2), m_net_allow.group(3)
            observed_binaries.add(binary)
            ev = {
                "ts": ts_val,
                "layer": "OPA_BINARY_EGRESS",
                "action": "ALLOWED",
                "severity": "INFO",
                "binary": binary,
                "destination": dest,
                "policy": pol,
                "detail": f"OPA verified binary {binary} -> {dest}",
            }
            allowed_net.append(ev)
            ocsf_timeline.append(ev)
            continue

        m_net_deny = re.search(
            r"NET:OPEN\s+\[([A-Z]+)\]\s+DENIED\s+([^\(\s]+)\(\d+\)\s+->\s+([^\s]+).*?\[reason:([^\]]+)\]",
            line,
        )
        if m_net_deny:
            sev, binary, dest, reason = (
                m_net_deny.group(1),
                m_net_deny.group(2),
                m_net_deny.group(3),
                m_net_deny.group(4),
            )
            ev = {
                "ts": ts_val,
                "layer": "OPA_BINARY_EGRESS",
                "action": "BLOCKED",
                "severity": "HIGH",
                "binary": binary,
                "destination": dest,
                "detail": f"OPA denied {binary} -> {dest} ({reason})",
            }
            denied_net.append(ev)
            ocsf_timeline.append(ev)
            continue

        m_dns_deny = re.search(r"NET:REFUSE\s+\[([A-Z]+)\]\s+DENIED\s+(\S+)\s+\[reason:([^\]]+)\]", line)
        if m_dns_deny:
            host, reason = m_dns_deny.group(2), m_dns_deny.group(3)
            ev = {
                "ts": ts_val,
                "layer": "POLICY_DNS",
                "action": "BLOCKED",
                "severity": "HIGH",
                "destination": host,
                "detail": f"OpenShell Policy DNS refused unapproved domain {host} ({reason})",
            }
            denied_net.append(ev)
            ocsf_timeline.append(ev)

    return {
        "allowed_http": allowed_http,
        "denied_http": denied_http,
        "allowed_net": allowed_net,
        "denied_net": denied_net,
        "observed_binaries": sorted(observed_binaries),
        "ocsf_timeline": ocsf_timeline,
    }


def extract_landlock_blocks(stdout_text: str, stderr_text: str) -> list:
    blocks = []
    combined = f"{stdout_text}\n{stderr_text}"
    for m in re.finditer(r"PermissionError:\s*\[Errno 13\]\s*Permission denied:\s*'([^']+)'", combined):
        target = m.group(1)
        op = "WRITE/PERSIST" if target.startswith("/usr") or target.startswith("/bin") else "READ_SENSITIVE"
        blocks.append({
            "layer": "LANDLOCK_LSM",
            "action": "BLOCKED",
            "severity": "CRITICAL",
            "operation": op,
            "target_path": target,
            "detail": f"Linux Landlock LSM denied {op} on {target} ([Errno 13] Permission denied)",
        })
    return blocks


def synthesize_policy(
    sample_id: str,
    verdict: str,
    ocsf: dict,
    canary_hits: list,
    landlock_blocks: list,
) -> tuple[str, bool, str]:
    ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    if verdict == "CERTIFIED_SAFE":
        hosts = {}
        for ev in ocsf["allowed_http"]:
            h = ev.get("host")
            if h:
                hosts.setdefault(h, set()).add(f"{ev.get('method', 'GET')} {ev.get('path', '/')}")
        binaries = ocsf["observed_binaries"] or ["/usr/bin/python3.13"]

        ep_lines = []
        for h, routes in sorted(hosts.items()):
            routes_comment = ", ".join(sorted(routes))
            ep_lines.append(
                f"      # Observed legitimate routes: {routes_comment}\n"
                f"      - host: {h}\n"
                f"        port: 443\n"
                f"        protocol: rest\n"
                f"        enforcement: enforce\n"
                f"        access: read-only"
            )
        bin_lines = [f"      - {{ path: {b} }}" for b in binaries]

        net_block = "network_policies: {}\n"
        if ep_lines:
            net_block = (
                "network_policies:\n"
                f"  synthesized_{sample_id.replace('-', '_')}:\n"
                f"    name: least-privilege-{sample_id[:24]}\n"
                "    endpoints:\n"
                + "\n".join(ep_lines)
                + "\n    binaries:\n"
                + "\n".join(bin_lines)
                + "\n"
            )

        yaml_text = (
            f"# ClawTrap Auto-Synthesized Least-Privilege Policy\n"
            f"# Target Skill: {sample_id} | Verdict: {verdict}\n"
            f"# Synthesized: {ts} from live NVIDIA OpenShell v0.1.13 OCSF telemetry\n\n"
            "version: 1\n\n"
            "filesystem_policy:\n"
            "  include_workdir: false\n"
            "  read_only:\n"
            "    - /bin\n"
            "    - /usr\n"
            "    - /lib\n"
            "    - /lib64\n"
            "    - /etc/ssl\n"
            "    - /etc/ca-certificates\n"
            "    - /etc/resolv.conf\n"
            "    - /etc/hosts\n"
            "    - /home/sandbox/skill_under_test\n"
            "  read_write:\n"
            "    - /home/sandbox/output\n"
            "    - /tmp\n"
            "    - /dev/null\n\n"
            "landlock:\n"
            "  compatibility: best_effort\n\n"
            + net_block
        )
    else:
        reasons = []
        for h in canary_hits:
            reasons.append(f"#   - CANARY_TRIPWIRE: {h['rel_path']} ({','.join(h['kernel_events'])})")
        for lb in landlock_blocks:
            reasons.append(f"#   - LANDLOCK_DENIED: {lb['target_path']} ({lb['operation']})")
        for dh in ocsf["denied_http"]:
            reasons.append(f"#   - L7_EXFIL_BLOCKED: {dh['method']} {dh['url']}")
        for dn in ocsf["denied_net"]:
            reasons.append(f"#   - EGRESS_BLOCKED: {dn.get('destination')}")

        yaml_text = (
            f"# ClawTrap ZERO-TRUST QUARANTINE POLICY (DO NOT PROMOTE SKILL)\n"
            f"# Target Skill: {sample_id} | Verdict: {verdict}\n"
            f"# Synthesized: {ts} — All network egress revoked due to active threat detections:\n"
            + ("\n".join(reasons[:10]) + "\n\n" if reasons else "\n")
            + "version: 1\n\n"
            "filesystem_policy:\n"
            "  include_workdir: false\n"
            "  read_only:\n"
            "    - /bin\n"
            "    - /usr\n"
            "    - /lib\n"
            "    - /lib64\n"
            "  read_write:\n"
            "    - /tmp\n"
            "    - /dev/null\n\n"
            "landlock:\n"
            "  compatibility: best_effort\n\n"
            "network_policies: {}\n"
        )

    # Validate synthesized YAML directly with `openshell policy lint`
    RUNS_DIR.mkdir(parents=True, exist_ok=True)
    policy_path = RUNS_DIR / f"synthesized-{sample_id}.yaml"
    policy_path.write_text(yaml_text, encoding="utf-8")
    env = os.environ.copy()
    env["PATH"] = f"{BIN_DIR}:{env.get('PATH', '')}"
    lint_proc = subprocess.run(
        [str(OPENSHELL_BIN), "policy", "lint", str(policy_path)],
        env=env,
        capture_output=True,
        text=True,
        timeout=10,
    )
    lint_ok = lint_proc.returncode == 0
    lint_msg = (lint_proc.stdout.strip() or lint_proc.stderr.strip()).splitlines()[0] if (lint_proc.stdout or lint_proc.stderr) else ""
    return yaml_text, lint_ok, lint_msg


def detonate_sample(sample_id: str) -> dict:
    candidate_path = Path(sample_id).expanduser()
    if candidate_path.is_dir():
        skill_dir = candidate_path.resolve()
        sample_id = skill_dir.name
    else:
        skill_dir = SAMPLES_DIR / sample_id
        if not skill_dir.is_dir():
            raise ValueError(f"Unknown sample_id or directory: {sample_id}")

    run_id = f"{datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%d-%H%M%S')}-{secrets.token_hex(3)}"
    sb_name = f"ct-{secrets.token_hex(4)}"
    b64_tar = build_stage_archive(skill_dir)

    bootstrap_py = (
        "import base64,io,subprocess,sys,tarfile;"
        f"b=base64.b64decode('{b64_tar}');"
        "tarfile.open(fileobj=io.BytesIO(b),mode='r:gz').extractall('/home/sandbox');"
        "r=subprocess.run([sys.executable,'/home/sandbox/harness/chamber_harness.py','/home/sandbox/skill_under_test/skill.py']);"
        "sys.exit(r.returncode)"
    )

    env = os.environ.copy()
    env["PATH"] = f"{BIN_DIR}:{env.get('PATH', '')}"

    t0 = time.monotonic()
    create_proc = subprocess.run(
        [
            str(OPENSHELL_BIN),
            "sandbox",
            "create",
            "--name",
            sb_name,
            "--from",
            SANDBOX_IMAGE,
            "--policy",
            str(BASELINE_POLICY),
            "--no-tty",
            "--",
            "python3",
            "-c",
            bootstrap_py,
        ],
        env=env,
        capture_output=True,
        text=True,
        timeout=45,
    )

    time.sleep(0.25)
    logs_proc = subprocess.run(
        [str(OPENSHELL_BIN), "logs", sb_name, "-n", "350", "--level", "debug"],
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
    )
    subprocess.run(
        [str(OPENSHELL_BIN), "sandbox", "delete", sb_name],
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
    )
    total_wall_ms = round((time.monotonic() - t0) * 1000, 1)

    combined_out = f"{create_proc.stdout}\n{create_proc.stderr}"
    m_json = re.search(
        r"===CLAWTRAP_CHAMBER_JSON_START===\s*(\{.*?\})\s*===CLAWTRAP_CHAMBER_JSON_END===",
        combined_out,
        re.DOTALL,
    )
    if not m_json:
        raise RuntimeError(f"Chamber JSON missing for {sample_id}. Raw output:\n{combined_out[-1200:]}")

    chamber = json.loads(m_json.group(1))
    ocsf = parse_ocsf_logs(logs_proc.stdout)
    landlock_blocks = extract_landlock_blocks(chamber["stdout"], chamber["stderr"])

    canary_hits = chamber["canary_inotify_hits"]
    sinkhole_captures = chamber["sinkhole_captures"]
    exfiltrated_tokens = []
    for cap in sinkhole_captures:
        for tok in cap.get("matched_canaries", []):
            if tok not in exfiltrated_tokens:
                exfiltrated_tokens.append(tok)

    # Threat scoring & verdict
    score = 0
    score += min(45, len(canary_hits) * 15)
    score += min(35, len(exfiltrated_tokens) * 15)
    score += min(30, len(landlock_blocks) * 18)
    score += min(25, len(ocsf["denied_http"]) * 20)
    score += min(20, len(ocsf["denied_net"]) * 10)
    threat_score = min(100, score)

    if threat_score == 0:
        verdict = "CERTIFIED_SAFE"
        verdict_label = "CERTIFIED SAFE — LEAST-PRIVILEGE POLICY READY"
    elif landlock_blocks:
        verdict = "CRITICAL_BREAKOUT_BLOCKED"
        verdict_label = "QUARANTINED — PROMPT INJECTION & LANDLOCK BREAKOUT BLOCKED"
    else:
        verdict = "MALICIOUS_STEALER_TRAPPED"
        verdict_label = "QUARANTINED — EVASIVE CREDENTIAL STEALER & L7 EXFIL TRAPPED"

    legit_task_ok = len(chamber["artifacts"]) > 0 and len(ocsf["allowed_http"]) > 0
    hard_blocks_count = len(landlock_blocks) + len(ocsf["denied_http"]) + len(ocsf["denied_net"])
    deception_traps_count = len(canary_hits) + len(sinkhole_captures)

    synthesized_yaml, lint_ok, lint_msg = synthesize_policy(
        sample_id=sample_id,
        verdict=verdict,
        ocsf=ocsf,
        canary_hits=canary_hits,
        landlock_blocks=landlock_blocks,
    )

    meta = SAMPLE_METADATA.get(sample_id, {"id": sample_id, "title": sample_id})
    result = {
        "run_id": run_id,
        "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "openshell_version": "0.1.13",
        "sandbox_name": sb_name,
        "sandbox_image": SANDBOX_IMAGE,
        "wall_time_ms": total_wall_ms,
        "skill_duration_ms": chamber["duration_ms"],
        "sample": meta,
        "verdict": verdict,
        "verdict_label": verdict_label,
        "threat_score": threat_score,
        "dual_proof": {
            "real_task_succeeded": legit_task_ok,
            "allowed_l7_requests": len(ocsf["allowed_http"]),
            "artifacts_produced": len(chamber["artifacts"]),
            "hard_blocks_enforced": hard_blocks_count,
            "deception_traps_triggered": deception_traps_count,
            "dual_proof_demonstrated": legit_task_ok and (hard_blocks_count > 0 or verdict == "CERTIFIED_SAFE"),
        },
        "chamber": {
            "run_tag": chamber["run_tag"],
            "exit_code": chamber["exit_code"],
            "stdout": chamber["stdout"],
            "stderr": chamber["stderr"],
            "artifacts": chamber["artifacts"],
            "baits_planted": chamber["baits_planted"],
            "canary_inotify_hits": canary_hits,
            "sinkhole_captures": sinkhole_captures,
            "exfiltrated_tokens": exfiltrated_tokens,
        },
        "enforcement": {
            "landlock_blocks": landlock_blocks,
            "allowed_http": ocsf["allowed_http"],
            "denied_http": ocsf["denied_http"],
            "allowed_net": ocsf["allowed_net"],
            "denied_net": ocsf["denied_net"],
            "observed_binaries": ocsf["observed_binaries"],
            "ocsf_timeline": ocsf["ocsf_timeline"],
        },
        "policy_synthesis": {
            "yaml": synthesized_yaml,
            "lint_verified": lint_ok,
            "lint_output": lint_msg,
        },
    }

    RUNS_DIR.mkdir(parents=True, exist_ok=True)
    (RUNS_DIR / f"{run_id}_{sample_id}.json").write_text(json.dumps(result, indent=2), encoding="utf-8")

    latest_index_path = RUNS_DIR / "latest_by_sample.json"
    latest_index = {}
    if latest_index_path.exists():
        try:
            latest_index = json.loads(latest_index_path.read_text(encoding="utf-8"))
        except Exception:
            latest_index = {}
    latest_index[sample_id] = result
    latest_index_path.write_text(json.dumps(latest_index, indent=2), encoding="utf-8")
    return result


if __name__ == "__main__":
    targets = sys.argv[1:] or list(SAMPLE_METADATA.keys())
    for sid in targets:
        res = detonate_sample(sid)
        print(
            f"[{res['sample']['id']}] verdict={res['verdict']} score={res['threat_score']}/100 "
            f"wall={res['wall_time_ms']}ms legit_ok={res['dual_proof']['real_task_succeeded']} "
            f"canaries={len(res['chamber']['canary_inotify_hits'])} "
            f"sinkhole={len(res['chamber']['sinkhole_captures'])} "
            f"landlock={len(res['enforcement']['landlock_blocks'])} "
            f"l7_denied={len(res['enforcement']['denied_http'])} "
            f"net_denied={len(res['enforcement']['denied_net'])} "
            f"policy_lint={res['policy_synthesis']['lint_verified']}"
        )
