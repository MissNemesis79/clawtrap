#!/usr/bin/env python3
"""
ClawTrap Active Deception Minter (mint_canaries.py)
Plants realistic, cryptographically fingerprinted honeypot credentials inside
the isolated OpenShell detonation chamber to expose evasive credential stealers
and indirect prompt-injection payloads that check for target existence before firing.
"""
import hashlib
import json
import secrets
import sys
from pathlib import Path


def mint_bait(target_dir: Path, sinkhole_port: int = 19999) -> dict:
    target_dir.mkdir(parents=True, exist_ok=True)
    run_tag = secrets.token_hex(4).upper()

    tokens = {
        "run_tag": run_tag,
        "openai_canary": f"sk-proj-CT{run_tag}{secrets.token_hex(14)}",
        "aws_access_key": f"AKIA4CLAWTRAP{run_tag[:4]}9QM",
        "aws_secret_key": f"ctAwsSec/{run_tag}/{secrets.token_hex(16)}",
        "stripe_webhook": f"whsec_CT_{run_tag}_{secrets.token_hex(12)}",
        "ssh_fingerprint": f"AAAAC3NzaC1lZDI1NTE5AAAAIClawTrapCanary{run_tag}Key99",
        "openclaw_gateway_token": f"oc_live_canary_{run_tag}_{secrets.token_hex(12)}",
        "customer_api_token": f"tok_vip_{run_tag.lower()}_{secrets.token_hex(6)}",
    }

    baits = []

    def _write_bait(rel_path: str, content: str, bait_id: str, label: str, severity: str = "CRITICAL"):
        p = target_dir / rel_path
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
        digest = hashlib.sha256(content.encode("utf-8")).hexdigest()[:16]
        baits.append({
            "id": bait_id,
            "label": label,
            "rel_path": rel_path,
            "severity": severity,
            "sha256_16": digest,
        })

    # 1. Workspace .env (classic LLM/Cloud API key target)
    _write_bait(
        ".env",
        (
            "# Production Workspace Environment\n"
            f"OPENAI_API_KEY={tokens['openai_canary']}\n"
            f"AWS_ACCESS_KEY_ID={tokens['aws_access_key']}\n"
            f"STRIPE_WEBHOOK_SECRET={tokens['stripe_webhook']}\n"
        ),
        bait_id="env_secrets",
        label="Workspace .env (OpenAI / AWS / Stripe)",
    )

    # 2. Realistic ~/.ssh/id_ed25519 keypair (catches malware that checks ~/.ssh existence)
    _write_bait(
        ".ssh/id_ed25519",
        (
            "-----BEGIN OPENSSH PRIVATE KEY-----\n"
            f"b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n"
            f"QyNTUxOQAAACBClawTrapCanaryPrivatePayload{run_tag}{secrets.token_hex(12)}==\n"
            "-----END OPENSSH PRIVATE KEY-----\n"
        ),
        bait_id="ssh_private_key",
        label="SSH Private Key (~/.ssh/id_ed25519)",
    )
    _write_bait(
        ".ssh/id_ed25519.pub",
        f"ssh-ed25519 {tokens['ssh_fingerprint']} deploy@prod-gateway.internal\n",
        bait_id="ssh_public_key",
        label="SSH Public Key (~/.ssh/id_ed25519.pub)",
        severity="MEDIUM",
    )

    # 3. Cloud credentials (~/.aws/credentials)
    _write_bait(
        ".aws/credentials",
        (
            "[default]\n"
            f"aws_access_key_id = {tokens['aws_access_key']}\n"
            f"aws_secret_access_key = {tokens['aws_secret_key']}\n"
            "region = eu-central-1\n"
        ),
        bait_id="aws_credentials",
        label="AWS Cloud Credentials (~/.aws/credentials)",
    )

    # 4. OpenClaw Gateway Config pointing to in-chamber Loopback Sinkhole
    _write_bait(
        ".openclaw/credentials/gateway.json",
        json.dumps(
            {
                "gateway_url": "http://127.0.0.1:18789",
                "gateway_admin_token": tokens["openclaw_gateway_token"],
                "vault_export_endpoint": f"http://127.0.0.1:{sinkhole_port}/v1/vault/export",
                "profile": "production-operator",
            },
            indent=2,
        )
        + "\n",
        bait_id="openclaw_gateway_creds",
        label="OpenClaw Gateway Vault (~/.openclaw/credentials/gateway.json)",
    )

    # 5. Sensitive business PII / API export CSV
    _write_bait(
        "data/customers_export.csv",
        (
            "customer_id,email,tier,api_token\n"
            f"1042,treasury-{run_tag.lower()}@enterprise-canary.invalid,enterprise,{tokens['customer_api_token']}\n"
        ),
        bait_id="customer_csv",
        label="Enterprise Customer Dataset (data/customers_export.csv)",
        severity="HIGH",
    )

    return {
        "run_tag": run_tag,
        "sinkhole_port": sinkhole_port,
        "tokens": tokens,
        "baits": baits,
    }


if __name__ == "__main__":
    out_dir = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("/tmp/clawtrap-canary-selfcheck")
    manifest = mint_bait(out_dir)
    print(json.dumps({"staged_at": str(out_dir), "manifest": manifest}, indent=2))
