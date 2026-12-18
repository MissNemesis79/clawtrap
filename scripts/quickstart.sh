#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

echo "=== ClawTrap Quickstart (NVIDIA OpenShell + OpenClaw Quarantine Chamber) ==="
if ! command -v openshell >/dev/null 2>&1 && [ ! -x "$ROOT/bin/openshell" ]; then
  echo "[!] 'openshell' binary not found in PATH or ./bin/openshell."
  echo "    Install NVIDIA OpenShell v0.1.13+ (https://docs.openclaw.ai/gateway/openshell) and ensure 'openshell status' reports Connected."
  exit 1
fi

echo "[1/2] Running all 3 live Dual-Proof detonations inside NVIDIA OpenShell..."
python3 "$ROOT/engine/detonate.py"

echo "[2/2] Starting ClawTrap Live Threat Radar UI on http://127.0.0.1:18099/clawtrap ..."
exec python3 "$ROOT/web/server.py"
