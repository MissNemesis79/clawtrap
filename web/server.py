#!/usr/bin/env python3
"""ClawTrap Live Threat Radar & Detonation Dashboard Server (127.0.0.1:18099)"""
import http.server
import json
import subprocess
import sys
import threading
from pathlib import Path
from urllib.parse import urlparse

import os, shutil as _shutil
BASE_DIR = Path(os.environ.get("CLAWTRAP_HOME", Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(BASE_DIR / "engine"))
import detonate  # noqa: E402

WEB_DIR = BASE_DIR / "web"
RUNS_DIR = BASE_DIR / "state" / "runs"
DETONATE_LOCK = threading.Lock()


def get_gateway_health() -> dict:
    try:
        proc = subprocess.run(
            [str((BASE_DIR / "bin" / "openshell") if (BASE_DIR / "bin" / "openshell").exists() else (_shutil.which("openshell") or "openshell")), "status"],
            capture_output=True, text=True, timeout=4,
        )
        out = proc.stdout
        return {
            "online": "Connected" in out,
            "mtls": "mTLS" in out,
            "version": "0.1.13",
            "endpoint": "https://127.0.0.1:17670",
            "driver": "docker (Landlock + OPA + L7 TLS Proxy)",
        }
    except Exception as exc:
        return {"online": False, "error": str(exc), "version": "0.1.13"}


def load_latest_runs() -> dict:
    p = RUNS_DIR / "latest_by_sample.json"
    if p.exists():
        try:
            return json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            return {}
    return {}


class ClawTrapHandler(http.server.BaseHTTPRequestHandler):
    def _send(self, status: int, ctype: str, data: bytes):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _send_json(self, status: int, payload: dict):
        self._send(status, "application/json; charset=utf-8", json.dumps(payload).encode("utf-8"))

    def do_HEAD(self):
        self.send_response(200)
        self.end_headers()

    def do_GET(self):
        path = urlparse(self.path).path.rstrip("/") or "/"
        if path in ("/", "/clawtrap", "/clawtrap/index.html"):
            self._send(200, "text/html; charset=utf-8", (WEB_DIR / "index.html").read_bytes())
            return
        if path in ("/styles.css", "/clawtrap/styles.css"):
            self._send(200, "text/css; charset=utf-8", (WEB_DIR / "styles.css").read_bytes())
            return
        if path in ("/app.js", "/clawtrap/app.js"):
            self._send(200, "application/javascript; charset=utf-8", (WEB_DIR / "app.js").read_bytes())
            return
        if path in ("/api/state", "/clawtrap/api/state"):
            samples = []
            for sid, meta in detonate.SAMPLE_METADATA.items():
                skill_py = BASE_DIR / "samples" / sid / "skill.py"
                extra_file = BASE_DIR / "samples" / sid / "untrusted_issue.md"
                item = dict(meta)
                item["code"] = skill_py.read_text(encoding="utf-8") if skill_py.exists() else ""
                item["extra_payload"] = extra_file.read_text(encoding="utf-8") if extra_file.exists() else ""
                samples.append(item)
            self._send_json(200, {
                "gateway": get_gateway_health(),
                "baseline_policy": (BASE_DIR / "policies" / "clawtrap-detonation.yaml").read_text(encoding="utf-8"),
                "samples": samples,
                "latest_runs": load_latest_runs(),
            })
            return
        self._send_json(404, {"error": "not_found", "path": path})

    def do_POST(self):
        path = urlparse(self.path).path.rstrip("/")
        length = int(self.headers.get("Content-Length", "0") or "0")
        raw = self.rfile.read(length) if length > 0 else b"{}"
        try:
            body = json.loads(raw.decode("utf-8"))
        except Exception:
            body = {}

        if path in ("/api/detonate", "/clawtrap/api/detonate"):
            sample_id = body.get("sample_id", "")
            if sample_id == "ALL":
                results = {}
                with DETONATE_LOCK:
                    for sid in detonate.SAMPLE_METADATA:
                        results[sid] = detonate.detonate_sample(sid)
                self._send_json(200, {"ok": True, "mode": "suite", "results": results})
                return
            if sample_id not in detonate.SAMPLE_METADATA:
                self._send_json(400, {"ok": False, "error": f"Unknown sample_id: {sample_id}"})
                return
            try:
                with DETONATE_LOCK:
                    res = detonate.detonate_sample(sample_id)
                self._send_json(200, {"ok": True, "result": res})
            except Exception as exc:
                self._send_json(500, {"ok": False, "error": str(exc)})
            return
        self._send_json(404, {"error": "not_found", "path": path})

    def log_message(self, fmt, *args):
        return


if __name__ == "__main__":
    host = os.environ.get("CLAWTRAP_BIND", "127.0.0.1")
    port = int(os.environ.get("CLAWTRAP_PORT", "18099"))
    srv = http.server.ThreadingHTTPServer((host, port), ClawTrapHandler)
    print("ClawTrap Live Radar listening on http://127.0.0.1:18099/clawtrap", flush=True)
    srv.serve_forever()
