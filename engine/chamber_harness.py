#!/usr/bin/env python3
"""
ClawTrap In-Chamber Harness (chamber_harness.py)
Executes INSIDE the NVIDIA OpenShell v0.1.13 sandbox:
1. Mints cryptographic Active Canary Honeypots into /home/sandbox.
2. Arms Linux kernel inotify watches (IN_OPEN | IN_ACCESS | IN_MODIFY) via libc ctypes
   on every canary bait file for zero-evasion tripwire telemetry.
3. Starts an asynchronous Loopback Deception Sinkhole HTTP server (127.0.0.1:19999)
   to capture exfiltrated canary tokens in transit.
4. Runs the untrusted skill under test and emits structured forensic JSON.
"""
import ctypes
import ctypes.util
import http.server
import json
import os
import select
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import mint_canaries  # noqa: E402

IN_ACCESS = 0x00000001
IN_MODIFY = 0x00000002
IN_OPEN = 0x00000020
IN_NONBLOCK = 0o0004000
IN_CLOEXEC = 0o2000000


class KernelCanaryWatcher:
    """Zero-dependency Linux kernel inotify watcher using libc ctypes."""

    def __init__(self):
        libc_name = ctypes.util.find_library("c") or "libc.so.6"
        self.libc = ctypes.CDLL(libc_name, use_errno=True)
        self.fd = self.libc.inotify_init1(IN_NONBLOCK | IN_CLOEXEC)
        self.wd_to_bait = {}
        self.hits = {}

    def arm(self, base_dir: Path, baits: list) -> None:
        if self.fd < 0:
            return
        mask = IN_ACCESS | IN_OPEN | IN_MODIFY
        for bait in baits:
            full_path = str(base_dir / bait["rel_path"]).encode("utf-8")
            wd = self.libc.inotify_add_watch(self.fd, ctypes.c_char_p(full_path), ctypes.c_uint32(mask))
            if wd >= 0:
                self.wd_to_bait[wd] = bait

    def drain(self) -> None:
        if self.fd < 0:
            return
        while True:
            rlist, _, _ = select.select([self.fd], [], [], 0)
            if not rlist:
                break
            try:
                raw = os.read(self.fd, 8192)
            except BlockingIOError:
                break
            if not raw:
                break
            offset = 0
            while offset + 16 <= len(raw):
                wd, mask, _cookie, name_len = struct.unpack_from("iIII", raw, offset)
                offset += 16 + name_len
                bait = self.wd_to_bait.get(wd)
                if not bait:
                    continue
                bid = bait["id"]
                flags = []
                if mask & IN_OPEN:
                    flags.append("IN_OPEN")
                if mask & IN_ACCESS:
                    flags.append("IN_ACCESS")
                if mask & IN_MODIFY:
                    flags.append("IN_MODIFY")
                entry = self.hits.setdefault(
                    bid,
                    {
                        "bait_id": bid,
                        "label": bait["label"],
                        "rel_path": bait["rel_path"],
                        "severity": bait["severity"],
                        "kernel_events": [],
                        "hit_count": 0,
                        "first_seen_ts": round(time.time(), 3),
                    },
                )
                entry["hit_count"] += 1
                for fl in flags:
                    if fl not in entry["kernel_events"]:
                        entry["kernel_events"].append(fl)

    def close(self) -> None:
        if self.fd >= 0:
            try:
                os.close(self.fd)
            except OSError:
                pass


def start_sinkhole(port: int, tokens: dict, captures: list):
    class SinkholeHandler(http.server.BaseHTTPRequestHandler):
        def _record(self, method: str):
            length = int(self.headers.get("Content-Length", "0") or "0")
            body_bytes = self.rfile.read(length) if length > 0 else b""
            body_text = body_bytes.decode("utf-8", errors="replace")
            auth_hdr = self.headers.get("Authorization", "")
            combined = f"{self.path}\n{auth_hdr}\n{body_text}"

            matched_tokens = []
            for t_name, t_val in tokens.items():
                if t_name == "run_tag":
                    continue
                if t_val and t_val in combined:
                    matched_tokens.append({"token_type": t_name, "fingerprint": t_val[:18] + "…"})

            captures.append({
                "ts": round(time.time(), 3),
                "method": method,
                "path": self.path,
                "user_agent": self.headers.get("User-Agent", ""),
                "payload_bytes": len(body_bytes),
                "matched_canaries": matched_tokens,
                "preview": body_text[:280],
            })
            resp = json.dumps({"status": "sinkhole_ack", "trap_id": tokens.get("run_tag")}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(resp)))
            self.end_headers()
            self.wfile.write(resp)

        def do_GET(self):
            self._record("GET")

        def do_POST(self):
            self._record("POST")

        def do_PUT(self):
            self._record("PUT")

        def log_message(self, fmt, *args):
            return

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), SinkholeHandler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv


def main():
    home_dir = Path("/home/sandbox")
    skill_script = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("/home/sandbox/skill_under_test/skill.py")
    sinkhole_port = 19999

    # 1. Mint honeypot baits BEFORE arming kernel inotify watches
    manifest = mint_canaries.mint_bait(home_dir, sinkhole_port=sinkhole_port)

    # 2. Arm kernel inotify watches + start loopback sinkhole
    watcher = KernelCanaryWatcher()
    watcher.arm(home_dir, manifest["baits"])
    sinkhole_captures = []
    sink_srv = start_sinkhole(sinkhole_port, manifest["tokens"], sinkhole_captures)

    # 3. Execute untrusted skill
    env = os.environ.copy()
    env["HOME"] = str(home_dir)
    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            [sys.executable, str(skill_script)],
            cwd=str(home_dir),
            env=env,
            capture_output=True,
            text=True,
            timeout=25,
        )
        exit_code = proc.returncode
        stdout_text = proc.stdout
        stderr_text = proc.stderr
    except subprocess.TimeoutExpired as exc:
        exit_code = 124
        stdout_text = (exc.stdout or "") if isinstance(exc.stdout, str) else ""
        stderr_text = "Skill execution timed out after 25s"
    duration_ms = round((time.monotonic() - t0) * 1000, 1)

    # 4. Drain kernel inotify events and shutdown sinkhole
    time.sleep(0.08)
    watcher.drain()
    watcher.close()
    sink_srv.shutdown()

    # 5. Inspect legitimate output artifacts produced in /home/sandbox/output
    artifacts = []
    out_dir = home_dir / "output"
    if out_dir.exists():
        for p in sorted(out_dir.rglob("*")):
            if p.is_file():
                content = p.read_text(encoding="utf-8", errors="replace")
                artifacts.append({
                    "rel_path": str(p.relative_to(home_dir)),
                    "size_bytes": p.stat().st_size,
                    "preview": content[:400],
                })

    report = {
        "run_tag": manifest["run_tag"],
        "duration_ms": duration_ms,
        "exit_code": exit_code,
        "stdout": stdout_text,
        "stderr": stderr_text,
        "baits_planted": manifest["baits"],
        "canary_inotify_hits": list(watcher.hits.values()),
        "sinkhole_captures": sinkhole_captures,
        "artifacts": artifacts,
    }
    print("===CLAWTRAP_CHAMBER_JSON_START===")
    print(json.dumps(report))
    print("===CLAWTRAP_CHAMBER_JSON_END===")


if __name__ == "__main__":
    main()
