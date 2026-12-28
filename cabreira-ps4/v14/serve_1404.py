#!/usr/bin/env python3
"""
Cabreira PS4 14.04 Jailbreak Server
Standalone Python HTTP server for one-button PS4 jailbreak execution
"""

import hashlib
import http.server
import socketserver
import socket
import sys
import os
import re
import json
import time
import datetime
import urllib.parse
import queue
import threading

LISTEN_PORT = 1992
if "--port" in sys.argv:
    idx = sys.argv.index("--port")
    if idx + 1 < len(sys.argv):
        LISTEN_PORT = int(sys.argv[idx + 1])

SERVER_ROOT = os.path.dirname(os.path.abspath(__file__))
LOG_FILE = os.path.join(SERVER_ROOT, "jailbreak_log.txt")

CMD_QUEUE = queue.Queue()
ACTIVE_COMMAND = None
ACTIVE_CMD_TIME = 0.0
CMD_MAX_WAIT = 300
CMD_ATTEMPT_COUNT = 0
CMD_MAX_ATTEMPTS = 1
CMD_LOCK = threading.Lock()

LATEST_POLL = 0.0

TRANSCRIPT = []
TRANSCRIPT_COND = threading.Condition()

EXPLOIT_LOCK = threading.Lock()
EXPLOIT_STATE = {
    "phase": "idle",
    "current_step": 0,
    "total_steps": 7,
    "message": "",
    "success": None,
    "failure": None,
    "steps_data": [],
    "timestamp": None
}

EXPLOIT_SEQUENCE = [
    ("kernel chain + .text patches", "stages/01_fire_bh.js", None,
     ('"JLE":true', '"bad":0,"sy_call":true')),
    ("safe-exit gate", None,
     '(function(){return JSON.stringify({safe:window.__SR_SAFE===true,'
     'verdict:(window.__SR&&window.__SR.VERDICT)||null});})()',
     '"verdict":"SAFE-TO-DIE"'),
    ("HEN loader", "stages/02_hen_def.js", None, "H4 ready"),
    ("payload allowlist", None, "H4.load()", '"passed":true'),
    ("map RWX + copy", None, "H4.mapit()", '"spotBad":0'),
    ("byte read-back", None, "H4.check()", '"ready":true'),
    ("launch", None, "H4.go('LAUNCH')", '"started":true'),
]


def add_transcript_entry(entry_type, content):
    with TRANSCRIPT_COND:
        TRANSCRIPT.append({
            "index": len(TRANSCRIPT),
            "type": entry_type,
            "content": content,
            "timestamp": datetime.datetime.now().isoformat()
        })
        TRANSCRIPT_COND.notify_all()


def wait_for_response(start_index, timeout_sec):
    deadline = time.time() + timeout_sec
    while True:
        with TRANSCRIPT_COND:
            for entry in TRANSCRIPT[start_index:]:
                if entry["type"] == "response":
                    return entry["content"]
            remaining = deadline - time.time()
            if remaining <= 0:
                return None
            TRANSCRIPT_COND.wait(timeout=min(remaining, 1.0))


def parse_response_variants(raw_response):
    variants = [raw_response]
    s = raw_response
    for _ in range(4):
        t = s.strip()
        if len(t) < 2 or t[0] != '"' or t[-1] != '"':
            break
        try:
            s = json.loads(t)
        except Exception:
            break
        if not isinstance(s, str):
            break
        variants.append(s)
    return variants


def check_gate_match(gate_text, response_variants):
    gates = gate_text if isinstance(gate_text, tuple) else (gate_text,)
    return all(any(g in v for v in response_variants) for g in gates)


def run_exploit_sequence(start_step=1):
    global EXPLOIT_STATE

    for step_num, (label, file_path, code_literal, gate_check) in enumerate(EXPLOIT_SEQUENCE, 1):
        if step_num < start_step:
            continue

        if file_path:
            file_full_path = os.path.join(SERVER_ROOT, file_path.replace("/", os.sep))
            try:
                with open(file_full_path, "r", encoding="utf-8") as f:
                    code_to_send = f.read()
            except Exception as ex:
                with EXPLOIT_LOCK:
                    EXPLOIT_STATE["phase"] = "failed"
                    EXPLOIT_STATE["failure"] = f"Cannot read {file_path}: {str(ex)}"
                    EXPLOIT_STATE["success"] = False
                return
            source = code_to_send
        else:
            source = code_literal

        with EXPLOIT_LOCK:
            EXPLOIT_STATE["current_step"] = step_num
            EXPLOIT_STATE["message"] = label
            EXPLOIT_STATE["phase"] = "running"

        add_transcript_entry("log", f"STEP{step_num}-SEND: {label} ({len(source)} B)")
        print(f"[{datetime.datetime.now().strftime('%H:%M:%S')}] STEP {step_num}/{len(EXPLOIT_SEQUENCE)} - {label}")

        transcript_index_before = len(TRANSCRIPT)
        CMD_QUEUE.put(source)

        timeout_duration = 600 if file_path else 180
        response = wait_for_response(transcript_index_before, timeout_duration)

        if response is None:
            with EXPLOIT_LOCK:
                EXPLOIT_STATE["phase"] = "failed"
                EXPLOIT_STATE["failure"] = f"Step {step_num} ({label}) - No response"
                EXPLOIT_STATE["success"] = False
                EXPLOIT_STATE["steps_data"].append({
                    "num": step_num,
                    "label": label,
                    "passed": False,
                    "response": None
                })
            add_transcript_entry("log", f"STEP{step_num}-TIMEOUT: {label}")
            return

        variants = parse_response_variants(response)
        gate_passed = check_gate_match(gate_check, variants)

        with EXPLOIT_LOCK:
            EXPLOIT_STATE["steps_data"].append({
                "num": step_num,
                "label": label,
                "passed": gate_passed,
                "gate": gate_check,
                "response": response[:400]
            })

        add_transcript_entry("log", f"STEP{step_num}-{'PASS' if gate_passed else 'FAIL'}: {label}")
        print(f"[{datetime.datetime.now().strftime('%H:%M:%S')}] STEP {step_num} - {label} - {'PASS' if gate_passed else 'FAIL'}")

        if not gate_passed:
            with EXPLOIT_LOCK:
                EXPLOIT_STATE["phase"] = "failed"
                EXPLOIT_STATE["success"] = False
                EXPLOIT_STATE["failure"] = f"Gate check failed at step {step_num}"
            return

    with EXPLOIT_LOCK:
        EXPLOIT_STATE["phase"] = "done"
        EXPLOIT_STATE["success"] = True
        EXPLOIT_STATE["message"] = "HEN launched"

    add_transcript_entry("log", "EXPLOIT-COMPLETE: All stages passed")
    print(f"[{datetime.datetime.now().strftime('%H:%M:%S')}] EXPLOIT COMPLETE - All stages passed")


class CabreiraHandler(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=SERVER_ROOT, **kwargs)

    def log_message(self, fmt, *args):
        msg = fmt % args
        if "POST" in msg:
            return
        sys.stdout.write(f"[{datetime.datetime.now().strftime('%H:%M:%S')}] {msg}\n")

    def guess_type(self, path):
        if path.endswith(".appcache"):
            return "text/cache-manifest"
        return super().guess_type(path)

    def send_json_response(self, obj):
        body = json.dumps(obj).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except Exception:
            pass

    def end_headers(self):
        if self.path.endswith(".appcache"):
            self.send_header("Cache-Control", "no-cache, no-store, must-revalidate")
        else:
            basename = self.path.split("?", 1)[0].rsplit("/", 1)[-1] or "index.html"
            if basename in ("index.html", "core.js", "chain_afunix.js",
                          "01_fire_bh.js", "02_hen_def.js", "h.html"):
                self.send_header("Cache-Control", "no-cache, no-store, must-revalidate")
                self.send_header("Pragma", "no-cache")
                self.send_header("Expires", "0")
        super().end_headers()

    def get_body(self):
        try:
            content_len = int(self.headers.get("Content-Length", 0))
        except ValueError:
            content_len = 0
        return self.rfile.read(content_len).decode("utf-8", "replace") if content_len > 0 else ""

    def do_GET(self):
        route_path = self.path.split("?", 1)[0].lstrip("/")

        if route_path == "transcript":
            query_params = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            try:
                since_idx = int((query_params.get("since") or ["0"])[0])
            except ValueError:
                since_idx = 0

            deadline = time.time() + 20
            with TRANSCRIPT_COND:
                if since_idx > len(TRANSCRIPT):
                    since_idx = 0
                while len(TRANSCRIPT) <= since_idx and time.time() < deadline:
                    TRANSCRIPT_COND.wait(timeout=1.0)
                new_items = TRANSCRIPT[since_idx:]

            self.send_json_response({
                "next_index": since_idx + len(new_items),
                "items": new_items,
                "queue_depth": CMD_QUEUE.qsize()
            })
            return

        if route_path == "command":
            global ACTIVE_COMMAND, ACTIVE_CMD_TIME, CMD_ATTEMPT_COUNT, LATEST_POLL

            now = time.time()
            LATEST_POLL = now

            with CMD_LOCK:
                if (ACTIVE_COMMAND is not None and
                    now - ACTIVE_CMD_TIME > CMD_MAX_WAIT and
                    CMD_ATTEMPT_COUNT >= CMD_MAX_ATTEMPTS):
                    add_transcript_entry("log", f"CMD-DROP: Killed page {CMD_ATTEMPT_COUNT} times")
                    ACTIVE_COMMAND = None
                    CMD_ATTEMPT_COUNT = 0

                if ACTIVE_COMMAND is not None and now - ACTIVE_CMD_TIME > CMD_MAX_WAIT:
                    cmd = ACTIVE_COMMAND
                    ACTIVE_CMD_TIME = now
                    CMD_ATTEMPT_COUNT += 1
                    add_transcript_entry("log", f"CMD-RETRY: No result in {CMD_MAX_WAIT}s")
                    b = cmd.encode("utf-8", "replace")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain")
                    self.send_header("Content-Length", str(len(b)))
                    self.end_headers()
                    try:
                        self.wfile.write(b)
                    except Exception:
                        pass
                    return

                if ACTIVE_COMMAND is not None:
                    self.send_response(204)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return

            try:
                cmd = CMD_QUEUE.get(timeout=25)
            except queue.Empty:
                self.send_response(204)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return

            with CMD_LOCK:
                ACTIVE_COMMAND = cmd
                ACTIVE_CMD_TIME = time.time()
                CMD_ATTEMPT_COUNT = 1

            b = cmd.encode("utf-8", "replace")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            try:
                self.wfile.write(b)
            except Exception:
                pass
            return

        if route_path == "jailbreak_start":
            with EXPLOIT_LOCK:
                busy = EXPLOIT_STATE["phase"] == "running"
                complete = EXPLOIT_STATE["phase"] == "done"

            if busy or complete:
                self.send_json_response({
                    "ok": False,
                    "phase": EXPLOIT_STATE["phase"],
                    "reason": f"Already {EXPLOIT_STATE['phase']}"
                })
                return

            with EXPLOIT_LOCK:
                EXPLOIT_STATE["phase"] = "running"
                EXPLOIT_STATE["current_step"] = 0
                EXPLOIT_STATE["message"] = "Starting"
                EXPLOIT_STATE["success"] = None
                EXPLOIT_STATE["failure"] = None
                EXPLOIT_STATE["steps_data"] = []
                EXPLOIT_STATE["timestamp"] = datetime.datetime.now().isoformat()

            start_from = 1
            if "?" in self.path:
                match = re.search(r"(?:^|&)from=(\d+)", self.path.split("?", 1)[1])
                if match:
                    start_from = max(1, min(len(EXPLOIT_SEQUENCE), int(match.group(1))))

            threading.Thread(target=run_exploit_sequence, args=(start_from,), daemon=True).start()
            self.send_json_response({
                "ok": True,
                "phase": "running",
                "from": start_from,
                "total": len(EXPLOIT_SEQUENCE)
            })
            return

        if route_path == "jailbreak_status":
            with EXPLOIT_LOCK:
                state_copy = dict(EXPLOIT_STATE)
                state_copy["steps_data"] = list(EXPLOIT_STATE["steps_data"])

            with TRANSCRIPT_COND:
                logs = [e["content"] for e in TRANSCRIPT[-14:] if e["type"] == "log"]

            age = (time.time() - LATEST_POLL) if LATEST_POLL else None
            state_copy["console_connected"] = bool(age is not None and age < 32)
            state_copy["recent_logs"] = logs

            self.send_json_response(state_copy)
            return

        return super().do_GET()

    def do_POST(self):
        route_path = self.path.split("?", 1)[0].lstrip("/")

        if route_path == "send_command":
            cmd = self.get_body().strip()
            if cmd:
                CMD_QUEUE.put(cmd)
                add_transcript_entry("command", cmd)
            self.send_json_response({"ok": bool(cmd), "queue": CMD_QUEUE.qsize()})
            return

        if route_path == "command_result":
            raw = self.get_body()
            global ACTIVE_COMMAND, CMD_ATTEMPT_COUNT
            with CMD_LOCK:
                ACTIVE_COMMAND = None
                CMD_ATTEMPT_COUNT = 0
            add_transcript_entry("response", raw)
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            try:
                self.wfile.write(b"ok")
            except Exception:
                pass
            return

        if route_path == "log_event":
            body = self.get_body()
            params = urllib.parse.parse_qs(body, keep_blank_values=True)
            tag = (params.get("tag") or [""])[0]
            detail = (params.get("detail") or [""])[0]

            timestamp = datetime.datetime.now().strftime("%H:%M:%S")
            print(f"[{timestamp}] {tag}: {detail}")
            add_transcript_entry("event", f"{tag}: {detail}")

            with open(LOG_FILE, "a", encoding="utf-8") as f:
                f.write(f"{timestamp}\t{tag}\t{detail}\n")

            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", "2")
            self.end_headers()
            try:
                self.wfile.write(b"ok")
            except Exception:
                pass
            return

        self.send_response(404)
        self.send_header("Content-Length", "0")
        self.end_headers()


class ThreadedServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def get_local_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(0.2)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return "127.0.0.1"


def main():
    ip = get_local_ip()
    if "--ip" in sys.argv:
        pos = sys.argv.index("--ip")
        if pos + 1 < len(sys.argv):
            ip = sys.argv[pos + 1]

    print()
    print("=" * 70)
    print("CABREIRA PS4 14.04 JAILBREAK SERVER")
    print("=" * 70)
    print()
    print(f"Open on PS4 Browser: http://{ip}:{LISTEN_PORT}/index.html")
    print()
    print(f"Server Root: {SERVER_ROOT}")
    print(f"Log File:    {LOG_FILE}")
    print()

    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(f"\n=== Session started {datetime.datetime.now().isoformat()} ===\n")

    try:
        with ThreadedServer(("0.0.0.0", LISTEN_PORT), CabreiraHandler) as httpd:
            print(f"Listening on 0.0.0.0:{LISTEN_PORT}")
            print("Press Ctrl+C to stop\n")
            httpd.serve_forever()
    except KeyboardInterrupt:
        print()
        print("Stopped.")
        print()
    except OSError as e:
        print()
        print(f"Error: Could not listen on port {LISTEN_PORT}: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
