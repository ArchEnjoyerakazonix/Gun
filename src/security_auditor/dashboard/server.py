"""Local GUN dashboard server. Run with Python from an environment containing GUN."""
from __future__ import annotations

import argparse
import base64
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent / "assets"
MAX_REPORT = 25 * 1024 * 1024
LOCK = threading.RLock()
JOBS: dict[str, dict] = {}
ACTIVE: str | None = None


def stop_process(proc):
    if proc.poll() is not None:
        return
    if os.name == "nt":
        # taskkill /T includes children; fall back to killing the scanner itself.
        try:
            subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, timeout=10, check=False,
                           creationflags=subprocess.CREATE_NO_WINDOW)
        except (OSError, subprocess.TimeoutExpired):
            pass
        if proc.poll() is None:
            proc.kill()
        return
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    def force_kill():
        if proc.poll() is None:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
    timer = threading.Timer(3, force_kill)
    timer.daemon = True
    timer.start()


def picker_command(kind):
    if os.name == "nt":
        binary = shutil.which("powershell.exe") or shutil.which("powershell")
        if not binary:
            return None
        script = """Add-Type -AssemblyName System.Windows.Forms
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$dialog = New-Object System.Windows.Forms.%s
%s
if ($dialog.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
    [Console]::Out.Write($dialog.%s)
}
$dialog.Dispose()
""" % (("FolderBrowserDialog", "", "SelectedPath") if kind == "directory" else
       ("OpenFileDialog", "$dialog.Filter = 'Python files (*.py)|*.py'", "FileName"))
        encoded = base64.b64encode(script.encode("utf-16le")).decode("ascii")
        return [binary, "-NoProfile", "-NonInteractive", "-STA", "-EncodedCommand", encoded]
    binary = shutil.which("zenity")
    if not binary:
        return None
    command = [binary, "--file-selection", "--title=Choose a project folder" if kind == "directory" else "--title=Choose a Python file"]
    command.append("--directory" if kind == "directory" else "--file-filter=Python files | *.py")
    return command


def worker(job_id, target):
    global ACTIVE
    with tempfile.TemporaryDirectory(prefix="gun-dashboard-") as tmp:
        report_path = Path(tmp) / "report.json"
        error_path = Path(tmp) / "error.log"
        command = [sys.executable, "-m", "security_auditor", target,
                   "--json-report", "--no-sca", "--no-cache", "-o", str(report_path)]
        try:
            with error_path.open("w+", encoding="utf-8") as errors:
                with LOCK:
                    job = JOBS[job_id]
                    if job["cancel_requested"]:
                        job.update(state="cancelled", finished=time.time())
                        return
                    proc = subprocess.Popen(command, stdin=subprocess.DEVNULL,
                        stdout=subprocess.DEVNULL, stderr=errors,
                        start_new_session=(os.name != "nt"))
                    job.update(state="running", process=proc, started=time.time())
                try:
                    code = proc.wait(timeout=600)
                except subprocess.TimeoutExpired:
                    stop_process(proc)
                    try:
                        proc.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        if os.name == "nt":
                            proc.kill()
                        else:
                            os.killpg(proc.pid, signal.SIGKILL)
                        proc.wait()
                    with LOCK:
                        job.update(state="failed", error="Scan timed out after 10 minutes.")
                    return
                with LOCK:
                    cancelled = job["cancel_requested"]
                if cancelled:
                    with LOCK:
                        job.update(state="cancelled")
                    return
                if not report_path.is_file():
                    errors.seek(0)
                    detail = errors.read()[-1000:].strip()
                    raise RuntimeError("GUN did not produce a report." + (" " + detail if detail else ""))
                if report_path.stat().st_size > MAX_REPORT:
                    raise RuntimeError("Report exceeds the 25 MB limit.")
                report = json.loads(report_path.read_text(encoding="utf-8"))
                if not isinstance(report, dict) or not isinstance(report.get("findings"), list):
                    raise RuntimeError("GUN produced an unexpected report format.")
                incomplete = code == 2 or report.get("analysis", {}).get("analysis_complete") is False
                if code not in (0, 1, 2):
                    raise RuntimeError(f"GUN exited with code {code}.")
                with LOCK:
                    job.update(state="incomplete" if incomplete else "completed", report=report, exit_code=code)
        except (OSError, ValueError, RuntimeError) as exc:
            with LOCK:
                job.update(state="failed", error=str(exc))
        finally:
            with LOCK:
                job.pop("process", None)
                job["finished"] = time.time()
                if ACTIVE == job_id:
                    ACTIVE = None


class Handler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(ROOT), **kwargs)

    def allowed_host(self):
        return self.headers.get("Host", "") == f"127.0.0.1:{self.server.server_port}"

    def send_json(self, status, payload):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if not self.allowed_host():
            return self.send_error(403)
        path = urlsplit(self.path).path
        if path == "/api/status":
            return self.send_json(200, {"scanner": True, "picker": bool(picker_command("directory"))})
        if path.startswith("/api/jobs/"):
            job_id = path.removeprefix("/api/jobs/")
            with LOCK:
                job = JOBS.get(job_id)
                if not job:
                    return self.send_json(404, {"error": "Scan not found."})
                info = {k:v for k,v in job.items() if k not in ("process", "cancel_requested")}
            return self.send_json(200, info)
        return super().do_GET()

    def do_POST(self):
        global ACTIVE
        origin = f"http://127.0.0.1:{self.server.server_port}"
        if not self.allowed_host() or self.headers.get("Origin") != origin:
            return self.send_json(403, {"error": "Request must come from this local dashboard."})
        path = urlsplit(self.path).path
        if self.headers.get_content_type() != "application/json":
            return self.send_json(415, {"error": "Expected JSON."})
        try:
            size = int(self.headers.get("Content-Length", "0"))
            limit = MAX_REPORT + 16384 if path == "/api/export-sarif" else 16384
            if size <= 0 or size > limit:
                raise ValueError("Invalid request size.")
            data = json.loads(self.rfile.read(size))
            if not isinstance(data, dict):
                raise ValueError("Expected a JSON object.")
        except (ValueError, OSError) as exc:
            return self.send_json(400, {"error": str(exc)})
        if path == "/api/pick":
            mode = data.get("kind")
            if mode not in ("directory", "file"):
                return self.send_json(400, {"error": "Choose file or directory."})
            command = picker_command(mode)
            if not command:
                return self.send_json(503, {"error": "File picker unavailable; enter a path instead."})
            try:
                chosen = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, text=True, encoding="utf-8", timeout=300, check=False)
            except (OSError, subprocess.TimeoutExpired) as exc:
                return self.send_json(500, {"error": f"Could not open file picker: {exc}"})
            if chosen.returncode == 1:
                return self.send_json(200, {"path": None})
            if chosen.returncode != 0:
                return self.send_json(500, {"error": "File picker failed. You can enter a path instead."})
            return self.send_json(200, {"path": chosen.stdout.rstrip("\r\n") or None})
        if path == "/api/scan":
            try:
                target = data.get("path")
                if not isinstance(target, str) or not target.strip() or '\x00' in target:
                    raise ValueError("Enter a file or directory path.")
                target_path = Path(target.strip()).expanduser()
                if not target_path.is_absolute():
                    raise ValueError("Enter an absolute path to a file or directory.")
                target_path = target_path.resolve(strict=True)
                if not (target_path.is_file() or target_path.is_dir()):
                    raise ValueError("Path must be a file or directory.")
                if target_path.is_file() and target_path.suffix != ".py":
                    raise ValueError("Choose a Python file (.py) or a directory.")
            except (ValueError, OSError) as exc:
                return self.send_json(400, {"error": str(exc)})
            with LOCK:
                if ACTIVE:
                    return self.send_json(409, {"error": "A scan is already running."})
                job_id = uuid.uuid4().hex
                JOBS.clear()
                JOBS[job_id] = {"id":job_id, "state":"queued", "target":str(target_path), "created":time.time(), "cancel_requested":False}
                ACTIVE = job_id
                threading.Thread(target=worker, args=(job_id, str(target_path)), daemon=True).start()
            return self.send_json(202, {"id":job_id})
        if path.startswith("/api/jobs/") and path.endswith("/cancel"):
            job_id = path.removeprefix("/api/jobs/").removesuffix("/cancel")
            with LOCK:
                job = JOBS.get(job_id)
                if not job:
                    return self.send_json(404, {"error":"Scan not found."})
                if job["state"] in ("queued", "running"):
                    job["cancel_requested"] = True
                    if job.get("process"):
                        stop_process(job["process"])
                    return self.send_json(202, {"state":"cancelling"})
                return self.send_json(200, {"state":job["state"]})
        if path == "/api/export-sarif":
            try:
                from security_auditor.analysis.incremental import finding_from_data
                from security_auditor.analysis.sarif_exporter import SARIFExporter
                report = data.get("report")
                items = report if isinstance(report, list) else report.get("findings") if isinstance(report, dict) else None
                if not isinstance(items, list):
                    raise ValueError("Expected a GUN findings report.")
                target = data.get("target")
                findings = []
                for item in items:
                    if not isinstance(item, dict):
                        raise ValueError("Invalid finding.")
                    finding = finding_from_data(item)
                    if finding.sink_node.file_path == "." and not target:
                        raise ValueError("The report does not include the scanned file name. Run the scan here or export JSON instead.")
                    if target and isinstance(target, str) and Path(target).is_file():
                        for node in (finding.source_node, finding.sink_node):
                            if node.file_path == ".":
                                node.file_path = target
                    findings.append(finding)
                root = target if target and Path(target).is_dir() else str(Path(target).parent) if target else None
                analysis = report.get("analysis") if isinstance(report, dict) else None
                sarif = SARIFExporter(tool_version="2.0.0").export(findings, repo_root=root, analysis_status=analysis)
                return self.send_json(200, sarif)
            except (ValueError, KeyError, TypeError, AttributeError, OSError) as exc:
                return self.send_json(400, {"error":f"Cannot export this report as SARIF: {exc}"})
        return self.send_json(404, {"error":"Unknown endpoint."})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    try:
        import security_auditor  # noqa: F401
    except ImportError:
        raise SystemExit("GUN is not installed in this Python environment. Install GUN first.")
    server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    print(f"GUN dashboard: http://127.0.0.1:{server.server_port}/", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
