from pathlib import Path
from typing import Optional
from security_auditor.config import CORPUS_V1_DIR, CORPUS_V2_DIR, CORPUS_V21_DIR, CORPUS_V22_DIR, CORPUS_CVE_DIR, DATABASE_PATH, DEFAULT_DATA_DIR
import os
import json
import sqlite3
from typing import List, Dict
from security_auditor.normalization.normalize_advisory import SecurityCase, EvidenceStatus, init_normalized_security_db

# Common Python web & stdlib sources across Flask, Django, FastAPI
COMMON_PYTHON_SOURCES = [
    {"kind": "source", "language": "python", "symbol": "request.args", "confidence": 0.99},
    {"kind": "source", "language": "python", "symbol": "request.form", "confidence": 0.99},
    {"kind": "source", "language": "python", "symbol": "request.values", "confidence": 0.99},
    {"kind": "source", "language": "python", "symbol": "request.json", "confidence": 0.99},
    {"kind": "source", "language": "python", "symbol": "request.GET", "confidence": 0.99},
    {"kind": "source", "language": "python", "symbol": "request.POST", "confidence": 0.99},
    {"kind": "source", "language": "python", "symbol": "request.body", "confidence": 0.99},
    {"kind": "source", "language": "python", "symbol": "request.headers", "confidence": 0.95},
    {"kind": "source", "language": "python", "symbol": "request.cookies", "confidence": 0.95},
    {"kind": "source", "language": "python", "symbol": "sys.argv", "confidence": 0.99},
    {"kind": "source", "language": "python", "symbol": "input", "confidence": 0.95},
    {"kind": "source", "language": "python", "symbol": "os.environ", "confidence": 0.90}
]

CWE_TAXONOMY = [
    {
        "cwe_id": "CWE-78",
        "name": "Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')",
        "description": "The software constructs an OS command using externally-influenced input, but fails to neutralize special elements that could modify the intended OS command.",
        "language": "python",
        "sources": COMMON_PYTHON_SOURCES,
        "sinks": [
            {"kind": "sink", "language": "python", "symbol": "os.system", "confidence": 0.99},
            {"kind": "sink", "language": "python", "symbol": "os.popen", "confidence": 0.99},
            {"kind": "sink", "language": "python", "symbol": "subprocess.run", "confidence": 0.99},
            {"kind": "sink", "language": "python", "symbol": "subprocess.Popen", "confidence": 0.99},
            {"kind": "sink", "language": "python", "symbol": "subprocess.call", "confidence": 0.99},
            {"kind": "sink", "language": "python", "symbol": "subprocess.check_output", "confidence": 0.99}
        ],
        "sanitizers": ["shlex.quote"]
    },
    {
        "cwe_id": "CWE-89",
        "name": "Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')",
        "description": "The software constructs an SQL command using externally-influenced input, but fails to neutralize special elements that could modify the intended SQL command.",
        "language": "python",
        "sources": COMMON_PYTHON_SOURCES,
        "sinks": [
            {"kind": "sink", "language": "python", "symbol": "cursor.execute", "confidence": 0.99},
            {"kind": "sink", "language": "python", "symbol": "cursor.executemany", "confidence": 0.99},
            {"kind": "sink", "language": "python", "symbol": "connection.execute", "confidence": 0.99},
            {"kind": "sink", "language": "python", "symbol": "Model.objects.raw", "confidence": 0.99},
            {"kind": "sink", "language": "python", "symbol": "QuerySet.extra", "confidence": 0.95}
        ],
        "sanitizers": ["parameterized_query"]
    },
    {
        "cwe_id": "CWE-22",
        "name": "Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')",
        "description": "The software uses external input to construct a pathname that should be within a restricted directory, but it does not properly neutralize sequence resolution such as '../'.",
        "language": "python",
        "sources": COMMON_PYTHON_SOURCES,
        "sinks": [
            {"kind": "sink", "language": "python", "symbol": "open", "confidence": 0.99},
            {"kind": "sink", "language": "python", "symbol": "os.path.join", "confidence": 0.99},
            {"kind": "sink", "language": "python", "symbol": "pathlib.Path.joinpath", "confidence": 0.99},
            {"kind": "sink", "language": "python", "symbol": "pathlib.Path", "confidence": 0.95},
            {"kind": "sink", "language": "python", "symbol": "flask.send_file", "confidence": 0.99},
            {"kind": "sink", "language": "python", "symbol": "flask.send_from_directory", "confidence": 0.95}
        ],
        "sanitizers": ["os.path.basename", "werkzeug.utils.secure_filename"]
    },
    {
        "cwe_id": "CWE-94",
        "name": "Improper Control of Generation of Code ('Code Injection')",
        "description": "The software constructs all or part of a code segment using externally-influenced input from an upstream component, but fails to properly sanitize the input.",
        "language": "python",
        "sources": COMMON_PYTHON_SOURCES,
        "sinks": [
            {"kind": "sink", "language": "python", "symbol": "eval", "confidence": 0.99},
            {"kind": "sink", "language": "python", "symbol": "exec", "confidence": 0.99},
            {"kind": "sink", "language": "python", "symbol": "compile", "confidence": 0.95},
            {"kind": "sink", "language": "python", "symbol": "ImageMath.eval", "confidence": 0.99}
        ],
        "sanitizers": ["ast.literal_eval"]
    },
    {
        "cwe_id": "CWE-502",
        "name": "Deserialization of Untrusted Data",
        "description": "The application deserializes untrusted data without sufficiently verifying that the resulting data will be valid.",
        "language": "python",
        "sources": COMMON_PYTHON_SOURCES,
        "sinks": [
            {"kind": "sink", "language": "python", "symbol": "pickle.loads", "confidence": 0.99},
            {"kind": "sink", "language": "python", "symbol": "pickle.load", "confidence": 0.99},
            {"kind": "sink", "language": "python", "symbol": "yaml.unsafe_load", "confidence": 0.99},
            {"kind": "sink", "language": "python", "symbol": "yaml.load", "confidence": 0.95},
            {"kind": "sink", "language": "python", "symbol": "shelve.open", "confidence": 0.95}
        ],
        "sanitizers": ["yaml.safe_load", "json.loads"]
    },
    {
        "cwe_id": "CWE-601",
        "name": "URL Redirection to Untrusted Site ('Open Redirect')",
        "description": "A web application accepts a user-controlled input that specifies a link to an external site and uses that link in a Redirect response.",
        "language": "python",
        "sources": COMMON_PYTHON_SOURCES,
        "sinks": [
            {"kind": "sink", "language": "python", "symbol": "flask.redirect", "confidence": 0.95},
            {"kind": "sink", "language": "python", "symbol": "django.shortcuts.redirect", "confidence": 0.95},
            {"kind": "sink", "language": "python", "symbol": "HttpResponseRedirect", "confidence": 0.95},
            {"kind": "sink", "language": "python", "symbol": "RedirectResponse", "confidence": 0.95}
        ],
        "sanitizers": ["urllib.parse.urlparse"]
    },
    {
        "cwe_id": "CWE-79",
        "name": "Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')",
        "description": "The software does not neutralize or incorrectly neutralizes user-controllable input before it is placed in output that is used as a web page served to other users.",
        "language": "python",
        "sources": COMMON_PYTHON_SOURCES,
        "sinks": [
            {"kind": "sink", "language": "python", "symbol": "django.utils.safestring.mark_safe", "confidence": 0.99},
            {"kind": "sink", "language": "python", "symbol": "flask.render_template_string", "confidence": 0.99}
        ],
        "sanitizers": ["html.escape", "django.utils.html.escape", "markupsafe.escape"]
    },
    {
        "cwe_id": "CWE-120",
        "name": "Buffer Copy without Checking Size of Input ('Classic Buffer Overflow')",
        "description": "The program copies an input buffer to a destination buffer without verifying that the destination buffer is large enough.",
        "language": "cpp",
        "sources": [{"kind": "source", "language": "cpp", "symbol": "argv", "confidence": 0.99}],
        "sinks": [{"kind": "sink", "language": "cpp", "symbol": "strcpy", "confidence": 0.99}],
        "sanitizers": ["strncpy"]
    },
    {
        "cwe_id": "CWE-416",
        "name": "Use After Free",
        "description": "Referencing memory after it has been freed can cause a program to crash, use unexpected values, or execute code.",
        "language": "cpp",
        "sources": [{"kind": "source", "language": "cpp", "symbol": "free", "confidence": 0.95}],
        "sinks": [{"kind": "sink", "language": "cpp", "symbol": "dereference", "confidence": 0.95}],
        "sanitizers": ["nullify_pointer"]
    }
]

def run_cwe_ingestion(raw_out_dir: Optional[str] = None):
    out_dir = Path(raw_out_dir) if raw_out_dir else (DEFAULT_DATA_DIR / "raw" / "cwe")
    out_dir.mkdir(parents=True, exist_ok=True)
    raw_path = out_dir / "cwe_definitions.json"
    
    # 1. Save Raw Snapshot
    with open(raw_path, "w") as f:
        json.dump(CWE_TAXONOMY, f, indent=2)
    print(f"  • Bundled CWE taxonomy snapshot saved to: {raw_path}")

    # 2. Normalize into SecurityCase DB
    conn = init_normalized_security_db()
    count = 0
    for cwe in CWE_TAXONOMY:
        sc = SecurityCase(
            case_id=f"SEC-CASE-{cwe['cwe_id']}",
            identifiers={"cve": "", "ghsa": "", "cwe": [cwe["cwe_id"]]},
            severity="HIGH",
            cisa_kev_listed=False,
            evidence_status=EvidenceStatus.CONFIRMED,
            affected_ecosystems=[cwe["language"]],
            affected_packages=[],
            vulnerable_revisions=[],
            fixed_revisions=[],
            sources=cwe["sources"],
            sinks=cwe["sinks"],
            security_diffs=[],
            provenance={"source": "BUNDLED_CWE_TAXONOMY", "ingested_at": "2026-08-18T20:54:00Z"}
        )
        sc.save_to_db(conn)
        count += 1
        
    print(f"  • Ingested and Normalized {count} MITRE CWE entries into security_cases.sqlite!")

if __name__ == "__main__":
    print("=== 📥 INGESTING COMPREHENSIVE PYTHON SAST TAXONOMY ===")
    run_cwe_ingestion()
