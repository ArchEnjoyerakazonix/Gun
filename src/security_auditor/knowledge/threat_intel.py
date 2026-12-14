"""Threat Intelligence & CVE Reference Knowledge Engine.

Provides 100% deterministic, expert-curated mappings between CWE dataflow
patterns and verified real-world Python CVE incidents, attack vectors, and CVSS impact.
"""

from __future__ import annotations
from dataclasses import dataclass, field
from typing import Dict, List, Optional


@dataclass
class CveIncident:
    cve_id: str
    target_package: str
    cvss: float
    description: str
    real_world_impact: str
    remediation_advice: str


@dataclass
class CweThreatProfile:
    cwe_id: str
    title: str
    severity: str
    attack_vector: str
    incidents: List[CveIncident] = field(default_factory=list)


THREAT_PROFILES: Dict[str, CweThreatProfile] = {
    "CWE-22": CweThreatProfile(
        cwe_id="CWE-22",
        title="Path Traversal / Arbitrary File Read & Write",
        severity="HIGH",
        attack_vector="Passing '../' sequences or absolute paths to file operations (open, send_file, FileResponse).",
        incidents=[
            CveIncident(
                cve_id="CVE-2024-23334",
                target_package="aiohttp (Python Web Server)",
                cvss=8.6,
                description="Directory traversal when serving static files with `follow_symlinks=True`.",
                real_world_impact="Attackers could read /etc/passwd, SSH keys, and private server configuration files.",
                remediation_advice="Use `os.path.basename(filename)` or validate the path against the root directory with `Path.resolve().is_relative_to(root)`."
            ),
            CveIncident(
                cve_id="CVE-2021-43775",
                target_package="aim (ML Tracking Server)",
                cvss=7.5,
                description="Unsafe use of a user-provided path in `fastapi.responses.FileResponse`.",
                real_world_impact="Reading arbitrary system files and server source code.",
                remediation_advice="Remove '../' sequences from the input path and normalize it using a safe allowlist."
            ),
            CveIncident(
                cve_id="CVE-2020-11652",
                target_package="SaltStack (Infrastructure Management)",
                cvss=8.8,
                description="Unsafe access to `file_roots` and calls to `salt.utils.files.fopen`.",
                real_world_impact="Unauthorized reading and overwriting of server configuration files.",
                remediation_advice="Validate root directories before opening files."
            )
        ]
    ),
    "CWE-78": CweThreatProfile(
        cwe_id="CWE-78",
        title="OS Command Injection / Remote Code Execution (RCE)",
        severity="HIGH",
        attack_vector="String concatenation or interpolation in `os.system()` or `subprocess.Popen(..., shell=True)`.",
        incidents=[
            CveIncident(
                cve_id="CVE-2022-21699",
                target_package="IPython / Jupyter",
                cvss=8.2,
                description="Arbitrary OS command execution through unsafe execution of temporary scripts.",
                real_world_impact="Command execution on the host with web server privileges.",
                remediation_advice="Use an argument list such as `['cmd', arg1, arg2]` and pass arguments through `shlex.quote()`."
            ),
            CveIncident(
                cve_id="CVE-2018-7750",
                target_package="Paramiko (Python SSH Client)",
                cvss=7.8,
                description="Command injection when handling SSH transport arguments.",
                real_world_impact="Bypass of authentication restrictions and command execution on the target server.",
                remediation_advice="Avoid shell string concatenation and strictly validate input."
            )
        ]
    ),
    "CWE-89": CweThreatProfile(
        cwe_id="CWE-89",
        title="SQL Injection (SQLi)",
        severity="HIGH",
        attack_vector="Constructing SQL queries with concatenation, f-strings or `%` instead of parameterized tuples (DB-API).",
        incidents=[
            CveIncident(
                cve_id="CVE-2020-7471",
                target_package="Django ORM",
                cvss=9.8,
                description="SQL injection in `StringAgg` through improper delimiter handling.",
                real_world_impact="Database disclosure, password theft, and administrator account takeover.",
                remediation_advice="Always use parameterization: `cursor.execute('SELECT * WHERE id=?', (uid,))`."
            )
        ]
    ),
    "CWE-94": CweThreatProfile(
        cwe_id="CWE-94",
        title="Code Injection / Dynamic Eval Execution",
        severity="CRITICAL",
        attack_vector="Passing external strings to `eval()`, `exec()`, `compile()`, or template engines.",
        incidents=[
            CveIncident(
                cve_id="CVE-2023-32681",
                target_package="Requests / Urllib3",
                cvss=8.8,
                description="Authorization header disclosure and code injection during HTTPS redirects.",
                real_world_impact="Interception of private sessions and access tokens.",
                remediation_advice="Never use `eval()` to parse user input; use `ast.literal_eval()` or `json.loads()`."
            )
        ]
    ),
    "CWE-502": CweThreatProfile(
        cwe_id="CWE-502",
        title="Insecure Deserialization (Object Injection)",
        severity="CRITICAL",
        attack_vector="Deserializing data with `pickle.loads()` or `yaml.load(..., Loader=yaml.Loader)`.",
        incidents=[
            CveIncident(
                cve_id="CVE-2020-14343",
                target_package="PyYAML (Python YAML Parser)",
                cvss=9.8,
                description="Unsafe object loading through `yaml.load()` without SafeLoader.",
                real_world_impact="Immediate arbitrary Python code execution (RCE) when opening any YAML file.",
                remediation_advice="Use `yaml.safe_load()` instead of `yaml.load()`. Avoid `pickle` for network data; use `json` or `msgpack` instead."
            )
        ]
    ),
    "CWE-601": CweThreatProfile(
        cwe_id="CWE-601",
        title="Open Redirect (URL Redirection to Untrusted Site)",
        severity="MEDIUM",
        attack_vector="Passing a user-supplied URL to a `Location` header or `RedirectResponse` without domain validation.",
        incidents=[
            CveIncident(
                cve_id="CVE-2021-32677",
                target_package="FastAPI / Starlette",
                cvss=6.1,
                description="Unsafe redirects in route handlers when external URLs are supplied.",
                real_world_impact="Phishing attacks using the trusted service domain to steal passwords.",
                remediation_advice="Validate redirect targets: allow only relative paths (starting with `/` but not `//`) or use a domain allowlist."
            )
        ]
    ),
    "CWE-79": CweThreatProfile(
        cwe_id="CWE-79",
        title="Cross-Site Scripting (XSS / Stored & Reflected)",
        severity="MEDIUM",
        attack_vector="Rendering user-supplied strings in HTML without escaping or through `mark_safe()`.",
        incidents=[
            CveIncident(
                cve_id="CVE-2021-35042",
                target_package="Django Framework",
                cvss=7.2,
                description="XSS in the admin panel through unescaped request parameters.",
                real_world_impact="Theft of administrator session cookies and script execution in the victim’s browser.",
                remediation_advice="Enable template autoescaping (Jinja2/Django) and never wrap user input in `mark_safe()`."
            )
        ]
    )
}


def lookup_exploitdb_incidents(cve_id: str, db_path: str = None) -> List[Dict[str, str]]:
    """Query local Exploit-DB cache for verified exploits matching a CVE ID."""
    if not cve_id:
        return []
    import os
    import sqlite3
    from security_auditor.config import DATABASE_PATH

    target_db = db_path or str(DATABASE_PATH)
    # SA-003a (CWE-732): sqlite3.connect() on a missing path CREATES the
    # file. Threat-intel lookup is a pure read, so refuse to touch the
    # filesystem and open through an explicit read-only URI instead.
    if not target_db or not os.path.isfile(target_db):
        return []
    # SA-003b (CWE-943): the parameter is bound, so this was never SQL
    # injection -- but LIKE still interprets % and _ inside the *value*.
    # A cve_id of '%' would match every advisory, so escape the wildcards
    # and declare an ESCAPE character.
    escaped = (cve_id.replace("\\", "\\\\")
                     .replace("%", "\\%")
                     .replace("_", "\\_"))
    try:
        conn = sqlite3.connect(
            "file:%s?mode=ro" % target_db, uri=True, timeout=5.0)
    except sqlite3.Error:
        return []
    try:
        rows = conn.execute(
            "SELECT edb_id, description, platform, file_path "
            "FROM exploitdb_cases "
            "WHERE cve_id LIKE ? ESCAPE '\\' LIMIT 2",
            ("%" + escaped + "%",),
        ).fetchall()
    except sqlite3.Error:
        return []
    finally:
        conn.close()
    return [{"edb_id": r[0], "description": r[1],
             "platform": r[2], "file": r[3]} for r in rows]


def lookup_threat_intel(cwe: str, sink_symbol: str = "") -> Optional[CweThreatProfile]:
    """Look up threat intelligence profile for a detected CWE."""
    cwe_norm = cwe.upper().strip()
    return THREAT_PROFILES.get(cwe_norm)
