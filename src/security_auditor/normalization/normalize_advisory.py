from security_auditor.config import CORPUS_V1_DIR, CORPUS_V2_DIR, CORPUS_V21_DIR, CORPUS_V22_DIR, CORPUS_CVE_DIR, DATABASE_PATH, DEFAULT_DATA_DIR
import sqlite3
import json
import time
from enum import Enum
from typing import List, Dict, Optional

class EvidenceStatus(str, Enum):
    CONFIRMED = "CONFIRMED"
    LIKELY = "LIKELY"
    INFERRED = "INFERRED"
    UNKNOWN = "UNKNOWN"

def init_normalized_security_db(db_path: str = str(DATABASE_PATH)) -> sqlite3.Connection:
    if db_path != ":memory:":
        from pathlib import Path
        Path(db_path).expanduser().parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()
    
    # 1. SecurityCase Table
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS security_cases (
        case_id TEXT PRIMARY KEY,
        identifiers_json TEXT,
        severity TEXT,
        cisa_kev_listed INTEGER,
        evidence_status TEXT,
        affected_ecosystems_json TEXT,
        affected_packages_json TEXT,
        vulnerable_revisions_json TEXT,
        fixed_revisions_json TEXT,
        sources_json TEXT,
        sinks_json TEXT,
        security_diffs_json TEXT,
        provenance_json TEXT,
        created_at REAL
    )
    """)
    
    # 2. NegativeCase Table
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS negative_cases (
        negative_id TEXT PRIMARY KEY,
        cwe TEXT,
        code_snippet TEXT,
        reason_safe TEXT,
        expected_finding INTEGER,
        evidence_json TEXT,
        created_at REAL
    )
    """)

    # 3. BenchmarkCase Table
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS benchmark_cases (
        benchmark_id TEXT PRIMARY KEY,
        security_case_id TEXT,
        repository TEXT,
        revision TEXT,
        expected_json TEXT,
        created_at REAL
    )
    """)
    
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_sec_status ON security_cases(evidence_status)")
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_bench_repo ON benchmark_cases(repository)")
    
    conn.commit()
    return conn

class SecurityCase:
    def __init__(self, case_id: str, identifiers: Dict[str, any], severity: str,
                 cisa_kev_listed: bool, evidence_status: EvidenceStatus,
                 affected_ecosystems: List[str], affected_packages: List[str],
                 vulnerable_revisions: List[Dict], fixed_revisions: List[Dict],
                 sources: List[Dict], sinks: List[Dict], security_diffs: List[Dict],
                 provenance: Dict[str, any]):
        self.case_id = case_id
        self.identifiers = identifiers
        self.severity = severity
        self.cisa_kev_listed = cisa_kev_listed
        self.evidence_status = evidence_status
        self.affected_ecosystems = affected_ecosystems
        self.affected_packages = affected_packages
        self.vulnerable_revisions = vulnerable_revisions
        self.fixed_revisions = fixed_revisions
        self.sources = sources
        self.sinks = sinks
        self.security_diffs = security_diffs
        self.provenance = provenance

    def save_to_db(self, conn: sqlite3.Connection):
        cursor = conn.cursor()
        cursor.execute("""
        INSERT OR REPLACE INTO security_cases VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            self.case_id,
            json.dumps(self.identifiers),
            self.severity,
            1 if self.cisa_kev_listed else 0,
            self.evidence_status.value,
            json.dumps(self.affected_ecosystems),
            json.dumps(self.affected_packages),
            json.dumps(self.vulnerable_revisions),
            json.dumps(self.fixed_revisions),
            json.dumps(self.sources),
            json.dumps(self.sinks),
            json.dumps(self.security_diffs),
            json.dumps(self.provenance),
            time.time()
        ))
        conn.commit()

class NegativeCase:
    def __init__(self, negative_id: str, cwe: str, code_snippet: str, 
                 reason_safe: str, evidence: Dict[str, any]):
        self.negative_id = negative_id
        self.cwe = cwe
        self.code_snippet = code_snippet
        self.reason_safe = reason_safe
        self.expected_finding = False
        self.evidence = evidence

    def save_to_db(self, conn: sqlite3.Connection):
        cursor = conn.cursor()
        cursor.execute("""
        INSERT OR REPLACE INTO negative_cases VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (
            self.negative_id,
            self.cwe,
            self.code_snippet,
            self.reason_safe,
            0,
            json.dumps(self.evidence),
            time.time()
        ))
        conn.commit()

class BenchmarkCase:
    def __init__(self, benchmark_id: str, security_case_id: str, repository: str,
                 revision: str, expected: Dict[str, any]):
        self.benchmark_id = benchmark_id
        self.security_case_id = security_case_id
        self.repository = repository
        self.revision = revision
        self.expected = expected

    def save_to_db(self, conn: sqlite3.Connection):
        cursor = conn.cursor()
        cursor.execute("""
        INSERT OR REPLACE INTO benchmark_cases VALUES (?, ?, ?, ?, ?, ?)
        """, (
            self.benchmark_id,
            self.security_case_id,
            self.repository,
            self.revision,
            json.dumps(self.expected),
            time.time()
        ))
        conn.commit()

if __name__ == "__main__":
    conn = init_normalized_security_db()
    
    # Test SecurityCase insertion
    sc = SecurityCase(
        case_id="SEC-CASE-2024-001",
        identifiers={"cve": "CVE-2024-12345", "ghsa": "GHSA-xxxx-yyyy-zzzz", "cwe": ["CWE-78"]},
        severity="HIGH",
        cisa_kev_listed=True,
        evidence_status=EvidenceStatus.CONFIRMED,
        affected_ecosystems=["python"],
        affected_packages=["flask"],
        vulnerable_revisions=[{"repo": "flask", "commit": "abc1234", "branch": "main"}],
        fixed_revisions=[{"repo": "flask", "commit": "def5678", "branch": "main"}],
        sources=[{"kind": "source", "language": "python", "symbol": "flask.Request.args", "confidence": 0.99}],
        sinks=[{"kind": "sink", "language": "python", "symbol": "os.system", "confidence": 0.99}],
        security_diffs=[{"file": "utils.py", "diff": "- os.system(cmd)\n+ subprocess.run([cmd], check=True)", "strategy": "PARAMETERIZATION"}],
        provenance={"sources": ["NVD", "GHSA"], "ingested_at": "2026-08-16T17:55:00Z"}
    )
    sc.save_to_db(conn)

    # Test NegativeCase insertion
    nc = NegativeCase(
        negative_id="NEG-PY-CMD-001",
        cwe="CWE-78",
        code_snippet="import shlex\ncmd = shlex.quote(request.args['cmd'])\nos.system(cmd)",
        reason_safe="Input is sanitized using shlex.quote before execution",
        evidence={"sanitizer_symbol": "shlex.quote", "source_attacker_controlled": True}
    )
    nc.save_to_db(conn)

    # Test BenchmarkCase insertion
    bc = BenchmarkCase(
        benchmark_id="BENCH-PY-CMD-001",
        security_case_id="SEC-CASE-2024-001",
        repository="flask",
        revision="abc1234",
        expected={"vulnerable": True, "cwe": ["CWE-78"], "source_symbol": "flask.Request.args", "sink_symbol": "os.system"}
    )
    bc.save_to_db(conn)

    print("Normalized Security DB Schemas (SecurityCase, NegativeCase, BenchmarkCase) Initialized Successfully!")
