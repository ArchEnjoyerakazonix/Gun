import ast
import json
import os
import shutil
import subprocess
from abc import ABC, abstractmethod
from typing import List, Dict, Any, Optional
from security_auditor.taint.engine import InterproceduralTaintEngine
from security_auditor.taint.ir import TaintFinding

class BaseSASTRunner(ABC):
    @abstractmethod
    def name(self) -> str:
        pass

    @abstractmethod
    def is_available(self) -> bool:
        pass

    @abstractmethod
    def scan_file(self, file_path: str) -> List[Dict[str, Any]]:
        """
        Returns normalized findings:
        [{"cwe": "CWE-78", "line_no": 12, "severity": "HIGH", "rule_id": "..."}]
        """
        pass

class ReferenceEngineRunner(BaseSASTRunner):
    def __init__(self, assume_params_tainted: bool = False):
        self.engine = InterproceduralTaintEngine(assume_params_tainted=assume_params_tainted)

    def name(self) -> str:
        return "Reference TaintEngine"

    def is_available(self) -> bool:
        return True

    def scan_file(self, file_path: str) -> List[Dict[str, Any]]:
        findings = self.engine.analyze_file(file_path)
        normalized = []
        for f in findings:
            line_no = f.sink_node.line_no if f.sink_node else (f.source_node.line_no if f.source_node else 1)
            normalized.append({
                "cwe": f.cwe,
                "line_no": line_no,
                "severity": f.severity,
                "rule_id": f.finding_id
            })
        return normalized

class BanditRunner(BaseSASTRunner):
    def __init__(self):
        self.bin_path = shutil.which("bandit")

    def name(self) -> str:
        return "Bandit"

    def is_available(self) -> bool:
        return self.bin_path is not None

    def scan_file(self, file_path: str) -> List[Dict[str, Any]]:
        if not self.is_available():
            return []
        try:
            res = subprocess.run(
                [self.bin_path, "-f", "json", "-q", file_path],
                capture_output=True,
                text=True,
                check=False
            )
            data = json.loads(res.stdout or "{}")
            results = data.get("results", [])
            normalized = []
            for r in results:
                # Map Bandit test_id / cwe to standard CWE
                cwe_raw = r.get("issue_cwe", {})
                cwe_id = f"CWE-{cwe_raw.get('id')}" if cwe_raw and cwe_raw.get("id") else "CWE-UNKNOWN"
                normalized.append({
                    "cwe": cwe_id,
                    "line_no": r.get("line_number", 1),
                    "severity": r.get("issue_severity", "MEDIUM"),
                    "rule_id": r.get("test_id", "")
                })
            return normalized
        except Exception:
            return []

class SemgrepRunner(BaseSASTRunner):
    def __init__(self, config: str = "p/python"):
        self.bin_path = shutil.which("semgrep")
        self.config = config

    def name(self) -> str:
        return "Semgrep CE"

    def is_available(self) -> bool:
        return self.bin_path is not None

    def scan_file(self, file_path: str) -> List[Dict[str, Any]]:
        if not self.is_available():
            return []
        try:
            res = subprocess.run(
                [self.bin_path, "scan", f"--config={self.config}", "--json", "-q", file_path],
                capture_output=True,
                text=True,
                check=False
            )
            data = json.loads(res.stdout or "{}")
            results = data.get("results", [])
            normalized = []
            for r in results:
                metadata = r.get("extra", {}).get("metadata", {})
                cwe_entry = metadata.get("cwe", [])
                cwe_str = cwe_entry[0] if isinstance(cwe_entry, list) and cwe_entry else str(cwe_entry)
                # Normalize "CWE-78: ..." to "CWE-78"
                cwe_id = "CWE-UNKNOWN"
                if "CWE-" in cwe_str:
                    cwe_id = "CWE-" + cwe_str.split("CWE-")[-1].split(":")[0].split(" ")[0].strip()

                normalized.append({
                    "cwe": cwe_id,
                    "line_no": r.get("start", {}).get("line", 1),
                    "severity": r.get("extra", {}).get("severity", "WARNING"),
                    "rule_id": r.get("check_id", "")
                })
            return normalized
        except Exception:
            return []
