import json
from enum import Enum
from typing import List, Dict, Optional

class TaintNodeType(str, Enum):
    TAINT_SOURCE = "TAINT_SOURCE"
    VARIABLE = "VARIABLE"
    OPERATION = "OPERATION"
    SANITIZER = "SANITIZER"
    SINK = "SINK"

class TaintEdgeType(str, Enum):
    ASSIGN = "ASSIGN"
    CALL_ARG = "CALL_ARG"
    RETURN = "RETURN"
    CONCAT = "CONCAT"
    CONTROL_DEP = "CONTROL_DEP"

class TaintNode:
    def __init__(self, node_id: str, node_type: TaintNodeType, symbol_name: str,
                 file_path: str, line_no: int, code_snippet: str,
                 col_no: int = 0, end_line_no: Optional[int] = None,
                 end_col_no: Optional[int] = None):
        self.node_id = node_id
        self.node_type = node_type
        self.symbol_name = symbol_name
        self.file_path = file_path
        self.line_no = line_no
        self.code_snippet = code_snippet
        self.col_no = max(0, int(col_no or 0))
        self.end_line_no = int(end_line_no or line_no or 1)
        self.end_col_no = max(self.col_no, int(end_col_no or self.col_no))

    def to_dict(self) -> Dict:
        return {
            "node_id": self.node_id,
            "node_type": self.node_type.value,
            "symbol_name": self.symbol_name,
            "file_path": self.file_path,
            "line_no": self.line_no,
            "col_no": self.col_no,
            "end_line_no": self.end_line_no,
            "end_col_no": self.end_col_no,
            "code_snippet": self.code_snippet
        }

class TaintFinding:
    def __init__(self, finding_id: str, cwe: str, severity: str, 
                 source_node: TaintNode, sink_node: TaintNode, 
                 taint_path: List[Dict], sanitizers: List[str] = None,
                 category: str = "dataflow_vulnerability",
                 tier: str = "strict", evidence: Optional[List[Dict]] = None):
        self.finding_id = finding_id
        self.cwe = cwe
        self.severity = severity
        self.source_node = source_node
        self.sink_node = sink_node
        self.taint_path = taint_path
        self.sanitizers = sanitizers or []
        self.confidence = 0.98 if not self.sanitizers else 0.0
        self.category = category
        if tier not in {"strict", "conditional", "audit"}:
            raise ValueError("invalid finding tier")
        self.tier = tier
        self.evidence = list(evidence or [])

    def to_dict(self) -> Dict:
        return {
            "finding_id": self.finding_id,
            "cwe": self.cwe,
            "severity": self.severity,
            "source": self.source_node.to_dict(),
            "sink": self.sink_node.to_dict(),
            "taint_path": self.taint_path,
            "sanitizers_found": self.sanitizers,
            "confidence": self.confidence,
            "category": self.category,
            "tier": self.tier,
            "evidence": self.evidence,
        }

if __name__ == "__main__":
    src = TaintNode("n1", TaintNodeType.TAINT_SOURCE, "request.args['cmd']", "app.py", 17, "cmd = request.args['cmd']")
    snk = TaintNode("n2", TaintNodeType.SINK, "os.system", "utils.py", 44, "os.system(cmd)")
    finding = TaintFinding("FINDING-001", "CWE-78", "HIGH", src, snk, [{"step": 1, "location": "app.py:17"}, {"step": 2, "location": "utils.py:44"}])
    print("Taint IR Module Initialized Successfully!")
    print(json.dumps(finding.to_dict(), indent=2))
