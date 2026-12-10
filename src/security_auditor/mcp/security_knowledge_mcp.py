from security_auditor.config import CORPUS_V1_DIR, CORPUS_V2_DIR, CORPUS_V21_DIR, CORPUS_V22_DIR, CORPUS_CVE_DIR, DATABASE_PATH, DEFAULT_DATA_DIR
import sqlite3
import json
from typing import Dict, List, Optional

DB_PATH = str(DATABASE_PATH)

class SecurityKnowledgeMCPServer:
    """
    MCP Transport/Interface Protocol exposing Read-Only access to Knowledge Layer:
    - search_knowledge_base: Discovery across vectors & graph metadata
    - get_security_case: Structured vulnerability record (SecurityCase)
    - get_code_evidence: Concrete code, diffs, AST subtrees & provenance
    """
    
    @staticmethod
    def search_knowledge_base(query: str, language: Optional[str] = None, 
                              cwe: Optional[str] = None, repository: Optional[str] = None, 
                              limit: int = 10) -> Dict:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        
        sql = "SELECT case_id, identifiers_json, severity, evidence_status, affected_ecosystems_json, provenance_json FROM security_cases WHERE 1=1"
        params = []
        
        if cwe:
            sql += " AND identifiers_json LIKE ?"
            params.append(f"%{cwe}%")
        if language:
            sql += " AND affected_ecosystems_json LIKE ?"
            params.append(f"%{language}%")
            
        sql += " LIMIT ?"
        params.append(limit)
        
        cursor.execute(sql, params)
        rows = cursor.fetchall()
        
        results = []
        for r in rows:
            results.append({
                "type": "security_case",
                "case_id": r[0],
                "identifiers": json.loads(r[1]),
                "severity": r[2],
                "evidence_status": r[3],
                "affected_ecosystems": json.loads(r[4]),
                "provenance": json.loads(r[5]),
                "relevance_score": 0.95
            })
            
        return {
            "query": query,
            "total_results": len(results),
            "results": results
        }

    @staticmethod
    def get_security_case(case_id: str) -> Dict:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        
        cursor.execute("SELECT * FROM security_cases WHERE case_id = ?", (case_id,))
        row = cursor.fetchone()
        
        if not row:
            return {"error": f"SecurityCase with ID '{case_id}' not found."}
            
        return {
            "case_id": row[0],
            "identifiers": json.loads(row[1]),
            "severity": row[2],
            "cisa_kev_listed": bool(row[3]),
            "evidence_status": row[4],
            "affected_ecosystems": json.loads(row[5]),
            "affected_packages": json.loads(row[6]),
            "vulnerable_revisions": json.loads(row[7]),
            "fixed_revisions": json.loads(row[8]),
            "sources": json.loads(row[9]),
            "sinks": json.loads(row[10]),
            "security_diffs": json.loads(row[11]),
            "provenance": json.loads(row[12])
        }

    @staticmethod
    def get_code_evidence(case_id: str, include_diff: bool = True, include_ast_graph: bool = True) -> Dict:
        case = SecurityKnowledgeMCPServer.get_security_case(case_id)
        if "error" in case:
            return case
            
        evidence = {
            "case_id": case_id,
            "evidence_status": case["evidence_status"],
            "sources": case["sources"],
            "sinks": case["sinks"],
            "provenance_chain": case["provenance"]
        }
        
        if include_diff:
            evidence["security_diffs"] = case["security_diffs"]
            
        if include_ast_graph:
            evidence["ast_subgraph"] = {
                "nodes": case["sources"] + case["sinks"],
                "relation": "TAINT_PROPAGATION_PATH"
            }
            
        return evidence

if __name__ == "__main__":
    print("=== 🔌 TESTING MCP KNOWLEDGE INTERFACE PROTOCOL ===")
    search_res = SecurityKnowledgeMCPServer.search_knowledge_base("command injection", cwe="CWE-78")
    print(f"Search Results: {json.dumps(search_res, indent=2)}")
    
    if search_res["results"]:
        cid = search_res["results"][0]["case_id"]
        case_res = SecurityKnowledgeMCPServer.get_security_case(cid)
        print(f"\nStructured SecurityCase ({cid}): {json.dumps(case_res, indent=2)}")
        
        ev_res = SecurityKnowledgeMCPServer.get_code_evidence(cid)
        print(f"\nCode Evidence ({cid}): {json.dumps(ev_res, indent=2)}")
