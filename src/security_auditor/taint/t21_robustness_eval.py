import os
import json
from security_auditor.taint.engine import InterproceduralTaintEngine
from security_auditor.taint.semantics import SecuritySemanticsEngine, TaintNode, TaintNodeType

def run_t21_robustness_eval():
    print("=== 🔬 RUNNING T2.1 ROBUSTNESS GATE EVALUATION ===")
    
    # 1. Benign Sink Test (Cross-CWE Discrimination)
    semantics = SecuritySemanticsEngine()
    src = TaintNode("s1", TaintNodeType.TAINT_SOURCE, "request.args['cmd']", "app.py", 1, "cmd = request.args['cmd']")
    benign_snk = TaintNode("snk1", TaintNodeType.SINK, "logger.info", "app.py", 2, "logger.info(cmd)")
    
    is_vuln, _ = semantics.evaluate_path(src, benign_snk, [{"action": "logger.info"}], "CWE-78", "HIGH")
    cross_cwe_pass = (is_vuln == False)
    
    # 2. Multi-hop & Sanitizer Test
    engine = InterproceduralTaintEngine()
    test_dir = "/tmp/t21_robustness_test"
    os.makedirs(test_dir, exist_ok=True)
    
    with open(os.path.join(test_dir, "app.py"), "w") as f:
        f.write("""
def handle_logging():
    cmd = request.args['cmd']
    logger.info(cmd) # Benign Sink -> Should NOT be flagged as CWE-78!

def handle_multihop():
    user = request.args['cmd']
    hop1(user)

def hop1(data):
    hop2(data)

def hop2(val):
    os.system(val) # Multi-hop Vuln -> SHOULD be flagged!
""")

    findings = engine.analyze_python_repository(test_dir)
    
    # Check that logger.info was NOT flagged as CWE-78
    logger_flagged = any("logger.info" in f.sink_node.symbol_name for f in findings)
    
    # Check that multi-hop os.system WAS flagged
    multihop_flagged = any("os.system" in f.sink_node.symbol_name for f in findings)
    
    t21_pass = cross_cwe_pass and (not logger_flagged) and multihop_flagged

    print(f"  • Cross-CWE Discrimination (logger.info ignored) : {'PASS' if not logger_flagged else 'FAIL'}")
    print(f"  • Multi-Hop Interprocedural Propagation (os.system) : {'PASS' if multihop_flagged else 'FAIL'}")
    print(f"  • T2.1 Robustness Gate Status                      : {'PASS' if t21_pass else 'FAIL'}")

if __name__ == "__main__":
    run_t21_robustness_eval()
