from typing import List, Dict, Optional, Tuple, Set
from security_auditor.taint.ir import TaintNode, TaintNodeType, TaintFinding

BENIGN_SINKS: Set[str] = {
    "logger.info", "logger.debug", "logger.error", "logger.warn", "logger.warning",
    "logging.info", "logging.debug", "logging.error", "logging.warning",
    "print", "console.log", "sys.stdout.write"
}

# Strict CWE-to-Sanitizer Mappings (Prevents universal 'json.loads' or 'int' bypasses)
CWE_SANITIZERS: Dict[str, Set[str]] = {
    "CWE-78": {
        "shlex.quote", "int", "float", "builtins.int", "builtins.float"
    },
    "CWE-89": {
        "parameterized_query", "int", "float", "builtins.int", "builtins.float"
    },
    "CWE-22": {
        "os.path.basename", "secure_filename", "relative_to", "Path.name"
    },
    "CWE-79": {
        "html.escape", "django.utils.html.escape", "markupsafe.escape", "cgi.escape"
    },
    "CWE-502": {
        "yaml.safe_load", "json.loads", "ast.literal_eval"
    },
    "CWE-601": {
        "urllib.parse.urlparse", "is_safe_url"
    },
    "CWE-120": {
        "strncpy", "snprintf"
    }
}

CWE_SINKS_QUALIFIED: Dict[str, Set[str]] = {
    "CWE-78": {"os.system", "os.popen", "subprocess.run", "subprocess.Popen", "subprocess.call", "subprocess.check_output"},
    "CWE-94": {"eval", "exec", "compile", "builtins.eval", "builtins.exec", "builtins.compile", "ImageMath.eval"},
    "CWE-89": {"cursor.execute", "cursor.executemany", "connection.execute", "db.execute", "raw", "extra"},
    "CWE-22": {"open", "builtins.open", "os.path.join", "joinpath", "read_text", "read_bytes", "send_file", "send_from_directory"},
    "CWE-502": {"pickle.loads", "pickle.load", "yaml.unsafe_load", "yaml.load", "shelve.open"},
    "CWE-601": {"redirect", "HttpResponseRedirect", "RedirectResponse"},
    "CWE-79": {"mark_safe", "render_template_string"}
}

class SecuritySemanticsEngine:
    """
    Security Semantics Engine (T2.8):
    Evaluates dataflow paths using the formula:
    SOURCE + TAINT_FLOW + SINK - SANITIZER => SECURITY_FINDING
    
    CWE-Bound Discrimination & Semantic Sink Validation:
    - Benign Sinks (logger.info, print, logging.debug) are NEVER misclassified as vulnerabilities.
    - Sanitizers are strictly bound to their respective CWE domains.
    """

    def __init__(self, sanitizers_registry: Optional[List[str]] = None):
        self.sanitizers_registry = set(sanitizers_registry or [])

    def is_benign_sink(self, sink_symbol: str) -> bool:
        return any(sink_symbol == b_sink or sink_symbol.endswith("." + b_sink) for b_sink in BENIGN_SINKS)

    def evaluate_path(self, source: TaintNode, sink: TaintNode, 
                      path_nodes: List[Dict], cwe: str, severity: str) -> Tuple[bool, Optional[TaintFinding]]:
        
        # 1. Cross-CWE Discrimination: Check for Benign Sink
        if self.is_benign_sink(sink.symbol_name):
            return False, None
            
        sanitizers_found = []
        valid_cwe_sanitizers = CWE_SANITIZERS.get(cwe, set())
        
        # 2. Check for Sanitizer functions along path
        for step in path_nodes:
            action = step.get("action", "")
            for san in valid_cwe_sanitizers:
                if san in action:
                    sanitizers_found.append(san)
                    
        # If Sanitizer is present for this CWE, path is SAFE (MITIGATED)
        if sanitizers_found:
            return False, None
            
        # Unsanitized path -> Create Confirmed Finding
        finding = TaintFinding(
            finding_id=f"FINDING-{source.node_id}-{sink.node_id}",
            cwe=cwe,
            severity=severity,
            source_node=source,
            sink_node=sink,
            taint_path=path_nodes,
            sanitizers=sanitizers_found
        )
        return True, finding
