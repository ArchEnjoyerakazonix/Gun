import ast
from typing import Dict, Any, List

class CommandSemanticModel:
    """
    Command Semantic Model for CWE-78 Command Injection:
    Analyzes AST command construction to distinguish:
    - Trusted Constant Literals ("ls -la /tmp") -> SAFE / NO_TAINT
    - Attacker-Controlled Dyn Construction ("os.system(user_input)") -> VULNERABLE
    - Quoted/Escaped Command Arguments ("os.system(shlex.quote(user_input))") -> SAFE
    """
    @staticmethod
    def analyze_command_construction(node: ast.AST, tainted_vars: Dict[str, Any], sources: set) -> Dict[str, Any]:
        # 1. Constant Literal Check: If node is a pure string literal or no dynamic variables, it is TRUSTED.
        if isinstance(node, ast.Constant):
            return {
                "is_attacker_controlled": False,
                "reason": "TRUSTED_CONSTANT_LITERAL",
                "risk_score": 0.0
            }

        expr_str = ast.unparse(node) if hasattr(ast, 'unparse') else str(node)

        # 2. Check for Safe Quoting / Sanitization (shlex.quote) - verify not unquote
        for n in ast.walk(node):
            if isinstance(n, ast.Call):
                func_name = ast.unparse(n.func) if hasattr(ast, 'unparse') else ""
                if "shlex.quote" in func_name or func_name == "quote":
                    return {
                        "is_attacker_controlled": False,
                        "reason": "SAFE_QUOTED_ARGUMENT",
                        "risk_score": 0.0
                    }

        # 3. Check for Tainted Attacker Control
        has_taint = any(t_var in expr_str for t_var in tainted_vars)
        has_direct_src = any(src in expr_str for src in sources if src != "input")

        if not (has_taint or has_direct_src):
            return {
                "is_attacker_controlled": False,
                "reason": "NO_ATTACKER_CONTROLLED_SOURCE",
                "risk_score": 0.0
            }

        # 4. Attacker Controlled Unsafe Command Construction
        return {
            "is_attacker_controlled": True,
            "reason": "UNSAFE_SHELL_COMMAND_CONSTRUCTION",
            "risk_score": 1.0
        }
