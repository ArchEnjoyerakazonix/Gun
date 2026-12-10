import os
import ast
import re
import yaml
from typing import List, Dict, Tuple, Set, Optional, Any, Generator
from security_auditor.taint.ir import TaintNode, TaintNodeType, TaintFinding
from security_auditor.taint.semantics import BENIGN_SINKS, CWE_SANITIZERS
from security_auditor.taint.command_semantics import CommandSemanticModel
from security_auditor.taint.state import VariableState

class InterproceduralTaintEngine:
    """
    Hardened AST & Path-Sensitive Interprocedural Taint Engine (T5.0):
    - Symbol Resolution & Import Aliases (from os import system as sys_exec, import os as operating)
    - Eager Comprehension Evaluation (ListComp, SetComp, DictComp) with scoped loop target
    - Lazy Generator Expression isolation (GeneratorExp)
    - Match / Case Statement Fork/Merge & Constant Branch Elimination
    - Semantic Expression Visitor: Short-circuit BoolOp, constant IfExp, Lambda isolation, Walrus (NamedExpr)
    - Loop target taint inheritance with tuple/list unpacking
    - Bounded Fixpoint Loop Analysis (For, AsyncFor, While)
    - Path-Sensitive Fork/Merge on If branching and Try/Except blocks
    - Per-CWE Sanitizer tracking (e.g. json.loads only sanitizes CWE-502, not CWE-78)
    - Interprocedural Callee Analysis with Seeded Initial State
    - Closure Free-Variable Capture for nested function declarations
    - AST-level source & sink discrimination (no substring false positives)
    - Variable reassignment kill semantics
    """
    
    def __init__(self, policy_path: Optional[str] = None, assume_params_tainted: bool = False):
        default_policy = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "resources", "policies", "rules.yaml")
        self.policy_path = policy_path or os.environ.get("SECURITY_AUDITOR_POLICY", default_policy)
        
        if os.path.exists(self.policy_path):
            with open(self.policy_path, "r") as f:
                self.policies = yaml.safe_load(f)
        else:
            self.policies = {"python": {"sources": [], "sinks": {}, "sanitizers": []}}
            
        self.raw_sources = set(self.policies.get("python", {}).get("sources", []))
        self.sinks_map = self.policies.get("python", {}).get("sinks", {})
        self.assume_params_tainted = assume_params_tainted
        self.import_aliases: Dict[str, str] = {}

    def _is_benign_sink(self, func_name: str) -> bool:
        return any(func_name == b_sink or func_name.endswith("." + b_sink) for b_sink in BENIGN_SINKS)

    def _canonicalize_symbol(self, symbol: str) -> str:
        """Resolves import aliases (e.g. system -> os.system, operating.system -> os.system)."""
        if not symbol:
            return ""
        if symbol in self.import_aliases:
            return self.import_aliases[symbol]
        parts = symbol.split(".")
        if parts[0] in self.import_aliases:
            return f"{self.import_aliases[parts[0]]}.{'.'.join(parts[1:])}"
        return symbol

    def _get_call_func_name(self, node: ast.Call) -> str:
        """Extracts and canonicalizes qualified function name from an ast.Call node."""
        raw_name = ""
        if isinstance(node.func, ast.Name):
            raw_name = node.func.id
        elif isinstance(node.func, ast.Attribute):
            raw_name = ast.unparse(node.func) if hasattr(ast, 'unparse') else ""
        return self._canonicalize_symbol(raw_name)

    def _detect_sanitizers_in_ast(self, expr_node: ast.AST) -> Set[str]:
        """
        Inspects AST call nodes in the expression and returns the set of CWEs
        for which a valid sanitizer is actively applied.
        """
        sanitized_cwes: Set[str] = set()
        for n in ast.walk(expr_node):
            if isinstance(n, ast.Call):
                func_name = self._get_call_func_name(n)
                for cwe, san_set in CWE_SANITIZERS.items():
                    for san in san_set:
                        if func_name == san or func_name.endswith("." + san) or (san in func_name and "(" not in san):
                            if san == "urllib.parse.quote" and "unquote" in func_name:
                                continue
                            if san in ("int", "float") and func_name not in ("int", "float", "builtins.int", "builtins.float"):
                                continue
                            sanitized_cwes.add(cwe)
        return sanitized_cwes

    def _contains_variable_token(self, expr_str: str, var_name: str) -> bool:
        """Word-boundary token matching to prevent false positives with single-character vars."""
        if not var_name or not expr_str:
            return False
        pattern = rf"\b{re.escape(var_name)}\b"
        return bool(re.search(pattern, expr_str))

    def _is_direct_source_node(self, node: ast.AST) -> Optional[str]:
        """
        Identifies whether an AST node is a genuine attacker-controlled input source
        without false-positive substring matching on variable names like 'user_input'.
        """
        if isinstance(node, ast.Call):
            func_name = self._get_call_func_name(node)
            if func_name in ("input", "raw_input", "builtins.input"):
                return "input()"
        
        unparsed = ast.unparse(node) if hasattr(ast, 'unparse') else ""
        for src in self.raw_sources:
            if src == "input":
                continue
            if src in unparsed and re.search(rf"\b{re.escape(src)}\b", unparsed):
                return src
                
        return None

    def _normalize_call_symbol(self, c_func: str) -> str:
        """Normalizes self.method, cls.method or module.method to base symbol for cross-lookup."""
        if "." in c_func:
            return c_func.split(".")[-1]
        return c_func

    def _is_matching_sink(self, func_name: str, sink_info: Dict[str, Any], cwe: str) -> bool:
        """Checks if a function call matches a dangerous sink without false positives like re.compile."""
        bare_func = self._normalize_call_symbol(func_name)
        canonical = self._canonicalize_symbol(func_name)
        
        if cwe == "CWE-94" and (func_name == "re.compile" or func_name.startswith("re.") or canonical.startswith("re.")):
            return False
            
        for sink_fn in sink_info.get("functions", []):
            if func_name == sink_fn or canonical == sink_fn or bare_func == sink_fn or func_name.endswith("." + sink_fn) or canonical.endswith("." + sink_fn):
                if sink_fn == "compile" and func_name in ("re.compile", "re.Pattern.compile"):
                    continue
                return True
        return False

    def _merge_branch_states(self, state1: Dict[str, VariableState], state2: Dict[str, VariableState]) -> Dict[str, VariableState]:
        """
        Path-Sensitive State Merge:
        - Taint exists if present in either path (Union of tainted states)
        - Sanitizer applies only if present in BOTH paths (Intersection of sanitizers)
        """
        all_vars = set(state1.keys()) | set(state2.keys())
        merged: Dict[str, VariableState] = {}

        for var in all_vars:
            v1 = state1.get(var)
            v2 = state2.get(var)

            if v1 and v2:
                src = v1.source_node if v1.is_tainted() else v2.source_node
                common_sanitizers = v1.sanitized_for_cwes & v2.sanitized_for_cwes
                merged[var] = VariableState(source_node=src, sanitized_for_cwes=common_sanitizers)
            elif v1 and not v2:
                merged[var] = v1.copy()
            elif v2 and not v1:
                merged[var] = v2.copy()

        return merged

    def _copy_state(self, state: Dict[str, VariableState]) -> Dict[str, VariableState]:
        return {k: v.copy() for k, v in state.items()}

    def _get_referenced_variable_tokens(self, expr_node: ast.AST) -> Set[str]:
        """Extracts referenced variable names (ast.Name identifiers and unparsed ast.Attribute expressions)."""
        tokens: Set[str] = set()
        for n in ast.walk(expr_node):
            if isinstance(n, ast.Name):
                tokens.add(n.id)
            elif isinstance(n, ast.Attribute):
                unp = ast.unparse(n) if hasattr(ast, 'unparse') else ""
                if unp:
                    tokens.add(unp)
        return tokens

    def _evaluate_expression_taint(self, expr: Optional[ast.AST], curr_state: Dict[str, VariableState],
                                   file_path: str, lineno: int) -> Optional[VariableState]:
        """Computes resultant VariableState of an expression."""
        if expr is None:
            return None

        val_str = ast.unparse(expr) if hasattr(ast, 'unparse') else ""
        direct_src = self._is_direct_source_node(expr)
        applied_sanitizers = self._detect_sanitizers_in_ast(expr)

        if direct_src:
            src_node = TaintNode(
                node_id=f"src_{file_path}_{lineno}",
                node_type=TaintNodeType.TAINT_SOURCE,
                symbol_name=direct_src,
                file_path=file_path,
                line_no=lineno,
                code_snippet=val_str
            )
            return VariableState(source_node=src_node, sanitized_for_cwes=applied_sanitizers)

        ref_tokens = self._get_referenced_variable_tokens(expr)
        for t_var, t_state in curr_state.items():
            if t_state.is_tainted() and t_var in ref_tokens:
                return VariableState(
                    source_node=t_state.source_node,
                    sanitized_for_cwes=t_state.sanitized_for_cwes | applied_sanitizers
                )

        return None

    def _assign_target_state(self, target: ast.AST, val_state: Optional[VariableState], curr_state: Dict[str, VariableState]):
        """Assigns VariableState to a target variable, supporting names, attributes, tuples, and subscripts."""
        if isinstance(target, ast.Name):
            if val_state and val_state.is_tainted():
                curr_state[target.id] = val_state.copy()
            else:
                curr_state.pop(target.id, None)
        elif isinstance(target, ast.Attribute):
            attr_str = ast.unparse(target) if hasattr(ast, 'unparse') else ""
            if attr_str:
                if val_state and val_state.is_tainted():
                    curr_state[attr_str] = val_state.copy()
                else:
                    curr_state.pop(attr_str, None)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for elt in target.elts:
                self._assign_target_state(elt, val_state, curr_state)
        elif isinstance(target, ast.Subscript) and isinstance(target.value, ast.Name):
            if val_state and val_state.is_tainted():
                curr_state[target.value.id] = val_state.copy()
            else:
                curr_state.pop(target.value.id, None)

    def _analyze_expression(self, expr: Optional[ast.AST], file_path: str,
                            curr_state: Dict[str, VariableState],
                            func_definitions: Dict[str, Tuple[str, ast.FunctionDef]],
                            findings: List[TaintFinding], depth: int = 1):
        """
        Semantic Expression Evaluator:
        - Symbol resolution through import aliases
        - Short-circuit boolean ops (and, or) prune unreachable operands
        - Conditional expressions (IfExp) prune unreachable branches on constant conditions
        - Eager comprehensions (ListComp, SetComp, DictComp) execute with scoped generator targets
        - Lazy GeneratorExp does not trigger eager sinks at definition time
        - Lambda expressions do not execute body at definition time
        - NamedExpr (Walrus operator :=) assigns target state in-flight
        - Calls are analyzed in evaluation order
        """
        if expr is None:
            return

        # 1. Short-circuit Boolean Operations (ast.BoolOp: and / or)
        if isinstance(expr, ast.BoolOp):
            if isinstance(expr.op, ast.And):
                for val in expr.values:
                    self._analyze_expression(val, file_path, curr_state, func_definitions, findings, depth)
                    if isinstance(val, ast.Constant) and not bool(val.value):
                        break
            elif isinstance(expr.op, ast.Or):
                for val in expr.values:
                    self._analyze_expression(val, file_path, curr_state, func_definitions, findings, depth)
                    if isinstance(val, ast.Constant) and bool(val.value):
                        break
            return

        # 2. Ternary / Conditional Expression (ast.IfExp: a if test else b)
        elif isinstance(expr, ast.IfExp):
            self._analyze_expression(expr.test, file_path, curr_state, func_definitions, findings, depth)
            if isinstance(expr.test, ast.Constant):
                if bool(expr.test.value):
                    self._analyze_expression(expr.body, file_path, curr_state, func_definitions, findings, depth)
                else:
                    self._analyze_expression(expr.orelse, file_path, curr_state, func_definitions, findings, depth)
            else:
                then_state = self._copy_state(curr_state)
                else_state = self._copy_state(curr_state)
                self._analyze_expression(expr.body, file_path, then_state, func_definitions, findings, depth)
                self._analyze_expression(expr.orelse, file_path, else_state, func_definitions, findings, depth)
            return

        # 3. Eager Comprehensions (ListComp, SetComp, DictComp)
        elif isinstance(expr, (ast.ListComp, ast.SetComp, ast.DictComp)):
            comp_state = self._copy_state(curr_state)
            for gen in expr.generators:
                self._analyze_expression(gen.iter, file_path, curr_state, func_definitions, findings, depth)
                iter_state = self._evaluate_expression_taint(gen.iter, curr_state, file_path, gen.target.lineno if hasattr(gen.target, 'lineno') else expr.lineno)
                if iter_state:
                    self._assign_target_state(gen.target, iter_state, comp_state)
                for if_cond in gen.ifs:
                    self._analyze_expression(if_cond, file_path, comp_state, func_definitions, findings, depth)

            if isinstance(expr, (ast.ListComp, ast.SetComp)):
                self._analyze_expression(expr.elt, file_path, comp_state, func_definitions, findings, depth)
            elif isinstance(expr, ast.DictComp):
                self._analyze_expression(expr.key, file_path, comp_state, func_definitions, findings, depth)
                self._analyze_expression(expr.value, file_path, comp_state, func_definitions, findings, depth)
            return

        # 4. Lazy Generator Expression (Do NOT execute body eagerly at definition)
        elif isinstance(expr, ast.GeneratorExp):
            # Only evaluate iterables eagerly; the generator body is lazy
            for gen in expr.generators:
                self._analyze_expression(gen.iter, file_path, curr_state, func_definitions, findings, depth)
            return

        # 5. Lambda Expression (Definition does NOT execute body immediately)
        elif isinstance(expr, ast.Lambda):
            return

        # 6. Walrus Operator / NamedExpr (target := value)
        elif isinstance(expr, ast.NamedExpr):
            self._analyze_expression(expr.value, file_path, curr_state, func_definitions, findings, depth)
            val_state = self._evaluate_expression_taint(expr.value, curr_state, file_path, expr.lineno)
            self._assign_target_state(expr.target, val_state, curr_state)
            return

        # 7. Call Node
        elif isinstance(expr, ast.Call):
            self._analyze_expression(expr.func, file_path, curr_state, func_definitions, findings, depth)
            for arg in expr.args:
                self._analyze_expression(arg, file_path, curr_state, func_definitions, findings, depth)
            for kw in expr.keywords:
                self._analyze_expression(kw.value, file_path, curr_state, func_definitions, findings, depth)
            self._analyze_call_node(expr, file_path, curr_state, func_definitions, findings, depth)
            return

        # 8. General recursive traversal for other AST expressions
        for child in ast.iter_child_nodes(expr):
            if isinstance(child, ast.expr):
                self._analyze_expression(child, file_path, curr_state, func_definitions, findings, depth)

    def _analyze_statement_list(self, stmts: List[ast.stmt], file_path: str,
                                state: Dict[str, VariableState],
                                func_definitions: Dict[str, Tuple[str, ast.FunctionDef]],
                                findings: List[TaintFinding], depth: int = 1) -> Dict[str, VariableState]:
        """Analyzes a sequence of statements sequentially, handling branching, loops, try/except, match/case and calls."""
        curr_state = state

        for stmt in stmts:
            # 0. Import & ImportFrom Alias Registration
            if isinstance(stmt, ast.Import):
                for alias in stmt.names:
                    local_name = alias.asname or alias.name
                    self.import_aliases[local_name] = alias.name
            elif isinstance(stmt, ast.ImportFrom):
                mod_name = stmt.module or ""
                for alias in stmt.names:
                    local_name = alias.asname or alias.name
                    full_target = f"{mod_name}.{alias.name}" if mod_name else alias.name
                    self.import_aliases[local_name] = full_target

            # 1. Conditional Branching with Fork / Merge
            elif isinstance(stmt, ast.If):
                self._analyze_expression(stmt.test, file_path, curr_state, func_definitions, findings, depth)
                test = stmt.test
                if isinstance(test, ast.Constant):
                    if bool(test.value):
                        curr_state = self._analyze_statement_list(stmt.body, file_path, curr_state, func_definitions, findings, depth)
                    else:
                        curr_state = self._analyze_statement_list(stmt.orelse, file_path, curr_state, func_definitions, findings, depth)
                else:
                    then_state = self._analyze_statement_list(stmt.body, file_path, self._copy_state(curr_state), func_definitions, findings, depth)
                    else_state = self._analyze_statement_list(stmt.orelse, file_path, self._copy_state(curr_state), func_definitions, findings, depth) if stmt.orelse else self._copy_state(curr_state)
                    curr_state = self._merge_branch_states(then_state, else_state)

            # 2. Match / Case Statements (Python 3.10+)
            elif hasattr(ast, 'Match') and isinstance(stmt, ast.Match):
                self._analyze_expression(stmt.subject, file_path, curr_state, func_definitions, findings, depth)
                
                # Check for constant subject
                if isinstance(stmt.subject, ast.Constant):
                    matched_case = None
                    for case in stmt.cases:
                        if isinstance(case.pattern, ast.MatchValue) and isinstance(case.pattern.value, ast.Constant):
                            if case.pattern.value.value == stmt.subject.value:
                                matched_case = case
                                break
                        elif isinstance(case.pattern, ast.MatchAs) and case.pattern.pattern is None:
                            # Wildcard case _
                            matched_case = case
                            break
                    if matched_case:
                        curr_state = self._analyze_statement_list(matched_case.body, file_path, curr_state, func_definitions, findings, depth)
                else:
                    case_states = [
                        self._analyze_statement_list(case.body, file_path, self._copy_state(curr_state), func_definitions, findings, depth)
                        for case in stmt.cases
                    ]
                    if case_states:
                        merged = case_states[0]
                        for c_state in case_states[1:]:
                            merged = self._merge_branch_states(merged, c_state)
                        curr_state = merged

            # 3. Loops (For, AsyncFor, While) with Bounded Fixpoint Analysis and Target Taint
            elif isinstance(stmt, (ast.For, ast.AsyncFor, ast.While)):
                iter_state = None
                if isinstance(stmt, (ast.For, ast.AsyncFor)):
                    self._analyze_expression(stmt.iter, file_path, curr_state, func_definitions, findings, depth)
                    iter_state = self._evaluate_expression_taint(stmt.iter, curr_state, file_path, stmt.lineno)
                    if iter_state:
                        self._assign_target_state(stmt.target, iter_state, curr_state)
                elif isinstance(stmt, ast.While):
                    self._analyze_expression(stmt.test, file_path, curr_state, func_definitions, findings, depth)

                entry_state = self._copy_state(curr_state)
                loop_state = self._copy_state(curr_state)
                for _ in range(3):
                    if isinstance(stmt, (ast.For, ast.AsyncFor)) and iter_state:
                        self._assign_target_state(stmt.target, iter_state, loop_state)
                    next_state = self._analyze_statement_list(stmt.body, file_path, self._copy_state(loop_state), func_definitions, findings, depth)
                    merged = self._merge_branch_states(entry_state, next_state)
                    if merged == loop_state:
                        break
                    loop_state = merged
                curr_state = loop_state

            # 4. Variable Assignment (Assign, AnnAssign, AugAssign)
            elif isinstance(stmt, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
                value_expr = stmt.value if hasattr(stmt, 'value') else None
                if value_expr is not None:
                    self._analyze_expression(value_expr, file_path, curr_state, func_definitions, findings, depth)
                    val_state = self._evaluate_expression_taint(value_expr, curr_state, file_path, stmt.lineno)

                    targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
                    for target in targets:
                        self._assign_target_state(target, val_state, curr_state)

            # 5. Nested Function Definition (Register for callee lookup & closure capture)
            elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                func_definitions[stmt.name] = (file_path, stmt)
                stmt._closure_env = self._copy_state(curr_state)

            # 6. Expressions, Returns, Yields, and Assert
            elif isinstance(stmt, ast.Expr):
                self._analyze_expression(stmt.value, file_path, curr_state, func_definitions, findings, depth)
            elif isinstance(stmt, (ast.Return, ast.Yield, ast.YieldFrom)):
                self._analyze_expression(getattr(stmt, 'value', None), file_path, curr_state, func_definitions, findings, depth)
            elif isinstance(stmt, ast.Assert):
                self._analyze_expression(stmt.test, file_path, curr_state, func_definitions, findings, depth)

            # 7. Context Managers (With, AsyncWith)
            elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                for item in stmt.items:
                    self._analyze_expression(item.context_expr, file_path, curr_state, func_definitions, findings, depth)
                curr_state = self._analyze_statement_list(stmt.body, file_path, curr_state, func_definitions, findings, depth)

            # 8. Exception Handling (Try, TryStar) with Path-Sensitive Fork/Merge
            elif isinstance(stmt, ast.Try):
                normal_state = self._analyze_statement_list(stmt.body, file_path, self._copy_state(curr_state), func_definitions, findings, depth)
                if stmt.handlers:
                    handler_states = [
                        self._analyze_statement_list(handler.body, file_path, self._copy_state(curr_state), func_definitions, findings, depth)
                        for handler in stmt.handlers
                    ]
                    merged_state = normal_state
                    for h_state in handler_states:
                        merged_state = self._merge_branch_states(merged_state, h_state)
                    curr_state = merged_state
                else:
                    curr_state = normal_state

                if stmt.orelse:
                    curr_state = self._analyze_statement_list(stmt.orelse, file_path, curr_state, func_definitions, findings, depth)

                if stmt.finalbody:
                    curr_state = self._analyze_statement_list(stmt.finalbody, file_path, curr_state, func_definitions, findings, depth)

        return curr_state

    def _analyze_call_node(self, call_node: ast.Call, file_path: str,
                           curr_state: Dict[str, VariableState],
                           func_definitions: Dict[str, Tuple[str, ast.FunctionDef]],
                           findings: List[TaintFinding], depth: int = 1):
        func_name = self._get_call_func_name(call_node)
        if self._is_benign_sink(func_name):
            return

        bare_func = self._normalize_call_symbol(func_name)
        lookup_key = func_name if func_name in func_definitions else (bare_func if bare_func in func_definitions else None)

        # Interprocedural Call: Seed Callee Scope Analysis
        if lookup_key and depth <= 5:
            n_file, n_ast = func_definitions[lookup_key]
            closure_env = getattr(n_ast, '_closure_env', {})
            callee_seed_state: Dict[str, VariableState] = self._copy_state(closure_env)

            all_callee_args = getattr(n_ast.args, 'posonlyargs', []) + n_ast.args.args + getattr(n_ast.args, 'kwonlyargs', [])

            for idx, arg in enumerate(call_node.args):
                arg_str = ast.unparse(arg) if hasattr(ast, 'unparse') else ""
                direct_src = self._is_direct_source_node(arg)
                if direct_src and idx < len(all_callee_args):
                    param_name = all_callee_args[idx].arg
                    t_node = TaintNode(
                        node_id=f"src_inline_{file_path}_{call_node.lineno}",
                        node_type=TaintNodeType.TAINT_SOURCE,
                        symbol_name=direct_src,
                        file_path=file_path,
                        line_no=call_node.lineno,
                        code_snippet=arg_str
                    )
                    callee_seed_state[param_name] = VariableState(source_node=t_node)
                else:
                    for t_var, t_state in curr_state.items():
                        if t_state.is_tainted() and self._contains_variable_token(arg_str, t_var) and idx < len(all_callee_args):
                            param_name = all_callee_args[idx].arg
                            callee_seed_state[param_name] = t_state.copy()

            self._analyze_statement_list(n_ast.body, n_file, callee_seed_state, func_definitions, findings, depth=depth+1)
            return

        # Direct Sink Matching
        for category, sink_info in self.sinks_map.items():
            cwe = sink_info.get("cwe", "")
            if self._is_matching_sink(func_name, sink_info, cwe):
                args_str = ast.unparse(call_node.args) if hasattr(ast, 'unparse') else ""

                if category == "sql_injection":
                    if len(call_node.args) > 1 and isinstance(call_node.args[1], (ast.Tuple, ast.List)):
                        continue

                # Command Semantic Analysis for CWE-78
                if cwe == "CWE-78" and len(call_node.args) > 0:
                    cmd_arg = call_node.args[0]
                    if isinstance(cmd_arg, ast.Constant):
                        continue
                    sem_res = CommandSemanticModel.analyze_command_construction(cmd_arg, curr_state, self.raw_sources)
                    if not sem_res.get("is_attacker_controlled", True):
                        continue

                # Check Direct Inline Source inside call argument
                direct_src = None
                for c_arg in call_node.args:
                    d_src = self._is_direct_source_node(c_arg)
                    if d_src:
                        applied_san = self._detect_sanitizers_in_ast(c_arg)
                        if cwe not in applied_san:
                            direct_src = d_src
                            break

                if direct_src:
                    src_node = TaintNode(
                        node_id=f"src_inline_{file_path}_{call_node.lineno}",
                        node_type=TaintNodeType.TAINT_SOURCE,
                        symbol_name=direct_src,
                        file_path=file_path,
                        line_no=call_node.lineno,
                        code_snippet=args_str
                    )
                    sink_node = TaintNode(
                        node_id=f"sink_{file_path}_{call_node.lineno}",
                        node_type=TaintNodeType.SINK,
                        symbol_name=func_name,
                        file_path=file_path,
                        line_no=call_node.lineno,
                        code_snippet=f"{func_name}({args_str})"
                    )
                    findings.append(TaintFinding(
                        finding_id=f"TAINT-PY-{len(findings)+1:03d}",
                        cwe=cwe,
                        severity=sink_info["severity"],
                        source_node=src_node,
                        sink_node=sink_node,
                        taint_path=[
                            {"step": 1, "location": f"{file_path}:{call_node.lineno}", "action": f"INLINE_SOURCE ({direct_src})"},
                            {"step": 2, "location": f"{file_path}:{call_node.lineno}", "action": f"SINK_DISPATCH ({func_name})"}
                        ]
                    ))
                    continue

                # Check Variable Taint Flow
                for t_var, t_state in list(curr_state.items()):
                    if not t_state.is_tainted():
                        continue
                    if t_state.is_sanitized_for(cwe):
                        continue

                    is_matched = False
                    # 1. Check arguments
                    for c_arg in call_node.args:
                        arg_tokens = self._get_referenced_variable_tokens(c_arg)
                        if t_var in arg_tokens:
                            call_arg_sanitizers = self._detect_sanitizers_in_ast(c_arg)
                            if cwe not in call_arg_sanitizers:
                                is_matched = True
                                break

                    # 2. Check method receiver instance (e.g. filepath.open())
                    if not is_matched and isinstance(call_node.func, ast.Attribute):
                        recv_tokens = self._get_referenced_variable_tokens(call_node.func.value)
                        if t_var in recv_tokens:
                            is_matched = True

                    if is_matched:
                        src_node = t_state.source_node
                        sink_node = TaintNode(
                            node_id=f"sink_{file_path}_{call_node.lineno}",
                            node_type=TaintNodeType.SINK,
                            symbol_name=func_name,
                            file_path=file_path,
                            line_no=call_node.lineno,
                            code_snippet=f"{func_name}({args_str})"
                        )
                        findings.append(TaintFinding(
                            finding_id=f"TAINT-PY-{len(findings)+1:03d}",
                            cwe=cwe,
                            severity=sink_info["severity"],
                            source_node=src_node,
                            sink_node=sink_node,
                            taint_path=[
                                {"step": 1, "location": f"{src_node.file_path}:{src_node.line_no}", "action": f"SOURCE ({src_node.symbol_name})"},
                                {"step": 2, "location": f"{file_path}:{call_node.lineno}", "action": f"SINK_DISPATCH ({func_name})"}
                            ]
                        ))

    def analyze_source_code(self, source_code: str, file_path: str = "snippet.py") -> List[TaintFinding]:
        findings: List[TaintFinding] = []
        try:
            tree = ast.parse(source_code)
        except Exception:
            return findings

        # Reset per-file import aliases
        self.import_aliases = {}

        func_definitions: Dict[str, Tuple[str, ast.FunctionDef]] = {}
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                func_definitions[node.name] = (file_path, node)

        # Analyze module-level statements
        initial_state: Dict[str, VariableState] = {}
        self._analyze_statement_list(tree.body, file_path, initial_state, func_definitions, findings, depth=1)

        # Analyze all top-level functions and class methods
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                func_state: Dict[str, VariableState] = self._copy_state(getattr(node, '_closure_env', {}))
                if self.assume_params_tainted:
                    all_func_args = getattr(node.args, 'posonlyargs', []) + node.args.args + getattr(node.args, 'kwonlyargs', [])
                    for arg in all_func_args:
                        arg_name = arg.arg
                        if arg_name not in ("self", "cls"):
                            t_node = TaintNode(
                                node_id=f"src_param_{file_path}_{node.lineno}",
                                node_type=TaintNodeType.TAINT_SOURCE,
                                symbol_name=f"param:{arg_name}",
                                file_path=file_path,
                                line_no=node.lineno,
                                code_snippet=f"def {node.name}({arg_name})"
                            )
                            func_state[arg_name] = VariableState(source_node=t_node)
                self._analyze_statement_list(node.body, file_path, func_state, func_definitions, findings, depth=1)

        # Deduplicate findings
        unique_findings: List[TaintFinding] = []
        seen = set()
        for f in findings:
            key = (f.sink_node.file_path if f.sink_node else "", f.sink_node.line_no if f.sink_node else 0, f.cwe)
            if key not in seen:
                seen.add(key)
                unique_findings.append(f)

        return unique_findings

    def analyze_file(self, file_path: str) -> List[TaintFinding]:
        if not os.path.exists(file_path):
            return []
        try:
            with open(file_path, "r", encoding="utf-8") as f:
                code = f.read()
            return self.analyze_source_code(code, file_path)
        except Exception:
            return []

    def analyze_python_repository(self, repo_path: str) -> List[TaintFinding]:
        findings: List[TaintFinding] = []
        for root, _, files in os.walk(repo_path):
            for file in files:
                if file.endswith(".py"):
                    full_path = os.path.join(root, file)
                    findings.extend(self.analyze_file(full_path))
        return findings
