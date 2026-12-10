"""
GUN v2.0 C++ Tree-Sitter Frontend & FFI Boundary Extractor.
Parses native C++/CUDA/pybind11 code and maps bindings, exports, and native sinks.
Provides interprocedural taint reachability and return flow verification across native functions.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

try:
    import tree_sitter
    import tree_sitter_cpp
    HAS_TREE_SITTER = True
except ImportError:
    HAS_TREE_SITTER = False

from security_auditor.analysis.ffi_bridge import FFIBoundaryCall, FFIResult, FFICallStep


@dataclass(frozen=True)
class Pybind11Binding:
    """Represents a Python-to-C++ binding exposed via pybind11 or Python C-API."""
    module_name: str
    python_name: str
    cpp_symbol: str
    file_path: str
    line_no: int
    is_method: bool = False
    parent_class: Optional[str] = None
    doc: Optional[str] = None


@dataclass(frozen=True)
class NativeUnsafeSink:
    """Represents an unsafe C/C++/CUDA sink detected in native source code."""
    cwe: str
    sink_kind: str
    callee_name: str
    caller_symbol: Optional[str]
    file_path: str
    line_no: int
    code_snippet: str
    argument_names: Tuple[str, ...] = ()


@dataclass
class CPPModuleAnalysis:
    """Analysis results for a single native C++/CUDA file."""
    file_path: str
    modules: List[str] = field(default_factory=list)
    bindings: List[Pybind11Binding] = field(default_factory=list)
    native_sinks: List[NativeUnsafeSink] = field(default_factory=list)
    exported_functions: List[str] = field(default_factory=list)
    functions: Dict[str, Dict[str, Any]] = field(default_factory=dict)


# Known unsafe native C/C++ sinks mapped to CWEs and severity
UNSAFE_NATIVE_SINKS: Dict[str, Tuple[str, str, str]] = {
    # Command Injection
    "system": ("CWE-78", "NATIVE_COMMAND_EXECUTION", "CRITICAL"),
    "popen": ("CWE-78", "NATIVE_COMMAND_EXECUTION", "CRITICAL"),
    "wsystem": ("CWE-78", "NATIVE_COMMAND_EXECUTION", "CRITICAL"),
    "wpopen": ("CWE-78", "NATIVE_COMMAND_EXECUTION", "CRITICAL"),
    "execl": ("CWE-78", "NATIVE_COMMAND_EXECUTION", "CRITICAL"),
    "execle": ("CWE-78", "NATIVE_COMMAND_EXECUTION", "CRITICAL"),
    "execlp": ("CWE-78", "NATIVE_COMMAND_EXECUTION", "CRITICAL"),
    "execv": ("CWE-78", "NATIVE_COMMAND_EXECUTION", "CRITICAL"),
    "execve": ("CWE-78", "NATIVE_COMMAND_EXECUTION", "CRITICAL"),
    "execvp": ("CWE-78", "NATIVE_COMMAND_EXECUTION", "CRITICAL"),
    # Unsafe Deserialization / Code Loading in C++
    "torch::jit::load": ("CWE-502", "NATIVE_TORCH_DESERIALIZATION", "CRITICAL"),
    "torch::pickle_load": ("CWE-502", "NATIVE_TORCH_DESERIALIZATION", "CRITICAL"),
    "dlopen": ("CWE-114", "NATIVE_DYNAMIC_LIBRARY_LOAD", "HIGH"),
    "LoadLibraryA": ("CWE-114", "NATIVE_DYNAMIC_LIBRARY_LOAD", "HIGH"),
    "LoadLibraryW": ("CWE-114", "NATIVE_DYNAMIC_LIBRARY_LOAD", "HIGH"),
    # Memory Corruption / Buffer Overflow
    "strcpy": ("CWE-120", "NATIVE_UNBOUNDED_COPY", "HIGH"),
    "strcat": ("CWE-120", "NATIVE_UNBOUNDED_CONCAT", "HIGH"),
    "sprintf": ("CWE-134", "NATIVE_FORMAT_STRING_OR_OVERFLOW", "HIGH"),
    "vsprintf": ("CWE-134", "NATIVE_FORMAT_STRING_OR_OVERFLOW", "HIGH"),
    "gets": ("CWE-242", "NATIVE_INHERENTLY_DANGEROUS_GETS", "CRITICAL"),
}


class CPPTreeSitterParser:
    """
    Parser for C/C++/CUDA files using tree-sitter to discover FFI bindings, call graphs, and native security sinks.
    """

    def __init__(self):
        self._parser: Optional[tree_sitter.Parser] = None
        if HAS_TREE_SITTER:
            try:
                lang = tree_sitter.Language(tree_sitter_cpp.language())
                self._parser = tree_sitter.Parser()
                self._parser.language = lang
            except Exception:
                self._parser = None

    @property
    def is_available(self) -> bool:
        return self._parser is not None

    def parse_file(self, file_path: str, code: Optional[str] = None) -> CPPModuleAnalysis:
        if code is None:
            try:
                with open(file_path, "r", encoding="utf-8", errors="replace") as f:
                    code = f.read()
            except Exception:
                code = ""

        analysis = CPPModuleAnalysis(file_path=file_path)
        if not code:
            return analysis

        if not self._parser:
            self._parse_with_regex(file_path, code, analysis)
            return analysis

        try:
            tree = self._parser.parse(code.encode("utf-8"))
            lines = code.splitlines()
            self._extract_modules_pass(tree.root_node, analysis)
            self._walk_ast(tree.root_node, file_path, lines, analysis)
        except Exception:
            self._parse_with_regex(file_path, code, analysis)

        return analysis

    def verify_ffi_reachability(
        self,
        boundary_call: FFIBoundaryCall,
        analysis: CPPModuleAnalysis,
        max_call_depth: int = 5,
    ) -> Optional[FFIResult]:
        """
        Verifies end-to-end reachability from a Python FFI boundary call into native C++ sinks
        across interprocedural C++ call chains, with transitive alias closure and return taint tracking.
        """
        target_binding: Optional[Pybind11Binding] = None
        for b in analysis.bindings:
            if b.python_name == boundary_call.function_name:
                if not boundary_call.module_name or b.module_name == boundary_call.module_name:
                    target_binding = b
                    break

        if not target_binding:
            return None

        root_fn = target_binding.cpp_symbol
        fn_meta = analysis.functions.get(root_fn)
        param_names: List[str] = []
        if fn_meta:
            param_names = fn_meta.get("params", [])

        initial_tainted: Set[str] = set()
        for idx in boundary_call.tainted_param_indices:
            if 0 <= idx < len(param_names):
                initial_tainted.add(param_names[idx])
            else:
                initial_tainted.add(f"arg_{idx}")

        if not initial_tainted:
            return None

        initial_steps = [
            FFICallStep(
                step_no=1,
                file_path=target_binding.file_path,
                line_no=target_binding.line_no,
                node_type="FFI_BINDING",
                symbol_name=f"{target_binding.module_name}.{target_binding.python_name} -> {target_binding.cpp_symbol}",
                code_snippet=f"pybind11 binding: {target_binding.python_name}",
            ),
            FFICallStep(
                step_no=2,
                file_path=target_binding.file_path,
                line_no=target_binding.line_no,
                node_type="PARAM",
                symbol_name=sorted(initial_tainted)[0],
                code_snippet="tainted native parameter",
            ),
        ]

        # Check if root function returns tainted values
        return_is_tainted = False
        if fn_meta:
            tainted_root_vars = set(initial_tainted)
            for lhs, rhs in fn_meta.get("assignments", []):
                if any(tvar in rhs for tvar in tainted_root_vars):
                    tainted_root_vars.add(lhs)
            for ret_expr in fn_meta.get("returns", []):
                if any(tvar in ret_expr for tvar in tainted_root_vars):
                    return_is_tainted = True
                    break

        # DFS worklist for interprocedural propagation: (fn_name, tainted_vars, steps, depth)
        stack: List[Tuple[str, Set[str], List[FFICallStep], int]] = [
            (root_fn, set(initial_tainted), list(initial_steps), 0)
        ]
        visited_states: Set[Tuple[str, frozenset[str]]] = set()

        while stack:
            curr_fn, curr_tainted, curr_trace, depth = stack.pop()
            if depth > max_call_depth:
                continue

            curr_meta = analysis.functions.get(curr_fn)
            alias_steps: List[Tuple[str, str]] = []

            # 1. Transitive alias closure within current function
            if curr_meta:
                assignments = curr_meta.get("assignments", [])
                changed = True
                while changed:
                    changed = False
                    for lhs, rhs in assignments:
                        if lhs in curr_tainted:
                            continue
                        if any(tvar in rhs for tvar in curr_tainted):
                            curr_tainted.add(lhs)
                            alias_steps.append((lhs, rhs))
                            changed = True

            state_key = (curr_fn, frozenset(curr_tainted))
            if state_key in visited_states:
                continue
            visited_states.add(state_key)

            # Append alias steps to trace
            extended_trace = list(curr_trace)
            for lhs, rhs in alias_steps:
                extended_trace.append(FFICallStep(
                    step_no=len(extended_trace) + 1,
                    file_path=target_binding.file_path,
                    line_no=target_binding.line_no,
                    node_type="ASSIGNMENT_STEP",
                    symbol_name=lhs,
                    code_snippet=f"{lhs} = {rhs}",
                ))

            # 2. Check native sinks inside current function
            for sink in analysis.native_sinks:
                if sink.caller_symbol == curr_fn or sink.caller_symbol is None:
                    if sink.cwe in boundary_call.sanitized_cwes:
                        continue

                    is_arg_tainted = False
                    if not sink.argument_names:
                        is_arg_tainted = any(tvar in sink.code_snippet for tvar in curr_tainted)
                    else:
                        is_arg_tainted = any(
                            tvar in arg or any(tvar in sub for sub in arg.split())
                            for tvar in curr_tainted
                            for arg in sink.argument_names
                        )

                    if is_arg_tainted:
                        sev = "CRITICAL"
                        if sink.callee_name in UNSAFE_NATIVE_SINKS:
                            sev = UNSAFE_NATIVE_SINKS[sink.callee_name][2]

                        extended_trace.append(FFICallStep(
                            step_no=len(extended_trace) + 1,
                            file_path=sink.file_path,
                            line_no=sink.line_no,
                            node_type="NATIVE_SINK",
                            symbol_name=sink.callee_name,
                            code_snippet=sink.code_snippet,
                        ))

                        return FFIResult(
                            binding_id=boundary_call.binding_id,
                            cwe=sink.cwe,
                            severity=sev,
                            cpp_file=sink.file_path,
                            cpp_line=sink.line_no,
                            sink_symbol=sink.callee_name,
                            sink_code=sink.code_snippet,
                            target_parameter=sorted(curr_tainted)[0],
                            cpp_trace=tuple(extended_trace),
                            is_reachable=True,
                            return_is_tainted=return_is_tainted,
                        )

            # 3. Interprocedural call propagation into called C++ functions
            if curr_meta:
                for callee_name, call_args in curr_meta.get("calls", []):
                    if callee_name in analysis.functions:
                        callee_meta = analysis.functions[callee_name]
                        callee_params = callee_meta.get("params", [])
                        callee_tainted: Set[str] = set()

                        for arg_idx, arg_expr in enumerate(call_args):
                            if any(tvar in arg_expr for tvar in curr_tainted):
                                if 0 <= arg_idx < len(callee_params):
                                    callee_tainted.add(callee_params[arg_idx])
                                else:
                                    callee_tainted.add(f"arg_{arg_idx}")

                        if callee_tainted:
                            next_trace = list(extended_trace)
                            next_trace.append(FFICallStep(
                                step_no=len(next_trace) + 1,
                                file_path=target_binding.file_path,
                                line_no=target_binding.line_no,
                                node_type="CALL",
                                symbol_name=f"{curr_fn} -> {callee_name}",
                                code_snippet=f"call {callee_name}(...)",
                            ))
                            next_trace.append(FFICallStep(
                                step_no=len(next_trace) + 1,
                                file_path=target_binding.file_path,
                                line_no=target_binding.line_no,
                                node_type="PARAM",
                                symbol_name=sorted(callee_tainted)[0],
                                code_snippet=f"callee {callee_name} parameter",
                            ))
                            stack.append((callee_name, callee_tainted, next_trace, depth + 1))

        # If only return value is tainted but no direct sink was hit
        if return_is_tainted:
            return FFIResult(
                binding_id=boundary_call.binding_id,
                cwe="TAINT_RETURN",
                severity="INFO",
                cpp_file=target_binding.file_path,
                cpp_line=target_binding.line_no,
                sink_symbol="return",
                sink_code="return <tainted>",
                target_parameter=sorted(initial_tainted)[0],
                cpp_trace=tuple(initial_steps),
                is_reachable=False,
                return_is_tainted=True,
            )

        return None

    def _extract_modules_pass(self, node: Any, analysis: CPPModuleAnalysis) -> None:
        if node.type == "function_definition":
            declarator = node.child_by_field_name("declarator")
            if declarator:
                text = self._node_text(declarator)
                if text.startswith("PYBIND11_MODULE"):
                    for child in declarator.children:
                        if child.type == "parameter_list":
                            for param in child.children:
                                if param.type == "parameter_declaration":
                                    mod_name = self._node_text(param).strip()
                                    if mod_name and mod_name != "m" and mod_name not in analysis.modules:
                                        analysis.modules.append(mod_name)
                                        break

        for child in node.children:
            self._extract_modules_pass(child, analysis)

    def _walk_ast(
        self,
        node: Any,
        file_path: str,
        lines: List[str],
        analysis: CPPModuleAnalysis,
        current_function: Optional[str] = None,
    ) -> None:
        node_type = node.type

        if node_type == "function_definition":
            declarator = node.child_by_field_name("declarator")
            if declarator:
                fn_name = self._node_text(declarator)
                fn_name = fn_name.split("(")[0].strip().lstrip("&* ")
                if fn_name and not fn_name.startswith("PYBIND11_MODULE"):
                    current_function = fn_name
                    params = []
                    for child in declarator.children:
                        if child.type == "parameter_list":
                            for param in child.children:
                                if param.type == "parameter_declaration":
                                    p_decl = param.child_by_field_name("declarator")
                                    if p_decl:
                                        p_name = self._node_text(p_decl).lstrip("&* ").strip()
                                        if p_name:
                                            params.append(p_name)
                                    else:
                                        p_txt = self._node_text(param).split()
                                        if p_txt:
                                            params.append(p_txt[-1].lstrip("&* "))
                    analysis.functions[fn_name] = {
                        "params": params,
                        "assignments": [],
                        "calls": [],
                        "returns": [],
                    }

        if node_type == "assignment_expression" and current_function and current_function in analysis.functions:
            lhs = self._node_text(node.child_by_field_name("left")).strip()
            rhs = self._node_text(node.child_by_field_name("right")).strip()
            if lhs and rhs:
                analysis.functions[current_function]["assignments"].append((lhs, rhs))

        if node_type == "declaration" and current_function and current_function in analysis.functions:
            for child in node.children:
                if child.type == "init_declarator":
                    d_node = child.child_by_field_name("declarator")
                    v_node = child.child_by_field_name("value")
                    if d_node and v_node:
                        lhs = self._node_text(d_node).strip().lstrip("&* ")
                        rhs = self._node_text(v_node).strip()
                        analysis.functions[current_function]["assignments"].append((lhs, rhs))

        if node_type == "return_statement" and current_function and current_function in analysis.functions:
            ret_expr = self._node_text(node).replace("return", "").strip().rstrip(";")
            if ret_expr:
                analysis.functions[current_function]["returns"].append(ret_expr)

        if node_type == "call_expression":
            self._handle_call_expression(node, file_path, lines, analysis, current_function)

        for child in node.children:
            self._walk_ast(child, file_path, lines, analysis, current_function)

    def _handle_call_expression(
        self,
        node: Any,
        file_path: str,
        lines: List[str],
        analysis: CPPModuleAnalysis,
        current_function: Optional[str],
    ) -> None:
        function_node = node.child_by_field_name("function")
        if not function_node:
            return

        call_text = self._node_text(function_node).strip()

        if function_node.type == "field_expression":
            field_name_node = function_node.child_by_field_name("field")
            if field_name_node and self._node_text(field_name_node) in ("def", "def_static", "def_readonly", "def_readwrite"):
                self._extract_pybind_def(node, file_path, analysis)

        # Extract argument expressions for interprocedural tracking
        call_args: List[str] = []
        args_node = node.child_by_field_name("arguments")
        if not args_node:
            for child in node.children:
                if child.type == "argument_list":
                    args_node = child
                    break
        if args_node:
            for child in args_node.children:
                if child.type not in (",", "(", ")"):
                    txt = self._node_text(child).strip()
                    if txt:
                        call_args.append(txt)

        if current_function and current_function in analysis.functions:
            callee_ident = call_text.split("::")[-1].split(".")[-1].strip()
            analysis.functions[current_function]["calls"].append((callee_ident, call_args))

        self._check_native_sink(call_text, node, file_path, lines, analysis, current_function, call_args)

    def _extract_pybind_def(self, call_node: Any, file_path: str, analysis: CPPModuleAnalysis) -> None:
        args_node = call_node.child_by_field_name("arguments")
        if not args_node:
            for child in call_node.children:
                if child.type == "argument_list":
                    args_node = child
                    break
        if not args_node:
            return

        named_args: List[str] = []
        for child in args_node.children:
            if child.type in ("string_literal", "identifier", "pointer_expression", "reference_expression", "qualified_identifier", "lambda_expression"):
                txt = self._node_text(child).strip()
                if txt and txt not in (",", "(", ")"):
                    named_args.append(txt)

        if named_args:
            py_name = named_args[0].strip("\"' ")
            cpp_sym = named_args[1].lstrip("&* ").strip() if len(named_args) > 1 else py_name
            mod_name = analysis.modules[0] if analysis.modules else "unknown_module"
            line_no = call_node.start_point[0] + 1

            binding = Pybind11Binding(
                module_name=mod_name,
                python_name=py_name,
                cpp_symbol=cpp_sym,
                file_path=file_path,
                line_no=line_no,
            )
            analysis.bindings.append(binding)

    def _check_native_sink(
        self,
        call_text: str,
        node: Any,
        file_path: str,
        lines: List[str],
        analysis: CPPModuleAnalysis,
        current_function: Optional[str],
        arg_names: Optional[List[str]] = None,
    ) -> None:
        callee = call_text.strip()
        for sink_name, (cwe, kind, _) in UNSAFE_NATIVE_SINKS.items():
            if callee == sink_name or callee.endswith("::" + sink_name) or callee.endswith("." + sink_name):
                line_no = node.start_point[0] + 1
                snippet = lines[line_no - 1].strip() if 0 <= line_no - 1 < len(lines) else call_text
                
                if arg_names is None:
                    arg_names = []
                    args_node = node.child_by_field_name("arguments")
                    if not args_node:
                        for child in node.children:
                            if child.type == "argument_list":
                                args_node = child
                                break
                    if args_node:
                        for child in args_node.children:
                            if child.type not in (",", "(", ")"):
                                txt = self._node_text(child).strip()
                                if txt:
                                    arg_names.append(txt)

                sink = NativeUnsafeSink(
                    cwe=cwe,
                    sink_kind=kind,
                    callee_name=callee,
                    caller_symbol=current_function,
                    file_path=file_path,
                    line_no=line_no,
                    code_snippet=snippet,
                    argument_names=tuple(arg_names),
                )
                analysis.native_sinks.append(sink)
                break

    def _node_text(self, node: Any) -> str:
        if hasattr(node, "text"):
            if isinstance(node.text, bytes):
                return node.text.decode("utf-8", errors="replace")
            return str(node.text)
        return ""

    def _parse_with_regex(self, file_path: str, code: str, analysis: CPPModuleAnalysis) -> None:
        lines = code.splitlines()

        mod_match = re.search(r"PYBIND11_MODULE\s*\(\s*([a-zA-Z0-9_]+)", code)
        if mod_match:
            mod_name = mod_match.group(1)
            if mod_name not in analysis.modules:
                analysis.modules.append(mod_name)
        mod_name = analysis.modules[0] if analysis.modules else "unknown_module"

        def_pattern = re.compile(r'\.def(?:_static)?\s*\(\s*["\']([a-zA-Z0-9_]+)["\']\s*,\s*&?([a-zA-Z0-9_:]+)')
        for i, line in enumerate(lines, 1):
            for m in def_pattern.finditer(line):
                py_name = m.group(1)
                cpp_sym = m.group(2)
                analysis.bindings.append(Pybind11Binding(
                    module_name=mod_name,
                    python_name=py_name,
                    cpp_symbol=cpp_sym,
                    file_path=file_path,
                    line_no=i,
                ))

            for sink_name, (cwe, kind, _) in UNSAFE_NATIVE_SINKS.items():
                if re.search(rf'{re.escape(sink_name)}\s*\(', line):
                    analysis.native_sinks.append(NativeUnsafeSink(
                        cwe=cwe,
                        sink_kind=kind,
                        callee_name=sink_name,
                        caller_symbol=None,
                        file_path=file_path,
                        line_no=i,
                        code_snippet=line.strip(),
                    ))
