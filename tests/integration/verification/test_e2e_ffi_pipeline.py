import os
import tempfile
import unittest
from security_auditor.analysis.engine import CrossModuleTaintEngine
from security_auditor.analysis.cpp_frontend import CPPTreeSitterParser
from security_auditor.analysis.ffi_bridge import FFIBoundaryCall, FFIResult


CPP_FIXTURE = """
#include <pybind11/pybind11.h>
#include <cstdlib>
#include <string>
namespace py = pybind11;

void execute_helper(const std::string& cmd) {
    system(cmd.c_str());
}

void native_entry(const std::string& raw_arg) {
    std::string sanitized_path = "/bin/" + raw_arg;
    execute_helper(sanitized_path);
}

void two_param_fn(const std::string& clean, const std::string& raw) {
    system(raw.c_str());
}

PYBIND11_MODULE(my_native_ext, m) {
    m.def("run_cmd", &native_entry);
    m.def("two_param", &two_param_fn);
}
"""


def _make_targets(cpp_code=CPP_FIXTURE):
    parser = CPPTreeSitterParser()
    analysis = parser.parse_file("ext.cpp", code=cpp_code)
    targets = [
        (b.module_name, b.python_name, analysis, parser)
        for b in analysis.bindings
    ]
    return parser, analysis, targets


class TestEndToEndFFIPipeline(unittest.TestCase):

    def test_full_cross_language_taint_reachability(self):
        """Direct `module.fn(tainted)` call — the basic case."""
        py_code = """
import my_native_ext

def handler(user_input):
    my_native_ext.run_cmd(user_input)
"""
        parser, analysis, targets = _make_targets()
        engine = CrossModuleTaintEngine(
            assume_params_tainted=True, ffi_targets=targets)
        engine.analyze_sources({"app.py": py_code})

        self.assertGreaterEqual(len(engine.ffi_verified_calls), 1)
        bc, res = engine.ffi_verified_calls[0]
        self.assertTrue(res.is_reachable)
        self.assertEqual(res.cwe, "CWE-78")
        self.assertEqual(res.sink_symbol, "system")
        trace_types = [s.node_type for s in res.cpp_trace]
        self.assertIn("FFI_BINDING", trace_types)
        self.assertIn("NATIVE_SINK", trace_types)

    def test_engine_records_actual_second_tainted_argument(self):
        """Only the second positional arg is tainted."""
        py_code = """
import my_native_ext

def handler(clean_value, user_input):
    my_native_ext.two_param("fixed", user_input)
"""
        parser, analysis, targets = _make_targets()
        engine = CrossModuleTaintEngine(
            assume_params_tainted=True, ffi_targets=targets)
        engine.analyze_sources({"app.py": py_code})

        self.assertEqual(len(engine.ffi_boundary_calls), 1)
        boundary = engine.ffi_boundary_calls[0]
        self.assertEqual(boundary.tainted_param_indices, (1,))
        self.assertEqual(boundary.python_file, "app.py")
        self.assertEqual(boundary.python_line, 5)
        self.assertEqual(boundary.taint_marks[0].kind, "param:user_input")
        self.assertEqual(len(engine.ffi_verified_calls), 1)
        self.assertTrue(engine.ffi_verified_calls[0][1].is_reachable)

    def test_from_import_alias(self):
        """``from my_native_ext import run_cmd`` — bare function name."""
        py_code = """
from my_native_ext import run_cmd

def handler(user_input):
    run_cmd(user_input)
"""
        _, _, targets = _make_targets()
        engine = CrossModuleTaintEngine(
            assume_params_tainted=True, ffi_targets=targets)
        engine.analyze_sources({"app.py": py_code})

        self.assertGreaterEqual(len(engine.ffi_boundary_calls), 1,
            "from-import bare name must match FFI target")
        self.assertTrue(engine.ffi_verified_calls[0][1].is_reachable)

    def test_import_as_alias(self):
        """``import my_native_ext as ext; ext.run_cmd(tainted)``."""
        py_code = """
import my_native_ext as ext

def handler(user_input):
    ext.run_cmd(user_input)
"""
        _, _, targets = _make_targets()
        engine = CrossModuleTaintEngine(
            assume_params_tainted=True, ffi_targets=targets)
        engine.analyze_sources({"app.py": py_code})

        self.assertGreaterEqual(len(engine.ffi_boundary_calls), 1,
            "import-as alias must match FFI target")
        self.assertTrue(engine.ffi_verified_calls[0][1].is_reachable)

    def test_keyword_argument_tainted(self):
        """Keyword argument ``raw=tainted`` must be detected."""
        py_code = """
import my_native_ext

def handler(user_input):
    my_native_ext.two_param("safe", raw=user_input)
"""
        _, _, targets = _make_targets()
        engine = CrossModuleTaintEngine(
            assume_params_tainted=True, ffi_targets=targets)
        engine.analyze_sources({"app.py": py_code})

        self.assertGreaterEqual(len(engine.ffi_boundary_calls), 1,
            "keyword argument must be tracked in FFI call")
        bc = engine.ffi_boundary_calls[0]
        self.assertIn(1, bc.tainted_param_indices,
            "keyword arg 'raw' should map to index 1")

    def test_return_taint_reaches_python_sink(self):
        py_code = """
import my_native_ext
import os

def handler(user_input):
    result = my_native_ext.echo_back(user_input)
    os.system(result)
"""
        cpp_code = """
#include <pybind11/pybind11.h>
#include <string>
namespace py = pybind11;
std::string echo(const std::string& raw) { return raw; }
PYBIND11_MODULE(my_native_ext, m) { m.def("echo_back", &echo); }
"""
        parser, analysis, _ = _make_targets(cpp_code)
        targets = [(b.module_name, b.python_name, analysis, parser)
                   for b in analysis.bindings]
        engine = CrossModuleTaintEngine(
            assume_params_tainted=True, ffi_targets=targets)
        findings = engine.analyze_sources({"app.py": py_code})
        self.assertTrue(any(f.cwe == "CWE-78" for f in findings))

    def test_tainted_kwargs_are_conservative(self):
        py_code = """
import my_native_ext

def handler(payload):
    my_native_ext.two_param(**payload)
"""
        _, _, targets = _make_targets()
        engine = CrossModuleTaintEngine(
            assume_params_tainted=True, ffi_targets=targets)
        engine.analyze_sources({"app.py": py_code})
        self.assertEqual(engine.ffi_boundary_calls[0].tainted_param_indices, (0, 1))

    def test_negative_no_taint(self):
        """All arguments are constant — no FFI finding expected."""
        py_code = """
import my_native_ext

def handler():
    my_native_ext.run_cmd("fixed_value")
"""
        _, _, targets = _make_targets()
        engine = CrossModuleTaintEngine(
            assume_params_tainted=True, ffi_targets=targets)
        engine.analyze_sources({"app.py": py_code})

        self.assertEqual(len(engine.ffi_boundary_calls), 0)


if __name__ == "__main__":
    unittest.main()
