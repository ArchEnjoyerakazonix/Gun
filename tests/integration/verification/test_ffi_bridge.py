import unittest
from security_auditor.analysis.ffi_bridge import FFIBoundaryCall, FFIResult, FFICallStep
from security_auditor.analysis.cpp_frontend import CPPTreeSitterParser
from security_auditor.analysis.values import TaintMark

CPP_FIXTURE = """
#include <pybind11/pybind11.h>
#include <cstdlib>
#include <cstring>
#include <string>

namespace py = pybind11;

void helper_sink(const std::string& final_cmd) {
    char buf[256];
    std::string executed = final_cmd;
    system(executed.c_str());
}

void intermediate_exec(const std::string& mid_cmd) {
    std::string enriched = "/bin/" + mid_cmd;
    helper_sink(enriched);
}

void run_cmd_interproc(const std::string& user_cmd) {
    intermediate_exec(user_cmd);
}

void run_cmd_direct(const std::string& user_cmd) {
    std::string first = user_cmd;
    std::string second = first;
    std::string full_cmd = "/bin/" + second;
    system(full_cmd.c_str());
}

void load_weights(const std::string& weight_path) {
    torch::jit::load(weight_path);
}

void safe_command(const std::string& ignored) {
    system("ls -la /tmp");
}

void helper_func(const std::string& clean_arg) {
    int x = 42;
}

std::string echo_back(const std::string& input) {
    std::string res = "PREFIX:" + input;
    return res;
}

void multi_dispatch(const std::string& safe_param, const std::string& dangerous_param) {
    std::string cmd = dangerous_param;
    system(cmd.c_str());
}

void entry_safe(const std::string& user_input) {
    multi_dispatch(user_input, "safe_literal");
}

void entry_vuln(const std::string& user_input) {
    multi_dispatch("safe_literal", user_input);
}

void dual_caller(const std::string& user_input) {
    multi_dispatch(user_input, "safe_literal");
    multi_dispatch("safe_literal", user_input);
}

PYBIND11_MODULE(my_native_ext, m) {
    m.def("run_cmd_interproc", &run_cmd_interproc);
    m.def("run_cmd_direct", &run_cmd_direct);
    m.def("load_model", &load_weights);
    m.def("run_safe", &safe_command);
    m.def("helper", &helper_func);
    m.def("echo_back", &echo_back);
    m.def("entry_safe", &entry_safe);
    m.def("entry_vuln", &entry_vuln);
    m.def("dual_caller", &dual_caller);
}
"""

class TestFFIBridge(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.parser = CPPTreeSitterParser()
        cls.analysis = cls.parser.parse_file("ext.cpp", code=CPP_FIXTURE)

    def test_positive_interprocedural_chain(self):
        call = FFIBoundaryCall(
            binding_id="FFI-001",
            module_name="my_native_ext",
            function_name="run_cmd_interproc",
            python_file="app/views.py",
            python_line=42,
            tainted_param_indices=(0,),
            taint_marks=(TaintMark(kind="request.args", file="app/views.py", line=40),),
        )
        result = self.parser.verify_ffi_reachability(call, self.analysis)
        self.assertIsNotNone(result)
        self.assertTrue(result.is_reachable)
        self.assertEqual(result.cwe, "CWE-78")
        self.assertEqual(result.sink_symbol, "system")
        self.assertEqual(result.severity, "CRITICAL")
        
        types = [step.node_type for step in result.cpp_trace]
        self.assertIn("FFI_BINDING", types)
        self.assertIn("PARAM", types)
        self.assertIn("CALL", types)
        self.assertIn("NATIVE_SINK", types)

    def test_positive_transitive_alias_chain(self):
        call = FFIBoundaryCall(
            binding_id="FFI-002",
            module_name="my_native_ext",
            function_name="run_cmd_direct",
            python_file="app/views.py",
            python_line=50,
            tainted_param_indices=(0,),
        )
        result = self.parser.verify_ffi_reachability(call, self.analysis)
        self.assertIsNotNone(result)
        self.assertTrue(result.is_reachable)
        self.assertEqual(result.cwe, "CWE-78")
        types = [step.node_type for step in result.cpp_trace]
        self.assertIn("ASSIGNMENT_STEP", types)

    def test_positive_torch_deserialization(self):
        call = FFIBoundaryCall(
            binding_id="FFI-003",
            module_name="my_native_ext",
            function_name="load_model",
            python_file="app/model.py",
            python_line=15,
            tainted_param_indices=(0,),
        )
        result = self.parser.verify_ffi_reachability(call, self.analysis)
        self.assertIsNotNone(result)
        self.assertTrue(result.is_reachable)
        self.assertEqual(result.cwe, "CWE-502")
        self.assertEqual(result.sink_symbol, "torch::jit::load")

    def test_positive_return_taint_flow(self):
        call = FFIBoundaryCall(
            binding_id="FFI-004",
            module_name="my_native_ext",
            function_name="echo_back",
            python_file="app/views.py",
            python_line=60,
            tainted_param_indices=(0,),
        )
        result = self.parser.verify_ffi_reachability(call, self.analysis)
        self.assertIsNotNone(result)
        self.assertTrue(result.return_is_tainted)

    def test_single_traversal_multi_context_reuse(self):
        """
        Proves that a SINGLE verify_ffi_reachability traversal visits the same function
        (multi_dispatch) twice with different argument sets without dropping the second call.
        """
        call = FFIBoundaryCall(
            binding_id="FFI-DUAL-CTX",
            module_name="my_native_ext",
            function_name="dual_caller",
            python_file="app/views.py",
            python_line=100,
            tainted_param_indices=(0,),
        )
        res = self.parser.verify_ffi_reachability(call, self.analysis)
        self.assertIsNotNone(res, "Single traversal must reach sink via second context")
        self.assertTrue(res.is_reachable)
        self.assertEqual(res.sink_symbol, "system")

    def test_context_sensitive_cpp_propagation(self):
        """
        Verifies that when a single C++ function (multi_dispatch) is reached with different
        tainted argument positions, context-sensitive DFS distinguishes between safe and vulnerable contexts.
        """
        # Context 1: user_input passed to safe_param (not reached to sink)
        call_safe = FFIBoundaryCall(
            binding_id="FFI-CTX-SAFE",
            module_name="my_native_ext",
            function_name="entry_safe",
            python_file="app/views.py",
            python_line=75,
            tainted_param_indices=(0,),
        )
        res_safe = self.parser.verify_ffi_reachability(call_safe, self.analysis)
        self.assertIsNone(res_safe, "Safe context must not trigger finding")

        # Context 2: user_input passed to dangerous_param (reaches sink)
        call_vuln = FFIBoundaryCall(
            binding_id="FFI-CTX-VULN",
            module_name="my_native_ext",
            function_name="entry_vuln",
            python_file="app/views.py",
            python_line=85,
            tainted_param_indices=(0,),
        )
        res_vuln = self.parser.verify_ffi_reachability(call_vuln, self.analysis)
        self.assertIsNotNone(res_vuln, "Vulnerable context must be detected")
        self.assertTrue(res_vuln.is_reachable)
        self.assertEqual(res_vuln.sink_symbol, "system")

    def test_negative_constant_argument(self):
        call = FFIBoundaryCall(
            binding_id="FFI-005",
            module_name="my_native_ext",
            function_name="run_safe",
            python_file="app/views.py",
            python_line=70,
            tainted_param_indices=(0,),
        )
        result = self.parser.verify_ffi_reachability(call, self.analysis)
        self.assertIsNone(result)

    def test_negative_sanitized_argument(self):
        call = FFIBoundaryCall(
            binding_id="FFI-006",
            module_name="my_native_ext",
            function_name="run_cmd_interproc",
            python_file="app/views.py",
            python_line=80,
            tainted_param_indices=(0,),
            sanitized_cwes=frozenset(["CWE-78"]),
        )
        result = self.parser.verify_ffi_reachability(call, self.analysis)
        self.assertIsNone(result)

    def test_negative_unrelated_function(self):
        call = FFIBoundaryCall(
            binding_id="FFI-007",
            module_name="my_native_ext",
            function_name="helper",
            python_file="app/views.py",
            python_line=90,
            tainted_param_indices=(0,),
        )
        result = self.parser.verify_ffi_reachability(call, self.analysis)
        self.assertIsNone(result)

if __name__ == "__main__":
    unittest.main()
