"""
Unit tests for GUN v2.0 C++ Tree-Sitter Frontend and FFI Extraction.
"""

import unittest
from security_auditor.analysis.cpp_frontend import CPPTreeSitterParser, Pybind11Binding, NativeUnsafeSink


class TestCPPTreeSitterFrontend(unittest.TestCase):

    def setUp(self):
        self.parser = CPPTreeSitterParser()

    def test_pybind11_module_and_defs(self):
        cpp_code = """
        #include <pybind11/pybind11.h>
        namespace py = pybind11;

        int compute_hash(const std::string& input) {
            return 42;
        }

        PYBIND11_MODULE(crypto_ops, m) {
            m.doc() = "Native crypto operations";
            m.def("compute_hash", &compute_hash, "Computes hash");
            m.def_static("fast_add", &compute_hash);
        }
        """
        analysis = self.parser.parse_file("crypto.cpp", code=cpp_code)
        self.assertIn("crypto_ops", analysis.modules)
        self.assertGreaterEqual(len(analysis.bindings), 2)
        py_names = [b.python_name for b in analysis.bindings]
        self.assertIn("compute_hash", py_names)
        self.assertIn("fast_add", py_names)

    def test_unsafe_native_sinks(self):
        cpp_code = """
        #include <cstdlib>
        #include <cstring>
        #include <torch/script.h>

        void run_pipeline(const char* cmd, const char* user_str, const std::string& model_path) {
            system(cmd);
            char buf[64];
            strcpy(buf, user_str);
            auto module = torch::jit::load(model_path);
        }
        """
        analysis = self.parser.parse_file("pipeline.cpp", code=cpp_code)
        callees = [s.callee_name for s in analysis.native_sinks]
        self.assertIn("system", callees)
        self.assertIn("strcpy", callees)
        self.assertIn("torch::jit::load", callees)

        for sink in analysis.native_sinks:
            if sink.callee_name == "system":
                self.assertEqual(sink.cwe, "CWE-78")
                self.assertEqual(sink.caller_symbol, "run_pipeline")
            elif sink.callee_name == "strcpy":
                self.assertEqual(sink.cwe, "CWE-120")
            elif sink.callee_name == "torch::jit::load":
                self.assertEqual(sink.cwe, "CWE-502")

    def test_empty_and_malformed_code(self):
        empty_analysis = self.parser.parse_file("empty.cpp", code="")
        self.assertEqual(len(empty_analysis.modules), 0)
        self.assertEqual(len(empty_analysis.bindings), 0)
        self.assertEqual(len(empty_analysis.native_sinks), 0)

        malformed = "void broken( { system(;;;"
        malformed_analysis = self.parser.parse_file("broken.cpp", code=malformed)
        self.assertIsInstance(malformed_analysis.bindings, list)


if __name__ == "__main__":
    unittest.main()
