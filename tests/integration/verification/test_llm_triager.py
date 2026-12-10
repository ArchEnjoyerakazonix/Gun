import unittest
from security_auditor.analysis.llm_triager import (
    TaintSliceBuilder,
    LLMTriagerEngine,
    TriageStatus,
)


class DummyNode:
    def __init__(self, symbol, file_path, line_no, code):
        self.symbol_name = symbol
        self.file_path = file_path
        self.line_no = line_no
        self.code_snippet = code


class TestLLMTriager(unittest.TestCase):

    def test_slice_builder_produces_valid_hash_and_schema(self):
        sink = DummyNode("torch.load", "checkpoint.py", 136, "torch.load(path, weights_only=False)")
        source = DummyNode("request.args", "api.py", 41, "path = request.args['path']")
        path = [
            {"location": "api.py:41", "symbol": "request.args", "kind": "SOURCE"},
            {"location": "checkpoint.py:136", "symbol": "torch.load", "kind": "SINK"}
        ]
        slice_obj = TaintSliceBuilder.build_slice(
            finding_id="TAINT-001",
            cwe="CWE-502",
            sink_node=sink,
            source_node=source,
            path_steps=path,
            ast_code_window="def load_ckpt(path):\n    return torch.load(path, weights_only=False)",
            env_entrypoint="web_flask"
        )
        self.assertEqual(slice_obj.schema_version, "gun.taint_slice.v1")
        self.assertEqual(slice_obj.cwe, "CWE-502")
        self.assertEqual(len(slice_obj.slice_hash()), 64)

    def test_triager_fail_closed_without_client(self):
        sink = DummyNode("open", "log.py", 10, "open(path)")
        slice_obj = TaintSliceBuilder.build_slice("TAINT-002", "CWE-22", sink, None, [], "open(path)")
        triager = LLMTriagerEngine()
        decision = triager.triage_finding(slice_obj)
        self.assertEqual(decision.status, TriageStatus.INCONCLUSIVE)

    def test_triager_parses_valid_model_decision(self):
        sink = DummyNode("open", "log.py", 10, "open(path)")
        slice_obj = TaintSliceBuilder.build_slice("TAINT-003", "CWE-22", sink, None, [], "open(path)")
        triager = LLMTriagerEngine()
        
        mock_response = """
        {
            "status": "FALSE_POSITIVE_ENVIRONMENT",
            "confidence": 0.95,
            "rationale_codes": ["LOCAL_OFFLINE_CLI_TOOL"],
            "evidence_refs": ["log.py:10"],
            "regression_test": null
        }
        """
        decision = triager.triage_finding(slice_obj, model_response_json=mock_response)
        self.assertEqual(decision.status, TriageStatus.FALSE_POSITIVE_ENVIRONMENT)
        self.assertAlmostEqual(decision.confidence, 0.95)
        self.assertIn("LOCAL_OFFLINE_CLI_TOOL", decision.rationale_codes)


if __name__ == "__main__":
    unittest.main()
