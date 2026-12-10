"""
Unit tests for GUN v2.0 Multi-Provider LLM Clients and Prompt Generation.
"""

import unittest
import json
from unittest.mock import patch, MagicMock
from security_auditor.analysis.llm_triager import (
    AnthropicClient,
    GeminiClient,
    OpenAICompatibleClient,
    LLMTriagerEngine,
    TaintSliceBuilder,
    TriageStatus,
    build_triage_prompt,
)


class MockSinkNode:
    symbol_name = "torch.load"
    file_path = "model.py"
    line_no = 30
    code_snippet = "torch.load(path)"


class MockSourceNode:
    kind = "http_parameter"
    file_path = "views.py"
    line_no = 12
    code_snippet = "path = request.GET['path']"


class TestLLMClientIntegration(unittest.TestCase):

    def setUp(self):
        self.slice = TaintSliceBuilder.build_slice(
            finding_id="F-101",
            cwe="CWE-502",
            sink_node=MockSinkNode(),
            source_node=MockSourceNode(),
            path_steps=[{"file": "views.py", "line": "12", "code": "path = request.GET['path']"}],
            ast_code_window="def load_model(path):\n    torch.load(path)",
        )

    def test_prompt_generation(self):
        sys_p, usr_p = build_triage_prompt(self.slice)
        self.assertIn("gun.taint_slice.v1", sys_p)
        self.assertIn("CONFIRMED_ISSUE", sys_p)
        self.assertIn("F-101", usr_p)
        self.assertIn("torch.load", usr_p)

    def test_anthropic_client_mock_response(self):
        client = AnthropicClient(api_key="mock_key", model="claude-3-7-sonnet-20250219")
        mock_resp_body = {
            "content": [{
                "type": "text",
                "text": '{"status": "CONFIRMED_ISSUE", "confidence": 0.99, "rationale_codes": ["UNVALIDATED_PATH_TORCH_LOAD"], "evidence_refs": ["model.py:30"]}'
            }]
        }

        with patch("urllib.request.urlopen") as mock_urlopen:
            mock_cm = MagicMock()
            mock_cm.__enter__.return_value.read.return_value = json.dumps(mock_resp_body).encode("utf-8")
            mock_urlopen.return_value = mock_cm
            res = client.generate_decision("sys", "usr")
            self.assertIsNotNone(res)
            self.assertIn("CONFIRMED_ISSUE", res)

            engine = LLMTriagerEngine(client=client)
            decision = engine.triage_finding(self.slice)
            self.assertEqual(decision.status, TriageStatus.CONFIRMED_ISSUE)
            self.assertEqual(decision.confidence, 0.99)
            self.assertIn("UNVALIDATED_PATH_TORCH_LOAD", decision.rationale_codes)

    def test_fail_closed_on_network_or_api_error(self):
        client = AnthropicClient(api_key="mock_key")
        with patch("urllib.request.urlopen", side_effect=Exception("Network Timeout")):
            engine = LLMTriagerEngine(client=client)
            decision = engine.triage_finding(self.slice)
            self.assertEqual(decision.status, TriageStatus.INCONCLUSIVE)
            self.assertIn("LLM_INFERENCE_UNAVAILABLE", decision.rationale_codes)


if __name__ == "__main__":
    unittest.main()
