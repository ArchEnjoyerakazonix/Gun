import ast
import unittest
from security_auditor.analysis.v2 import (
    IterativeTarjanSCCSolver,
    HardenedParameterSensitivityValidator,
    HardenedASTTestClassifier,
    HardenedCompactTaintDAGNode,
    PathStep
)


class TestGUNv2Integration(unittest.TestCase):

    def test_call_graph_handles_deep_chain_without_recursion(self):
        graph = {f"node_{i}": {f"node_{i+1}"} for i in range(3000)}
        graph["node_3000"] = {"node_2999"}
        solver = IterativeTarjanSCCSolver(graph)
        self.assertGreater(len(solver.sccs), 1000)
        self.assertIn("node_3000", solver.node_to_scc)

    def test_repository_index_skips_ast_classified_tests(self):
        test_source = "import unittest\nclass DemoTest(unittest.TestCase):\n    def test_one(self):\n        assert 1 == 1\n"
        classifier = HardenedASTTestClassifier()
        self.assertTrue(classifier.is_test(ast.parse(test_source)))

    def test_production_validation_with_assert_is_not_dropped(self):
        prod_source = "import unittest\ndef validate(x):\n    assert x > 0\n    return x\n"
        classifier = HardenedASTTestClassifier()
        self.assertFalse(classifier.is_test(ast.parse(prod_source)))

    def test_safe_ml_defaults_are_suppressed_in_engine(self):
        call_node = ast.parse("torch.load('weights.pt', weights_only=True)").body[0].value
        self.assertFalse(
            HardenedParameterSensitivityValidator.is_sink_actually_dangerous(call_node, "torch.load")
        )

    def test_unsafe_torch_default_is_retained_in_engine(self):
        call_node = ast.parse("torch.load('weights.pt')").body[0].value
        self.assertTrue(
            HardenedParameterSensitivityValidator.is_sink_actually_dangerous(call_node, "torch.load")
        )

    def test_star_args_and_literal_kwargs_unfolding(self):
        # 1. np.load(path, *args) -> Fail-closed (Dangerous because *args could contain allow_pickle=True)
        call_star_args = ast.parse("np.load('weights.npy', *args)").body[0].value
        self.assertTrue(
            HardenedParameterSensitivityValidator.is_sink_actually_dangerous(call_star_args, "numpy.load"),
            "np.load with *args must be considered unsafe!"
        )

        # 2. torch.load(path, **{'weights_only': True}) -> Literal kwargs unfolding -> SAFE
        call_literal_kwargs = ast.parse("torch.load('weights.pt', **{'weights_only': True})").body[0].value
        self.assertFalse(
            HardenedParameterSensitivityValidator.is_sink_actually_dangerous(call_literal_kwargs, "torch.load"),
            "torch.load with literal **{'weights_only': True} must be considered safe!"
        )

    def test_full_sha256_dag_hash(self):
        s1 = PathStep("app.py:10", "input", "SOURCE")
        node1 = HardenedCompactTaintDAGNode.create(s1)
        self.assertEqual(len(node1.node_hash), 64)  # Full 256-bit hex hash

    def test_sensitivity_result_enum_differentiation(self):
        from security_auditor.analysis.v2 import SensitivityResult
        # Explicit safe
        call_safe = ast.parse("torch.load('weights.pt', weights_only=True)").body[0].value
        res_safe = HardenedParameterSensitivityValidator.check_sensitivity(call_safe, "torch.load")
        self.assertEqual(res_safe, SensitivityResult.SAFE)

        # Explicit dangerous
        call_danger = ast.parse("torch.load('weights.pt', weights_only=False)").body[0].value
        res_danger = HardenedParameterSensitivityValidator.check_sensitivity(call_danger, "torch.load")
        self.assertEqual(res_danger, SensitivityResult.DANGEROUS)

        # Unknown configuration (*args)
        call_unknown = ast.parse("torch.load('weights.pt', *args)").body[0].value
        res_unknown = HardenedParameterSensitivityValidator.check_sensitivity(call_unknown, "torch.load")
        self.assertEqual(res_unknown, SensitivityResult.UNKNOWN_CONFIGURATION)

    def test_tarjan_scc_large_scale_stress_10k_nodes(self):
        import time
        # Build 10,000 nodes with cyclic SCC clusters
        n = 10000
        graph = {}
        for i in range(n - 1):
            # Cluster in groups of 5 in cycles
            if i % 5 == 4:
                graph[f"v_{i}"] = {f"v_{i-4}", f"v_{i+1}"}
            else:
                graph[f"v_{i}"] = {f"v_{i+1}"}
        graph[f"v_{n-1}"] = {f"v_{n-5}"}

        t_start = time.time()
        solver = IterativeTarjanSCCSolver(graph)
        t_elapsed = time.time() - t_start

        # Verify performance and correctness
        self.assertLess(t_elapsed, 2.0, "10k nodes Tarjan SCC should complete in <2.0s")
        self.assertEqual(len(solver.node_to_scc), n)
        self.assertEqual(len(solver.sccs), n // 5)


if __name__ == "__main__":
    unittest.main()
