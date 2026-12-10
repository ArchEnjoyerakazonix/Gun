import unittest
from security_auditor.harness.contracts import (
    EvidenceStatus,
    ResourceLimits,
    MarkerSpec,
    TargetSpec,
    SafetyPolicy,
    HarnessRequest,
    HarnessResult
)
from security_auditor.harness.backends import FakeBackend, ContainerBackend
from security_auditor.harness.runner import DynamicExploitHarness

class HarnessContractTests(unittest.TestCase):
    def test_default_policy_rejects_fake_backend(self):
        harness = DynamicExploitHarness(backend=FakeBackend(fake_stdout="OK"))
        req = HarnessRequest(
            target=TargetSpec(target_path="app.py", command_args=["python3", "app.py"]),
            marker=MarkerSpec(nonce="POC_NONCE_123"),
            policy=SafetyPolicy(allow_container_execution=False)
        )
        res = harness.run(req)
        self.assertEqual(res.status, EvidenceStatus.POLICY_REJECTED)
        self.assertFalse(res.confirmed_marker)

    def test_explicit_test_policy_confirms_nonce_marker(self):
        nonce = "NONCE_PAYLOAD_ABC_999"
        backend = FakeBackend(fake_stdout=f"Executing app...\nResult: {nonce}\nDone.")
        harness = DynamicExploitHarness(backend=backend)
        req = HarnessRequest(
            target=TargetSpec(target_path="app.py", command_args=["python3", "app.py"]),
            marker=MarkerSpec(nonce=nonce, expected_output_marker=nonce),
            policy=SafetyPolicy(allow_container_execution=True)
        )
        res = harness.run(req)
        self.assertEqual(res.status, EvidenceStatus.DYNAMICALLY_CONFIRMED)
        self.assertTrue(res.confirmed_marker)

    def test_invalid_request_is_rejected_without_backend_call(self):
        harness = DynamicExploitHarness(backend=FakeBackend(fake_stdout="FAIL"))
        req = HarnessRequest(
            target=TargetSpec(target_path="app.py", command_args=[]), # empty args
            marker=MarkerSpec(nonce="XYZ"),
            policy=SafetyPolicy(allow_container_execution=True)
        )
        res = harness.run(req)
        self.assertEqual(res.status, EvidenceStatus.POLICY_REJECTED)

    def test_missing_marker_is_inconclusive(self):
        backend = FakeBackend(fake_stdout="Standard output with no marker")
        harness = DynamicExploitHarness(backend=backend)
        req = HarnessRequest(
            target=TargetSpec(target_path="app.py", command_args=["python3", "app.py"]),
            marker=MarkerSpec(nonce="NOT_FOUND_NONCE"),
            policy=SafetyPolicy(allow_container_execution=True)
        )
        res = harness.run(req)
        self.assertEqual(res.status, EvidenceStatus.INCONCLUSIVE)
        self.assertFalse(res.confirmed_marker)

    def test_optional_capabilities_are_denied(self):
        harness = DynamicExploitHarness(backend=FakeBackend())
        req = HarnessRequest(
            target=TargetSpec(target_path="app.py", command_args=["python3", "app.py"], read_only_mount=False),
            marker=MarkerSpec(nonce="NONCE"),
            policy=SafetyPolicy(allow_filesystem_write=False)
        )
        res = harness.run(req)
        self.assertEqual(res.status, EvidenceStatus.POLICY_REJECTED)

    def test_resource_limits_bound_artifact_excerpt(self):
        long_output = "A" * 50000
        backend = FakeBackend(fake_stdout=long_output)
        harness = DynamicExploitHarness(backend=backend)
        req = HarnessRequest(
            target=TargetSpec(target_path="app.py", command_args=["python3", "app.py"]),
            marker=MarkerSpec(nonce="NONE"),
            limits=ResourceLimits(max_output_bytes=500),
            policy=SafetyPolicy(allow_container_execution=True)
        )
        res = harness.run(req)
        self.assertLessEqual(len(res.stdout_excerpt), 500)

    def test_timeout_is_inconclusive(self):
        backend = FakeBackend(fake_delay_s=0.01)
        harness = DynamicExploitHarness(backend=backend)
        req = HarnessRequest(
            target=TargetSpec(target_path="app.py", command_args=["python3", "app.py"]),
            marker=MarkerSpec(nonce="NONCE"),
            limits=ResourceLimits(timeout_seconds=60), # exceeds max 30s
            policy=SafetyPolicy(max_timeout_allowed=30)
        )
        res = harness.run(req)
        self.assertEqual(res.status, EvidenceStatus.POLICY_REJECTED)

if __name__ == "__main__":
    unittest.main()
