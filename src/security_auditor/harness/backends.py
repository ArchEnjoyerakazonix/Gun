from abc import ABC, abstractmethod
import os
import shutil
import subprocess
import time
from typing import Dict, List, Optional, Tuple
from .contracts import (
    EvidenceStatus,
    HarnessRequest,
    HarnessResult,
    Artifact,
)

class SandboxBackend(ABC):
    @abstractmethod
    def execute(self, request: HarnessRequest) -> HarnessResult:
        pass

class FakeBackend(SandboxBackend):
    def __init__(self, fake_stdout: str = "", fake_stderr: str = "", fake_exit_code: int = 0, fake_delay_s: float = 0.0):
        self.fake_stdout = fake_stdout
        self.fake_stderr = fake_stderr
        self.fake_exit_code = fake_exit_code
        self.fake_delay_s = fake_delay_s

    def execute(self, request: HarnessRequest) -> HarnessResult:
        if self.fake_delay_s > 0:
            time.sleep(self.fake_delay_s)
        
        has_marker = False
        if request.marker.expected_output_marker and request.marker.expected_output_marker in self.fake_stdout:
            has_marker = True
        elif request.marker.nonce and request.marker.nonce in self.fake_stdout:
            has_marker = True

        status = EvidenceStatus.DYNAMICALLY_CONFIRMED if has_marker else EvidenceStatus.INCONCLUSIVE
        return HarnessResult(
            status=status,
            stdout_excerpt=self.fake_stdout[:request.limits.max_output_bytes],
            stderr_excerpt=self.fake_stderr[:request.limits.max_output_bytes],
            exit_code=self.fake_exit_code,
            execution_time_ms=self.fake_delay_s * 1000.0,
            confirmed_marker=has_marker,
            reason="FakeBackend execution simulated",
            artifacts=[Artifact(name="raw_stdout.log", content=self.fake_stdout)]
        )

class ContainerBackend(SandboxBackend):
    """
    Rootless containerized executor supporting Podman and Docker for safe PoC execution.
    Enforces read-only volumes, memory limits, CPU quotas, no-network, and strict timeouts.
    """
    def __init__(self, runtime_bin: Optional[str] = None):
        if runtime_bin:
            self.runtime_bin = runtime_bin
        else:
            self.runtime_bin = shutil.which("podman") or shutil.which("docker")

    def execute(self, request: HarnessRequest) -> HarnessResult:
        if not self.runtime_bin:
            return HarnessResult(
                status=EvidenceStatus.EXECUTION_ERROR,
                stdout_excerpt="",
                stderr_excerpt="Neither podman nor docker runtime found on system",
                exit_code=-1,
                execution_time_ms=0.0,
                confirmed_marker=False,
                reason="Container runtime missing"
            )

        target = request.target
        limits = request.limits
        policy = request.policy

        # Build secure container execution command line
        cmd = [
            self.runtime_bin, "run",
            "--rm",
            "--interactive",
            f"--memory={limits.max_memory_mb}m",
            "--cpus=1.0",
            "--pids-limit=64",
            "--security-opt=no-new-privileges",
        ]

        if not policy.allow_network:
            cmd.append("--network=none")

        # Mount target directory read-only
        abs_target_path = os.path.abspath(target.target_path)
        if os.path.isdir(abs_target_path):
            mount_mode = "ro" if target.read_only_mount else "rw"
            cmd.extend(["-v", f"{abs_target_path}:/app:{mount_mode}"])
            workdir = "/app"
        else:
            parent_dir = os.path.dirname(abs_target_path)
            mount_mode = "ro" if target.read_only_mount else "rw"
            cmd.extend(["-v", f"{parent_dir}:/app:{mount_mode}"])
            workdir = "/app"

        cmd.extend(["-w", workdir])

        for k, v in target.environment.items():
            cmd.extend(["-e", f"{k}={v}"])

        cmd.append(target.container_image)
        cmd.extend(target.command_args)

        start_time = time.perf_counter()
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=limits.timeout_seconds,
                check=False
            )
            duration_ms = (time.perf_counter() - start_time) * 1000.0

            stdout_excerpt = proc.stdout[:limits.max_output_bytes]
            stderr_excerpt = proc.stderr[:limits.max_output_bytes]

            has_marker = False
            if request.marker.expected_output_marker and request.marker.expected_output_marker in proc.stdout:
                has_marker = True
            elif request.marker.nonce and request.marker.nonce in proc.stdout:
                has_marker = True

            if request.marker.exit_code is not None and proc.returncode == request.marker.exit_code:
                has_marker = True

            status = EvidenceStatus.DYNAMICALLY_CONFIRMED if has_marker else EvidenceStatus.INCONCLUSIVE

            return HarnessResult(
                status=status,
                stdout_excerpt=stdout_excerpt,
                stderr_excerpt=stderr_excerpt,
                exit_code=proc.returncode,
                execution_time_ms=duration_ms,
                confirmed_marker=has_marker,
                reason=f"Container execution completed with exit code {proc.returncode}",
                artifacts=[
                    Artifact(name="stdout.log", content=stdout_excerpt),
                    Artifact(name="stderr.log", content=stderr_excerpt)
                ]
            )

        except subprocess.TimeoutExpired as e:
            duration_ms = (time.perf_counter() - start_time) * 1000.0
            return HarnessResult(
                status=EvidenceStatus.INCONCLUSIVE,
                stdout_excerpt=(e.stdout or "")[:limits.max_output_bytes] if isinstance(e.stdout, str) else "",
                stderr_excerpt=f"Execution timed out after {limits.timeout_seconds}s",
                exit_code=-1,
                execution_time_ms=duration_ms,
                confirmed_marker=False,
                reason=f"Container timed out after {limits.timeout_seconds} seconds"
            )
        except Exception as e:
            duration_ms = (time.perf_counter() - start_time) * 1000.0
            return HarnessResult(
                status=EvidenceStatus.EXECUTION_ERROR,
                stdout_excerpt="",
                stderr_excerpt=str(e),
                exit_code=-1,
                execution_time_ms=duration_ms,
                confirmed_marker=False,
                reason=f"Container execution error: {e}"
            )
