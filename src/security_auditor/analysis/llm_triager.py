"""
Neuro-Symbolic LLM Triager for GUN v2.0 (Interface Contract, Slice Builder & Real API Clients).
Operates strictly as a post-scan verifier on deterministic Taint DAG Slices.
"""

from __future__ import annotations

import os
import json
import hashlib
import time
import urllib.request
import urllib.error
from abc import ABC, abstractmethod
from enum import Enum
from dataclasses import dataclass, asdict
from typing import Any, Dict, List, Optional, Mapping, Sequence, Tuple


class TriageStatus(str, Enum):
    CONFIRMED_ISSUE = "CONFIRMED_ISSUE"
    FALSE_POSITIVE_ENVIRONMENT = "FALSE_POSITIVE_ENVIRONMENT"
    INCONCLUSIVE = "INCONCLUSIVE"
    MODEL_ERROR = "MODEL_ERROR"


@dataclass(frozen=True)
class TaintSlice:
    schema_version: str
    finding_id: str
    language: str
    cwe: str
    sink: Dict[str, Any]
    source: Dict[str, Any]
    path: List[Dict[str, str]]
    ast_context: List[Dict[str, Any]]
    call_chain: List[str]
    facts: Dict[str, Any]
    environment: Dict[str, Any]

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(asdict(self), indent=indent)

    def slice_hash(self) -> str:
        raw = json.dumps(asdict(self), sort_keys=True)
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class TriageDecision:
    status: TriageStatus
    confidence: float
    rationale_codes: Sequence[str]
    evidence_refs: Sequence[str]
    regression_test: Optional[str]
    model_id: str
    prompt_hash: str
    schema_version: str = "gun.triage_decision.v1"


class TaintSliceBuilder:
    """Builds a minimal, closed-world JSON slice from an engine finding."""

    @staticmethod
    def build_slice(
        finding_id: str,
        cwe: str,
        sink_node: Any,
        source_node: Optional[Any],
        path_steps: List[Dict[str, str]],
        ast_code_window: str,
        call_chain: Optional[List[str]] = None,
        is_safe_default: bool = False,
        env_entrypoint: str = "unknown",
    ) -> TaintSlice:
        sink_data = {
            "fqn": getattr(sink_node, "symbol_name", str(sink_node)),
            "file": getattr(sink_node, "file_path", "unknown"),
            "line": getattr(sink_node, "line_no", 0),
            "code": getattr(sink_node, "code_snippet", "").strip(),
        }

        source_data = {
            "kind": getattr(source_node, "kind", "unspecified") if source_node else "implicit_parameter",
            "file": getattr(source_node, "file_path", "unknown") if source_node else "unknown",
            "line": getattr(source_node, "line_no", 0) if source_node else 0,
            "code": getattr(source_node, "code_snippet", "").strip() if source_node else "",
        }

        ast_context = [{
            "file": sink_data["file"],
            "line": sink_data["line"],
            "code": ast_code_window.strip(),
        }]

        return TaintSlice(
            schema_version="gun.taint_slice.v1",
            finding_id=finding_id,
            language="python",
            cwe=cwe,
            sink=sink_data,
            source=source_data,
            path=path_steps,
            ast_context=ast_context,
            call_chain=call_chain or [],
            facts={
                "tainted": True,
                "safe_default": is_safe_default,
                "path_conditions": [],
            },
            environment={
                "entrypoint": env_entrypoint,
                "network_reachability": "UNKNOWN",
            }
        )


TRIAGE_SYSTEM_PROMPT = """You are an adversarial AppSec/AI-Security Expert for the GUN v2.0 static taint engine.
You are given a minimal, closed-world JSON Taint DAG Slice (`gun.taint_slice.v1`) capturing a potential vulnerability.

Your task is to triage the finding into one of three statuses:
1. "CONFIRMED_ISSUE": The taint path is logically reachable, user/network controllable data reaches an unsafe sink without proper validation/sanitization, and poses a real security vulnerability.
2. "FALSE_POSITIVE_ENVIRONMENT": The code is only reachable in a completely safe local CLI context, isolated test suite, dev harness, or has an unconditional constant/hardcoded guard that nullifies untrusted control.
3. "INCONCLUSIVE": Insufficient context to prove or disprove reachability / exploitability.

CRITICAL RULES:
- Output MUST be valid JSON conforming strictly to the schema below.
- Do NOT output markdown code fences, preambles, or explanations outside the JSON object.
- Provide concrete rationale codes (e.g., ["UNTRUSTED_DESERIALIZATION_SINK", "NO_SAFE_WEIGHTS_GUARD", "REACHABLE_VIA_HTTP_CONTROLLER"]).

JSON RESPONSE SCHEMA:
{
  "status": "CONFIRMED_ISSUE" | "FALSE_POSITIVE_ENVIRONMENT" | "INCONCLUSIVE",
  "confidence": 0.0 to 1.0,
  "rationale_codes": ["STRING", ...],
  "evidence_refs": ["STRING", ...],
  "regression_test": "Optional Python test / PoC snippet or null"
}
"""


def build_triage_prompt(taint_slice: TaintSlice) -> Tuple[str, str]:
    """Generates (system_prompt, user_prompt) for the LLM triager."""
    user_prompt = (
        "Analyze the following GUN Taint DAG Slice and provide a structured triage decision:\n\n"
        f"{taint_slice.to_json(indent=2)}"
    )
    return TRIAGE_SYSTEM_PROMPT, user_prompt


class BaseLLMClient(ABC):
    """Abstract Base Class for LLM Triage Providers."""

    @abstractmethod
    def generate_decision(self, system_prompt: str, user_prompt: str) -> Optional[str]:
        """Returns raw JSON string returned by LLM, or None on failure."""
        pass


class AnthropicClient(BaseLLMClient):
    """Anthropic Messages API Client (Direct HTTP / No heavy SDK dependency)."""

    def __init__(
        self,
        api_key: Optional[str] = None,
        model: str = "claude-3-7-sonnet-20250219",
        timeout_seconds: float = 30.0,
    ):
        self.api_key = api_key or os.environ.get("ANTHROPIC_API_KEY", "")
        self.model = model
        self.timeout_seconds = timeout_seconds
        self.last_usage: Dict[str, int] = {}
        self.last_error: Optional[str] = None

    def generate_decision(self, system_prompt: str, user_prompt: str) -> Optional[str]:
        if not self.api_key:
            self.last_error = "missing_api_key"
            return None

        url = "https://api.anthropic.com/v1/messages"
        headers = {
            "Content-Type": "application/json",
            "x-api-key": self.api_key,
            "anthropic-version": "2023-06-01",
        }
        payload = {
            "model": self.model,
            "max_tokens": 1024,
            "system": system_prompt,
            "messages": [{"role": "user", "content": user_prompt}],
            "temperature": 0.0,
        }

        try:
            req = urllib.request.Request(url, data=json.dumps(payload).encode("utf-8"), headers=headers)
            with urllib.request.urlopen(req, timeout=self.timeout_seconds) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                self.last_error = None
                usage = data.get("usage", {})
                self.last_usage = {
                    "input_tokens": int(usage.get("input_tokens", 0)),
                    "output_tokens": int(usage.get("output_tokens", 0)),
                }
                blocks = data.get("content", [])
                text_parts = [b.get("text", "") for b in blocks if b.get("type") == "text"]
                content = "".join(text_parts).strip()
                # Strip markdown code blocks if model wrapped it
                if content.startswith("```"):
                    lines = content.splitlines()
                    if lines[0].startswith("```"):
                        lines = lines[1:]
                    if lines and lines[-1].startswith("```"):
                        lines = lines[:-1]
                    content = "\n".join(lines).strip()
                return content
        except urllib.error.HTTPError as exc:
            self.last_error = f"http_{exc.code}"
            try:
                exc.close()
            except Exception:
                pass
            return None
        except Exception:
            self.last_error = "request_error"
            return None


class GeminiClient(BaseLLMClient):
    """Google Gemini API Client."""

    def __init__(
        self,
        api_key: Optional[str] = None,
        model: str = "gemini-2.5-flash",
        timeout_seconds: float = 30.0,
    ):
        self.api_key = api_key or os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY", "")
        self.model = model
        self.timeout_seconds = timeout_seconds
        self.last_usage: Dict[str, int] = {}
        self.last_error: Optional[str] = None

    def generate_decision(self, system_prompt: str, user_prompt: str) -> Optional[str]:
        if not self.api_key:
            self.last_error = "missing_api_key"
            return None

        url = f"https://generativelanguage.googleapis.com/v1beta/models/{self.model}:generateContent?key={self.api_key}"
        headers = {"Content-Type": "application/json"}
        payload = {
            "systemInstruction": {"parts": [{"text": system_prompt}]},
            "contents": [{"parts": [{"text": user_prompt}]}],
            "generationConfig": {
                "temperature": 0.0,
                "responseMimeType": "application/json",
            },
        }

        try:
            req = urllib.request.Request(url, data=json.dumps(payload).encode("utf-8"), headers=headers)
            with urllib.request.urlopen(req, timeout=self.timeout_seconds) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                self.last_error = None
                usage = data.get("usageMetadata", {})
                self.last_usage = {
                    "input_tokens": int(usage.get("promptTokenCount", 0)),
                    "output_tokens": int(usage.get("candidatesTokenCount", 0)),
                }
                candidates = data.get("candidates", [])
                if not candidates:
                    return None
                parts = candidates[0].get("content", {}).get("parts", [])
                if not parts:
                    return None
                content = parts[0].get("text", "").strip()
                return content
        except urllib.error.HTTPError as exc:
            self.last_error = f"http_{exc.code}"
            try:
                exc.close()
            except Exception:
                pass
            return None
        except Exception:
            self.last_error = "request_error"
            return None


class OpenAICompatibleClient(BaseLLMClient):
    """OpenAI-compatible REST client (supports OpenAI, vLLM, Ollama, OpenCode)."""

    def __init__(
        self,
        api_key: Optional[str] = None,
        base_url: str = "https://api.openai.com/v1",
        model: str = "gpt-4o-mini",
        timeout_seconds: float = 30.0,
    ):
        self.api_key = api_key or os.environ.get("OPENAI_API_KEY") or os.environ.get("OPENCODE_API_KEY", "")
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.timeout_seconds = timeout_seconds
        self.last_usage: Dict[str, int] = {}
        self.last_error: Optional[str] = None

    def generate_decision(self, system_prompt: str, user_prompt: str) -> Optional[str]:
        url = f"{self.base_url}/chat/completions"
        headers = {
            "Content-Type": "application/json",
        }
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"

        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "temperature": 0.0,
            "response_format": {"type": "json_object"},
        }

        try:
            req = urllib.request.Request(url, data=json.dumps(payload).encode("utf-8"), headers=headers)
            with urllib.request.urlopen(req, timeout=self.timeout_seconds) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                self.last_error = None
                usage = data.get("usage", {})
                self.last_usage = {
                    "input_tokens": int(usage.get("prompt_tokens", 0)),
                    "output_tokens": int(usage.get("completion_tokens", 0)),
                }
                choices = data.get("choices", [])
                if not choices:
                    return None
                content = choices[0].get("message", {}).get("content", "").strip()
                return content
        except urllib.error.HTTPError as exc:
            self.last_error = f"http_{exc.code}"
            try:
                exc.close()
            except Exception:
                pass
            return None
        except Exception:
            self.last_error = "request_error"
            return None


def create_default_client() -> Optional[BaseLLMClient]:
    """Auto-detects and instantiates the first available LLM client from environment."""
    if os.environ.get("ANTHROPIC_API_KEY"):
        return AnthropicClient()
    if os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY"):
        return GeminiClient()
    if os.environ.get("OPENAI_API_KEY") or os.environ.get("OPENCODE_API_KEY"):
        return OpenAICompatibleClient()
    return None


class LLMTriagerEngine:
    """
    Evaluates a TaintSlice using a configured LLM Client with strict fail-closed semantics.
    """

    def __init__(
        self,
        model_id: Optional[str] = None,
        client: Optional[BaseLLMClient] = None,
    ):
        self.client = client or create_default_client()
        if model_id:
            self.model_id = model_id
        elif isinstance(self.client, AnthropicClient):
            self.model_id = self.client.model
        elif isinstance(self.client, GeminiClient):
            self.model_id = self.client.model
        elif isinstance(self.client, OpenAICompatibleClient):
            self.model_id = self.client.model
        else:
            self.model_id = "deterministic-fallback"

        self._cache: Dict[str, TriageDecision] = {}

    def triage_finding(
        self,
        taint_slice: TaintSlice,
        model_response_json: Optional[str] = None,
    ) -> TriageDecision:
        s_hash = taint_slice.slice_hash()
        if s_hash in self._cache:
            return self._cache[s_hash]

        # If direct model JSON is not supplied, call the active client if available
        if model_response_json is None and self.client is not None:
            sys_p, usr_p = build_triage_prompt(taint_slice)
            model_response_json = self.client.generate_decision(sys_p, usr_p)

        # If no model response is available (no client or network failure), fail closed: INCONCLUSIVE with 0.0 confidence
        if not model_response_json:
            decision = TriageDecision(
                status=TriageStatus.INCONCLUSIVE,
                confidence=0.0,
                rationale_codes=["NO_ACTIVE_LLM_CLIENT" if self.client is None else "LLM_INFERENCE_UNAVAILABLE"],
                evidence_refs=[],
                regression_test=None,
                model_id=self.model_id,
                prompt_hash=s_hash,
            )
            self._cache[s_hash] = decision
            return decision

        # Validate the structured JSON output
        try:
            parsed = json.loads(model_response_json)
            raw_status = parsed.get("status", "INCONCLUSIVE")
            status = TriageStatus(raw_status) if raw_status in TriageStatus.__members__ else TriageStatus.INCONCLUSIVE
            confidence = float(parsed.get("confidence", 0.0))
            rationale = tuple(str(r) for r in parsed.get("rationale_codes", []))
            evidence = tuple(str(e) for e in parsed.get("evidence_refs", []))
            reg_test = parsed.get("regression_test")

            # Validate that FALSE_POSITIVE_ENVIRONMENT provides evidence
            if status == TriageStatus.FALSE_POSITIVE_ENVIRONMENT and not evidence:
                # Demote to INCONCLUSIVE if claims FP without any evidence refs
                status = TriageStatus.INCONCLUSIVE
                rationale = rationale + ("UNSUPPORTED_FP_NO_EVIDENCE_REFS",)
                confidence = 0.0

            decision = TriageDecision(
                status=status,
                confidence=max(0.0, min(1.0, confidence)),
                rationale_codes=rationale,
                evidence_refs=evidence,
                regression_test=reg_test,
                model_id=self.model_id,
                prompt_hash=s_hash,
            )
        except Exception as exc:
            decision = TriageDecision(
                status=TriageStatus.MODEL_ERROR,
                confidence=0.0,
                rationale_codes=[f"PARSER_ERROR: {type(exc).__name__}"],
                evidence_refs=[],
                regression_test=None,
                model_id=self.model_id,
                prompt_hash=s_hash,
            )

        self._cache[s_hash] = decision
        return decision
