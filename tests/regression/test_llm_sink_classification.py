"""Classification: an LLM call with untrusted text is an observation.

``rules/models/llm_pipeline.yaml`` used to tag every untrusted value reaching
an LLM prompt or tool call as **CWE-94 HIGH** -- code injection. Reaching
``chat.completions.create`` executes no code, and the fact of the call proves
neither that a data/instruction boundary was crossed nor what the model is
allowed to do with the answer.

Three things are kept apart here:

* **classification** -- CWE-94 is reserved for untrusted code reaching real
  execution; this pack no longer claims it;
* **evidence** -- the engine has no model that establishes a data/instruction
  boundary violation, so the message role and the presence of tools are not
  used to escalate. That limitation is recorded, not simulated;
* **scope** -- the observation stays in the normal output and is dropped from
  bounty output, which suppresses unproven observations rather than the whole
  prompt-injection class.
"""
import os
import sys

import pytest


from security_auditor.analysis import CrossModuleTaintEngine


def findings(src: str):
    engine = CrossModuleTaintEngine(assume_params_tainted=True)
    return engine.analyze_source_code(src, file_path="t.py")


USER_CONTENT = (
    "from openai import OpenAI\n"
    "def gen(diff_context):\n"
    "    return OpenAI().chat.completions.create(model='gpt-4o', prompt=diff_context)\n"
)

SYSTEM_ROLE = (
    "from openai import OpenAI\n"
    "def gen(untrusted):\n"
    "    return OpenAI().chat.completions.create(model='gpt-4o',\n"
    "        messages=[{'role': 'system', 'content': untrusted}])\n"
)


# ------------------------------------------------------------- classification

def test_llm_call_is_not_code_execution():
    assert {f.cwe for f in findings(USER_CONTENT)} == {"CWE-1427"}


def test_llm_call_is_not_high_severity():
    # Severity follows possible damage, and none is established by the call.
    assert {f.severity for f in findings(USER_CONTENT)} == {"LOW"}


def test_system_role_is_not_treated_as_proof():
    # Untrusted text in an instruction position is evidence, not a verdict:
    # a user-controlled system prompt can be the application working as
    # intended, and indirect injection arrives without ever touching
    # role="system". Both shapes therefore land in the same place.
    user = [(f.cwe, f.severity) for f in findings(USER_CONTENT)]
    system = [(f.cwe, f.severity) for f in findings(SYSTEM_ROLE)]
    assert user == system == [("CWE-1427", "LOW")]


# -------------------------------------------------------------- bounty scope

def _bounty_kept(fs):
    """The scan.py --bounty-mode predicate, applied to findings."""
    return [
        f for f in fs
        if not str(getattr(getattr(f, "source_node", None), "symbol_name",
                           "")).endswith("_hygiene")
        and str(getattr(f, "severity", "")).upper() != "LOW"
    ]


def test_observation_is_present_in_normal_output():
    assert findings(USER_CONTENT)


def test_observation_is_dropped_from_bounty_output():
    assert _bounty_kept(findings(USER_CONTENT)) == []


def test_bounty_filter_drops_the_unproven_status_not_the_class():
    # The filter keys on the observation tier, not on CWE-1427: a finding of
    # the same class that arrives with a real severity is kept. This asserts
    # how a confirmed status would be *handled* -- it is not a claim that the
    # engine can establish that status today. It cannot, and does not try.
    class _Confirmed:
        cwe = "CWE-1427"
        severity = "MEDIUM"
        source_node = None
    kept = _bounty_kept([_Confirmed()])
    assert len(kept) == 1


def test_real_code_execution_is_still_cwe_94():
    src = "import sys\ndef main():\n    exec(sys.argv[1])\n"
    assert {f.cwe for f in findings(src)} == {"CWE-94"}
