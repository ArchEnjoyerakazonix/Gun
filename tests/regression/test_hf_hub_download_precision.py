"""Precision: ``hf_hub_download`` is not a ``trust_remote_code`` sink.

The CWE-502 ``remote_code_execution`` rule fires on an ML loader unless it
passes ``trust_remote_code=False``. ``huggingface_hub.hf_hub_download`` was
listed alongside the ``from_pretrained`` family, but it has no
``trust_remote_code`` parameter at all -- so the "unless" could never be
satisfied and *every* call matched, including a plain JSON index fetch.

Found on the real-world CVE corpus: vLLM ``weight_utils.py`` downloading a
safetensors *index* file was reported as unsafe deserialization. Downloading a
file is not deserialising it; the genuine supply-chain concern for a download
is an unpinned revision, which the separate CWE-829 rule still covers.
"""
import os
import sys

import pytest


from security_auditor.analysis import CrossModuleTaintEngine


def cwes(src: str):
    engine = CrossModuleTaintEngine()
    return {f.cwe for f in engine.analyze_source_code(src, file_path="t.py")}


# ------------------------------------------------------------ precision (clean)

def test_hf_hub_download_is_not_deserialization():
    # The vLLM shape: a pinned download of an index file, no deserialisation.
    src = (
        "from huggingface_hub import hf_hub_download\n"
        "def f(repo, name):\n"
        "    return hf_hub_download(repo_id=repo, filename=name, revision='abc123')\n"
    )
    assert "CWE-502" not in cwes(src)


def test_hf_hub_download_without_revision_is_not_deserialization():
    src = (
        "from huggingface_hub import hf_hub_download\n"
        "def f(repo, name):\n"
        "    return hf_hub_download(repo_id=repo, filename=name)\n"
    )
    assert "CWE-502" not in cwes(src)


def test_from_pretrained_trust_remote_code_false_is_clean():
    src = (
        "from transformers import AutoModel\n"
        "def f(repo):\n"
        "    return AutoModel.from_pretrained(repo, trust_remote_code=False,\n"
        "                                     revision='abc123')\n"
    )
    assert "CWE-502" not in cwes(src)


# --------------------------------------------------------------- recall (kept)

def test_trust_remote_code_true_still_flags():
    src = (
        "from transformers import AutoModel\n"
        "def f(repo):\n"
        "    return AutoModel.from_pretrained(repo, trust_remote_code=True)\n"
    )
    assert "CWE-502" in cwes(src)


def test_hf_hub_download_unpinned_still_flagged_as_supply_chain():
    # Removing it from the CWE-502 rule must not drop the coverage that is
    # actually correct for a download: an unpinned remote revision (CWE-829).
    src = (
        "from huggingface_hub import hf_hub_download\n"
        "def f():\n"
        "    return hf_hub_download('org/model', 'weights.bin')\n"
    )
    assert "CWE-829" in cwes(src)


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
