"""Defensive ML/AI model-pack verification.

These tests exercise the declarative packs through the real AST taint engine;
dependencies are intentionally not imported.
"""

from __future__ import annotations

import unittest

from security_auditor.analysis.engine import CrossModuleTaintEngine
from security_auditor.analysis.models_loader import get_default_registry


def cwes(source: str):
    return [finding.cwe for finding in CrossModuleTaintEngine().analyze_source_code(source)]


class TestModelDeserialization(unittest.TestCase):
    def test_unsafe_ml_loaders(self):
        source = """
import numpy
import torch
from flask import request

def load_model():
    path = request.args.get('path')
    torch.load(path)
    numpy.load(path, allow_pickle=True)
"""
        self.assertEqual(cwes(source), ["CWE-502", "CWE-502"])

    def test_safe_loader_flags_are_not_reported(self):
        source = """
import numpy
import torch

def load_model(path):
    torch.load(path, weights_only=True)
    numpy.load(path, allow_pickle=False)
"""
        self.assertEqual(cwes(source), [])

    def test_huggingface_remote_code(self):
        source = """
from flask import request
from transformers import AutoModel

def load():
    name = request.args.get('model')
    AutoModel.from_pretrained(name, trust_remote_code=True)
"""
        self.assertEqual(cwes(source), ["CWE-502"])

    def test_huggingface_safe_remote_code(self):
        source = """
from transformers import AutoModel

def load(name):
    AutoModel.from_pretrained(name, trust_remote_code=False)
"""
        self.assertEqual(cwes(source), [])


class TestLLMPipelines(unittest.TestCase):
    def test_untrusted_prompt_and_tool_input(self):
        source = """
from flask import request
from langchain.chains import LLMChain

def answer(chain: LLMChain):
    prompt = request.args.get('prompt')
    chain.invoke(prompt)
"""
        self.assertEqual(cwes(source), ["CWE-1427"])

    def test_constant_prompt_is_safe(self):
        source = """
from langchain.chains import LLMChain

def answer(chain):
    chain.invoke('fixed prompt')
"""
        self.assertEqual(cwes(source), [])


class TestVectorFilters(unittest.TestCase):
    def test_untrusted_filter_keyword(self):
        source = """
from flask import request
from chromadb import Collection

def search(collection: Collection):
    expr = request.args.get('filter')
    collection.query(query_texts=['fixed'], where=expr)
"""
        self.assertEqual(cwes(source), ["CWE-89"])

    def test_constant_filter_is_safe(self):
        source = """
from chromadb import Collection

def search(collection):
    collection.query(query_texts=['fixed'], where={'tenant': 'public'})
"""
        self.assertEqual(cwes(source), [])


class TestCompositeHeapPropagation(unittest.TestCase):
    def test_dict_update_preserves_tainted_field(self):
        source = """
import os
from flask import request

def run():
    target = {'safe': 'constant'}
    update = {'cmd': request.args.get('cmd')}
    target.update(update)
    os.system(target['cmd'])
"""
        self.assertEqual(cwes(source), ["CWE-78"])

    def test_list_extend_preserves_tainted_element(self):
        source = """
import os
from flask import request

def run():
    target = []
    values = [request.args.get('cmd')]
    target.extend(values)
    os.system(target[0])
"""
        self.assertEqual(cwes(source), ["CWE-78"])


class TestPackRegistration(unittest.TestCase):
    def test_all_defensive_packs_load(self):
        registry = get_default_registry()
        for name in ("ml_deserialization", "llm_pipeline", "vector_query"):
            self.assertIn(name, registry.packs)

    def test_safe_configuration_metadata_is_compiled(self):
        registry = get_default_registry()
        torch_sinks = registry.sinks_by_fqn["torch.load"]
        self.assertTrue(any(s.safe_keyword_values.get("weights_only") == ("True",)
                            for s in torch_sinks))


if __name__ == "__main__":
    unittest.main()
