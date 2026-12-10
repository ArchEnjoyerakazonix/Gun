"""T6.0 analysis layer: cross-module call graph, points-to, and taint.

Public surface:

    from security_auditor.analysis import CrossModuleTaintEngine

    engine = CrossModuleTaintEngine()
    findings = engine.analyze_repository("/path/to/repo")
    findings = engine.analyze_sources({"app.py": src, "helpers.py": src2})
    findings = engine.analyze_source_code(src)          # T5.0 drop-in
"""

from .engine import CrossModuleTaintEngine, Frame
from .frameworks import FrameworkSummaryRegistry, SinkEffect
from .incremental import IncrementalAnalyzer, IncrementalResult
from .supplychain import (Advisory, AdvisoryStore, Dependency,
                          SupplyChainAnalyzer, SupplyChainFinding,
                          SupplyChainResult, parse_dependencies)
from .policy import Policy, SinkSpec
from .types import LightweightTypeInferencer
from .symbols import (CallGraph, ClassInfo, FunctionInfo, ModuleInfo,
                      RepositoryIndex)
from .values import TaintFact, TaintMark, UrlShape, Value
from .v2 import (HardenedASTTestClassifier, HardenedCompactTaintDAGNode,
                 HardenedParameterSensitivityValidator, IterativeTarjanSCCSolver)

__all__ = [
    "CrossModuleTaintEngine",
    "Frame",
    "FrameworkSummaryRegistry",
    "SinkEffect",
    "IncrementalAnalyzer",
    "IncrementalResult",
    "SupplyChainAnalyzer",
    "SupplyChainFinding",
    "SupplyChainResult",
    "Advisory",
    "AdvisoryStore",
    "Dependency",
    "parse_dependencies",
    "LightweightTypeInferencer",
    "Policy",
    "SinkSpec",
    "RepositoryIndex",
    "ModuleInfo",
    "FunctionInfo",
    "ClassInfo",
    "CallGraph",
    "Value",
    "TaintFact",
    "TaintMark",
    "UrlShape",
    "IterativeTarjanSCCSolver",
    "HardenedParameterSensitivityValidator",
    "HardenedASTTestClassifier",
    "HardenedCompactTaintDAGNode",
]
