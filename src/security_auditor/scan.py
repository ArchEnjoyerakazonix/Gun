#!/usr/bin/env python3
"""GUN Python security analyzer command line interface."""

import argparse
import json
import os
import sys
import time
from multiprocessing import Pool
from pathlib import Path

from security_auditor.analysis.cpp_frontend import CPPTreeSitterParser
from security_auditor.analysis.ffi_bridge import FFIBoundaryCall, FFIResult
from security_auditor.analysis.engine import CrossModuleTaintEngine
from security_auditor.analysis.incremental import IncrementalAnalyzer
from security_auditor.analysis.reporting import finding_record, load_baseline, new_findings, to_sarif, triage_score
from security_auditor.analysis.supplychain import SupplyChainAnalyzer
from security_auditor.analysis.v2 import HardenedASTTestClassifier
from security_auditor.analysis.llm_triager import LLMTriagerEngine, TaintSliceBuilder, TriageStatus
from security_auditor.analysis.sarif_exporter import SARIFExporter
from security_auditor.taint.ir import TaintFinding, TaintNode, TaintNodeType
from security_auditor.remediation.transforms import AstSurgeryPatcher
from security_auditor.remediation.pipeline import PatchVerificationPipeline, PASS, SKIP
from security_auditor.knowledge.threat_intel import lookup_threat_intel, lookup_exploitdb_incidents


def _scan_file_worker(path):
    """Process-pool entry point for bounded, deterministic source loading."""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            source = handle.read()
        try:
            import ast
            if HardenedASTTestClassifier().is_test(ast.parse(source, filename=path)):
                return path, "", "ast_test_classifier"
        except (SyntaxError, RecursionError):
            pass
        return path, source, ""
    except OSError as exc:
        return path, "", f"{type(exc).__name__}: {exc}"


def _index_cpp(target_path):
    parser = CPPTreeSitterParser()
    analyses = []
    extensions = (".cpp", ".cc", ".cxx", ".cu", ".h", ".hpp")
    paths = []
    if os.path.isdir(target_path):
        for dirpath, dirnames, filenames in os.walk(target_path):
            dirnames[:] = [d for d in dirnames if d not in {
                ".git", "__pycache__", ".venv", "venv", "node_modules",
                ".tox", ".sec-audit"}]
            paths.extend(os.path.join(dirpath, name) for name in filenames
                         if name.endswith(extensions))
    elif target_path.endswith(extensions):
        paths.append(target_path)
    for path in sorted(paths):
        try:
            analyses.append(parser.parse_file(path))
        except Exception:
            pass
    targets = [
        (binding.module_name, binding.python_name, analysis, parser)
        for analysis in analyses for binding in analysis.bindings
    ]
    return parser, analyses, targets


def main():
    # Windows redirected streams may otherwise use a legacy code page which
    # cannot encode the help text or status messages.
    if sys.platform == "win32":
        for stream in (sys.stdout, sys.stderr):
            if hasattr(stream, "reconfigure"):
                stream.reconfigure(encoding="utf-8", errors="backslashreplace")
    parser = argparse.ArgumentParser(
        prog="gun",
        description="GUN — Python security analysis and patch proposals",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Примеры использования:
  sec-audit                     # Сканировать текущую папку (.) с инкрементальным кэшем
  sec-audit /path/to/project    # Сканировать указанную директорию
  sec-audit -f                  # Сканировать и сгенерировать проверенные E1-E5 патчи
  sec-audit -f -a               # Найти уязвимости и автоматически применить патчи на диск
  sec-audit --sarif -o res.sarif # Экспорт отчета в SARIF 2.1 (для GitHub Code Scanning)
  sec-audit --baseline base.json # Вывести только новые уязвимости относительно бейзлайна
  sec-audit script.py --fix     # Просканировать и пропатчить один файл
        """
    )
    from . import __version__
    parser.add_argument("--version", action="version", version=f"GUN {__version__}")
    parser.add_argument(
        "target",
        nargs="?",
        default=".",
        help="Путь к репозиторию или .py файлу (по умолчанию: текущая директория .)"
    )
    parser.add_argument(
        "-f", "--fix",
        action="store_true",
        help="Автоматически сгенерировать и верифицировать AST-патчи (E1-E5)"
    )
    parser.add_argument(
        "-a", "--apply",
        action="store_true",
        help="Применить одобренные патчи прямо в исходные файлы на диске"
    )
    parser.add_argument(
        "-q", "--quiet",
        action="store_true",
        help="Показывать только обнаруженные уязвимости без баннера"
    )
    parser.add_argument(
        "--no-intel",
        action="store_true",
        help="Скрыть блок Threat Intelligence / CVE Reference"
    )
    parser.add_argument(
        "--sarif",
        action="store_true",
        help="Вывести отчет в формате OASIS SARIF 2.1.0 (GUN v2.0)"
    )
    parser.add_argument(
        "--triage-llm",
        action="store_true",
        help="Включить AI-триаж находок через активный LLM API (Anthropic/Gemini/OpenAI)"
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Вывести отчет в формате JSON"
    )
    parser.add_argument(
        "-o", "--output",
        help="Сохранить вывод (текст, JSON или SARIF) в указанный файл"
    )
    parser.add_argument(
        "--baseline",
        help="Файл бейзлайна (JSON/SARIF) — выводить только новые уязвимости"
    )
    parser.add_argument(
        "--bounty-mode",
        action="store_true",
        help="Bug-bounty режим: подавить low-signal hygiene-находки "
             "(напр. nonliteral_deserialization по доверенным локальным файлам)"
    )
    parser.add_argument(
        "--no-cache",
        action="store_true",
        help="Отключить инкрементальный SQLite-кэш"
    )
    parser.add_argument(
        "--cache",
        help="Путь к файлу инкрементального кэша SQLite"
    )
    parser.add_argument(
        "--stats",
        action="store_true",
        help="Показать расширенную статистику солвера и кэша"
    )
    parser.add_argument(
        "--no-sca",
        action="store_true",
        help="Отключить supply-chain reachability анализ зависимостей (CVE/KEV/GHSA)"
    )
    parser.add_argument(
        "--models-dir",
        help="Путь к директории с кастомными декларативными моделями (YAML/JSON)",
        default=None,
    )
    parser.add_argument(
        "--generate-poc",
        metavar="DIR",
        help="Сгенерировать воспроизводимые Proof-of-Concept (.py) скрипты в указанную директорию",
        default=None,
    )
    parser.add_argument("--max-files", type=int, default=20000,
                        help="Maximum Python files to analyze in a repository")
    parser.add_argument("--max-file-bytes", type=int, default=8 << 20,
                        help="Skip Python files larger than this many bytes")
    parser.add_argument("-j", "--workers", type=int, default=1,
                        help="Parallel file workers for repository scans")

    parser.add_argument("--finding-tier", choices=("strict", "conditional", "audit", "all"),
                        default="strict", help="Evidence tier to report (default: strict)")
    parser.add_argument("--assume-params-tainted", action="store_true",
                        help="Model unbound library inputs as conditional, not remote sources")
    parser.add_argument("--json-report", action="store_true",
                        help="Versioned JSON envelope with findings and analysis completeness")
    args = parser.parse_args()
    if args.json_report:
        args.json = True
    if args.bounty_mode and args.finding_tier != "strict":
        parser.error("--bounty-mode requires --finding-tier strict")
    if args.max_files < 1 or args.max_file_bytes < 1:
        parser.error("file budgets must be positive")
    if args.workers < 1:
        parser.error("--workers must be at least 1")
    target_path = os.path.abspath(args.target)

    if not os.path.exists(target_path):
        print(f"❌ Ошибка: путь '{target_path}' не существует!", file=sys.stderr)
        sys.exit(1)

    is_structured = args.sarif or args.json

    if not args.quiet and not is_structured:
        print("=" * 95)
        print(f"🛡️   SECURITY AUDITOR T6.0 (NEXT HORIZON ENTERPRISE SAST & THREAT INTELLIGENCE)")
        print(f"📁  Цель: {target_path}")
        print("=" * 95)

    t0 = time.time()
    stats = {}
    # Native C++/CUDA indexing is additive; if the Tree-sitter bridge fails, keep
    # the Python scan running rather than aborting the whole invocation.
    try:
        cpp_parser, cpp_analyses, ffi_targets = _index_cpp(target_path)
    except Exception as exc:
        cpp_parser, cpp_analyses, ffi_targets = None, [], []
        if not args.quiet and not is_structured:
            print(f"⚠️  Нативный C++/FFI индекс пропущен ({type(exc).__name__})")

    input_issues = {}
    if os.path.isdir(target_path):
        if args.workers > 1 and args.no_cache:
            paths = []
            for dirpath, dirnames, filenames in os.walk(target_path):
                dirnames[:] = sorted(d for d in dirnames if d not in {".git", "__pycache__", ".venv", "venv", "node_modules", ".tox", ".sec-audit"})
                for name in sorted(filenames):
                    path = os.path.join(dirpath, name)
                    if not name.endswith(".py"):
                        continue
                    try:
                        if len(paths) >= args.max_files:
                            input_issues[path] = "skipped: max_files reached"
                        elif os.path.getsize(path) > args.max_file_bytes:
                            input_issues[path] = "skipped: max_file_bytes exceeded"
                        else:
                            paths.append(path)
                    except OSError as exc:
                        input_issues[path] = str(exc)
            with Pool(processes=args.workers) as pool:
                loaded = pool.map(_scan_file_worker, sorted(paths))
            sources = {path: code for path, code, error in loaded if not error}
            input_issues.update({path: error for path, _, error in loaded
                                 if error and error != "ast_test_classifier"})
            active_engine = CrossModuleTaintEngine(
                assume_params_tainted=args.assume_params_tainted, models_dir=args.models_dir,
                ffi_targets=ffi_targets)
            findings = active_engine.analyze_sources(sources, root=target_path)
            findings.sort(key=lambda f: (f.sink_node.file_path, f.sink_node.line_no, f.cwe))
            stats = {"workers": args.workers, "total_files": len(paths),
                     "parallel": True, "cache_status": "disabled"}
        else:
            analyzer = IncrementalAnalyzer(assume_params_tainted=args.assume_params_tainted, cache_path=args.cache,
                                           models_dir=args.models_dir,
                                           max_files=args.max_files,
                                           max_file_bytes=args.max_file_bytes,
                                           ffi_targets=ffi_targets)
            result = analyzer.analyze_repository(
                target_path, use_cache=not args.no_cache and not ffi_targets)
            findings, stats = result.findings, result.stats
            active_engine = analyzer.last_engine
    else:
        if any(target_path.endswith(ext) for ext in (".cpp", ".cc", ".cxx", ".cu", ".h", ".hpp")):
            findings = []
            stats = {"language": "cpp", "files": 1}
            active_engine = None
        else:
            engine = CrossModuleTaintEngine(
                assume_params_tainted=args.assume_params_tainted, models_dir=args.models_dir,
                ffi_targets=ffi_targets)
            findings = engine.analyze_file(target_path)
            stats = engine.stats()
            active_engine = engine

    # Native C++/CUDA security scanning and Cross-Language FFI Dispatching.
    # Each finding is materialized defensively: one malformed native sink or FFI
    # result is skipped without dropping the rest or the Python findings.
    native_findings = []
    for cpp_res in cpp_analyses:
        for n_sink in cpp_res.native_sinks:
            try:
                src_node = TaintNode("c_src", TaintNodeType.TAINT_SOURCE, n_sink.caller_symbol or "c_entrypoint", cpp_res.file_path, n_sink.line_no, n_sink.code_snippet)
                snk_node = TaintNode("c_snk", TaintNodeType.SINK, n_sink.callee_name, cpp_res.file_path, n_sink.line_no, n_sink.code_snippet)
                f_id = f"TAINT-CPP-{len(native_findings)+1:03d}"
                native_findings.append(TaintFinding(f_id, n_sink.cwe, "HIGH", src_node, snk_node, [{"file": cpp_res.file_path, "line": n_sink.line_no, "code": n_sink.code_snippet, "message": f"Native C++ Sink ({n_sink.sink_kind})"}], category="native_cpp_vulnerability"))
            except Exception:
                continue

    # Cross-Language FFI Dispatching: Match Python FFI callers to verified C++ reachability
    if active_engine is not None:
        for boundary_call, ffi_res in getattr(active_engine, "ffi_verified_calls", []):
            try:
                if not ffi_res.is_reachable:
                    continue
                source = boundary_call.taint_marks[0] if boundary_call.taint_marks else None
                src_node = TaintNode("ffi_src", TaintNodeType.TAINT_SOURCE, source.kind if source else "python_taint", boundary_call.python_file, boundary_call.python_line, source.snippet if source else "Python FFI call")
                snk_node = TaintNode("ffi_snk", TaintNodeType.SINK, ffi_res.sink_symbol, ffi_res.cpp_file, ffi_res.cpp_line, ffi_res.sink_code)
                f_id = f"TAINT-FFI-{len(findings)+len(native_findings)+1:03d}"
                trace = [{"file": step.file_path, "line": step.line_no, "code": step.code_snippet, "message": f"{step.node_type}: {step.symbol_name}"} for step in ffi_res.cpp_trace]
                native_findings.append(TaintFinding(f_id, ffi_res.cwe, ffi_res.severity, src_node, snk_node, trace, category="cross_language_ffi_vulnerability"))
            except Exception:
                continue

    if active_engine is not None:
        active_engine.index.parse_errors.update(input_issues)
        completeness = active_engine.completeness()
        stats.update(completeness)
    else:
        completeness = {"analysis_complete": False, "solver_converged": False,
                        "input_coverage_complete": False,
                        "incomplete_reasons": [{"code": "NATIVE_COMPLETENESS_UNAVAILABLE"}]}
    incomplete = not completeness["analysis_complete"]
    if incomplete:
        print("[INCOMPLETE] Analysis did not cover all requested input or did not finish; "
              "absence of findings is not a clean verdict.", file=sys.stderr)

    findings.extend(native_findings)
    findings.sort(key=lambda f: (f.sink_node.file_path, f.sink_node.line_no, f.cwe))
    elapsed = time.time() - t0

    # Baseline filtering
    if args.baseline:
        base_fingerprints = load_baseline(args.baseline)
        findings = new_findings(findings, base_fingerprints, target_path)

    stats["findings_by_tier"] = {
        tier: sum(getattr(f, "tier", "strict") == tier for f in findings)
        for tier in ("strict", "conditional", "audit")}
    if args.finding_tier != "all":
        findings = [f for f in findings if getattr(f, "tier", "strict") == args.finding_tier]
    stats["selected_tier"] = args.finding_tier

    # Bounty mode: drop low-signal findings -- hygiene-tier ones (deserialization
    # of a fixed local cache/state file) and LOW-severity observations, which is
    # where the rules put a pattern the engine cannot turn into an established
    # vulnerability (untrusted text reaching an LLM prompt or tool call: neither
    # the data/instruction boundary nor the model's available actions are
    # established). This suppresses unproven observations, not a whole class: a
    # prompt-injection finding that comes with grounds carries a real severity
    # and still reaches the bounty output. The engine emits both either way, so
    # CI / hardening runs keep full recall.
    if args.bounty_mode:
        _before_hyg = len(findings)
        findings = [
            f for f in findings
            if not str(getattr(getattr(f, "source_node", None),
                               "symbol_name", "")).endswith("_hygiene")
            and str(getattr(f, "severity", "")).upper() != "LOW"
        ]
        stats["hygiene_suppressed"] = _before_hyg - len(findings)

    # Supply-chain reachability: CVE/KEV/GHSA advisories x Tarjan call graph
    sca_result = None
    if active_engine is not None and not args.no_sca:
        sca_result = SupplyChainAnalyzer().analyze(target_path, active_engine)
        stats["supply_chain"] = sca_result.stats

    if not args.quiet and not is_structured:
        cache_status = f" | ⚡ Кэш: {stats.get('cache_status', 'N/A')}" if stats.get('cache_status') else ""
        print(f"✅ Анализ завершен за {elapsed:.2f} сек!{cache_status}")
        print(f"📊 Обнаружено находок: {len(findings)}")
        print("=" * 95)

    # Optional LLM Triage step
    triage_map = {}
    if args.triage_llm and findings:
        if not args.quiet and not is_structured:
            print("🤖 Запуск Neuro-Symbolic LLM Триажа находок...")
        triager = LLMTriagerEngine()
        for f in findings:
            fid = getattr(f, "finding_id", str(id(f)))
            try:
                sink_node = getattr(f, "sink_node", None)
                source_node = getattr(f, "source_node", None)
                f_path = getattr(sink_node, "file_path", "")
                f_line = getattr(sink_node, "line_no", 1)

                # Extract surrounding AST code window
                ast_window = getattr(sink_node, "code_snippet", "")
                if f_path and os.path.exists(f_path):
                    try:
                        with open(f_path, "r", encoding="utf-8", errors="replace") as fh:
                            all_lines = fh.readlines()
                            start_l = max(0, f_line - 8)
                            end_l = min(len(all_lines), f_line + 8)
                            ast_window = "".join(all_lines[start_l:end_l])
                    except Exception:
                        pass

                # Extract full step-by-step taint path
                path_steps = []
                raw_path = getattr(f, "taint_path", [])
                for idx, step in enumerate(raw_path):
                    if isinstance(step, dict):
                        path_steps.append({
                            "file": step.get("file", step.get("file_path", f_path)),
                            "line": str(step.get("line", step.get("line_no", f_line))),
                            "code": step.get("code", step.get("code_snippet", "")),
                            "symbol": step.get("symbol", step.get("symbol_name", f"Step {idx+1}")),
                        })
                    else:
                        path_steps.append({
                            "file": getattr(step, "file_path", f_path),
                            "line": str(getattr(step, "line_no", f_line)),
                            "code": getattr(step, "code_snippet", ""),
                            "symbol": getattr(step, "symbol_name", f"Step {idx+1}"),
                        })

                # Determine environment entrypoint type
                env_ep = "unknown"
                src_kind = getattr(source_node, "kind", "") if source_node else ""
                if "http" in src_kind or "request" in src_kind:
                    env_ep = "HTTP_API_CONTROLLER"
                elif "cli" in src_kind or "param" in src_kind:
                    env_ep = "CLI_OR_FUNCTION_PARAM"

                tslice = TaintSliceBuilder.build_slice(
                    finding_id=fid,
                    cwe=getattr(f, "cwe", "CWE-502"),
                    sink_node=sink_node,
                    source_node=source_node,
                    path_steps=path_steps,
                    ast_code_window=ast_window,
                    env_entrypoint=env_ep,
                )
                triage_map[fid] = triager.triage_finding(tslice)
            except Exception:
                pass

    # Machine-readable output formats
    effective_root = target_path if os.path.isdir(target_path) else os.path.dirname(target_path)

    if args.sarif:
        exporter = SARIFExporter(tool_version="2.0.0")
        rendered = exporter.export_to_json(findings, triage_decisions=triage_map, repo_root=effective_root,
                                           analysis_status=completeness)
        if args.output:
            with open(args.output, "w", encoding="utf-8") as f:
                f.write(rendered + "\n")
            print(f"💾 SARIF 2.1.0 отчет сохранен в: {args.output}")
        else:
            print(rendered)
        return 2 if incomplete else (1 if findings else 0)

    if args.json:
        records = [finding_record(f, target_path) for f in findings]
        if triage_map:
            for rec, f in zip(records, findings):
                fid = getattr(f, "finding_id", str(id(f)))
                if fid in triage_map:
                    dec = triage_map[fid]
                    rec["llm_triage"] = {
                        "status": dec.status.value,
                        "confidence": dec.confidence,
                        "rationale": list(dec.rationale_codes),
                    }
        payload = ({"schema_version": "gun-report/2", "analysis": completeness,
                    "stats": stats, "findings": records} if args.json_report else records)
        rendered = json.dumps(payload, indent=2)
        if args.output:
            with open(args.output, "w", encoding="utf-8") as f:
                f.write(rendered + "\n")
            print(f"💾 JSON отчет сохранен в: {args.output}")
        else:
            print(rendered)
        return 2 if incomplete else (1 if findings else 0)

    sca_findings = sca_result.findings if sca_result else []
    if sca_findings and not is_structured:
        print()
        print("=" * 95)
        print(f"🔗 SUPPLY-CHAIN REACHABILITY: достижимых уязвимых зависимостей: {len(sca_findings)}")
        for sc in sca_findings:
            kev_mark = " 🔥 CISA KEV" if sc.advisory.kev else ""
            advisory_id = sc.advisory.cve or sc.advisory.ghsa or sc.advisory.case_id
            version = sc.dependency.version or sc.dependency.spec or "unpinned"
            rel = os.path.relpath(sc.file, target_path)
            print(f"  • [{sc.advisory.severity}] {advisory_id}{kev_mark} — {sc.dependency.name} ({version})")
            print(f"    📞 Достижимый вызов: {sc.callee} @ {rel}:{sc.line}")
            if sc.entrypoint_chain:
                print(f"    🧭 Путь от entrypoint: {' -> '.join(sc.entrypoint_chain)}")

    if not findings and not sca_findings:
        if incomplete:
            return 2
        print("🎉 [CLEAN] Уязвимостей не обнаружено! Код чист.")
        return 0

    patcher = AstSurgeryPatcher()
    pipeline = PatchVerificationPipeline(
        engine_factory=lambda: CrossModuleTaintEngine(assume_params_tainted=args.assume_params_tainted)
    )

    report_lines = []
    for idx, f in enumerate(findings, 1):
        rel_file = os.path.relpath(f.sink_node.file_path, target_path) if os.path.isdir(target_path) else os.path.basename(f.sink_node.file_path)
        lines = []
        lines.append(f"\n[{idx:02d}] 🔴 [{triage_score(f)}] {f.severity.upper()} | {f.cwe}")
        lines.append(f"    📍 Файл        : {rel_file}:{f.sink_node.line_no}")
        lines.append(f"    🎯 Опасный Sink: {f.sink_node.symbol_name}")
        lines.append(f"    💻 Уязвимый код: {f.sink_node.code_snippet.strip()}")
        lines.append(f"    🌊 Источник    : line {f.source_node.line_no} ({f.source_node.code_snippet.strip()})")

        # Threat Intelligence & CVE Reference
        if not args.no_intel:
            intel = lookup_threat_intel(f.cwe, f.sink_node.symbol_name)
            if intel and intel.incidents:
                primary = intel.incidents[0]
                lines.append(f"    📚 Threat Intel: {intel.title}")
                lines.append(f"       • Реальный кейс в бою: {primary.cve_id} в {primary.target_package} (CVSS {primary.cvss})")
                lines.append(f"       • Вектор атаки       : {primary.real_world_impact}")
                lines.append(f"       • Рекомендация        : {primary.remediation_advice}")
                
                edb_hits = lookup_exploitdb_incidents(primary.cve_id)
                if edb_hits:
                    lines.append(f"       💥 Exploit-DB PoC    : EDB-ID {edb_hits[0]['edb_id']} ({edb_hits[0]['description']})")

        if args.generate_poc:
            try:
                os.makedirs(args.generate_poc, exist_ok=True)
                with open(f.sink_node.file_path, "r", encoding="utf-8") as fh:
                    src = fh.read()
                from security_auditor.dast.poc_generator import PoCGenerator
                poc = PoCGenerator.generate(src, cwe=f.cwe, line=f.sink_node.line_no)
                if poc:
                    poc_name = f"poc_{f.cwe.lower().replace('-', '_')}_line{f.sink_node.line_no}.py"
                    poc_path = os.path.join(args.generate_poc, poc_name)
                    with open(poc_path, "w", encoding="utf-8") as pf:
                        pf.write(poc.script_content)
                    lines.append(f"    💥 PoC Script  : {poc_path} (Готов к запуску / воспроизведению)")
            except Exception as ex:
                lines.append(f"    ⚠️  PoC Gen Err : {ex}")

        if args.fix:
            try:
                with open(f.sink_node.file_path, "r", encoding="utf-8") as fh:
                    orig_source = fh.read()

                proposal = patcher.propose(orig_source, cwe=f.cwe, line=f.sink_node.line_no)
                if proposal.is_actionable:
                    patched_source = patcher.apply(orig_source, proposal)
                    report = pipeline.verify(orig_source, patched_source, cwe=f.cwe, line=f.sink_node.line_no)
                    
                    status_text = "🟢 ACCEPTED (прошёл настроенные проверки)" if report.accepted else "🔴 REJECTED"
                    lines.append(f"    🛠️  AST-Патч    : {proposal.strategy} -> {status_text}")
                    lines.append(f"       Описание    : {proposal.rationale}")
                    
                    if report.accepted and args.apply:
                        with open(f.sink_node.file_path, "w", encoding="utf-8") as fh:
                            fh.write(patched_source)
                        lines.append(f"       💾 [ПРИМЕНЕН] Патч успешно записан в файл!")
                else:
                    lines.append(f"    ⚠️  Авто-патч   : {proposal.rationale} (требуется ручной ревью)")
            except Exception as ex:
                lines.append(f"    ⚠️  Ошибка при построении патча: {ex}")

        entry_text = "\n".join(lines)
        print(entry_text)
        report_lines.append(entry_text)

    print("\n" + "=" * 95)
    
    if args.stats:
        print("\n📈 [STATISTICS] Расширенная статистика анализа:")
        print(json.dumps(stats, indent=2, default=str))

    if args.output and not is_structured:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write("\n".join(report_lines) + "\n")
        print(f"💾 Текстовый отчет сохранен в: {args.output}")

    return 2 if incomplete else (1 if (findings or sca_findings) else 0)


if __name__ == "__main__":
    sys.exit(main())
