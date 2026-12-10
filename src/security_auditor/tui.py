#!/usr/bin/env python3
"""
GUN — Operator Console (v1.4.0)
Pixel-Perfect Hermes Structure:
1. Metallic Gray GUN Logo is OUTSIDE and ABOVE the main framed box.
2. The framed box has the title in the top border: "GUN 1.0.0 · upstream master"
3. Inside the box:
   - Left Column: Eye of Providence + session info
   - Right Column:
     * Available Tools / Engine Capabilities
     * Available Security Models (symmetrically stacked directly beneath tools, exactly like Hermes)
"""

import os
import sys
import re
import json
import time
import argparse
import subprocess
import signal
import shutil
from typing import List, Dict, Any, Optional

try:
    from rich.console import Console
    from rich.panel import Panel
    from rich.table import Table
    from rich.text import Text
    from rich.align import Align
    from rich.progress import Progress, SpinnerColumn, TextColumn, TimeElapsedColumn
    from rich.style import Style
    from rich.prompt import Prompt
except ImportError:
    raise SystemExit("The terminal interface requires Rich. From the GUN source checkout, run: python -m pip install '.[tui]'.")

console = Console()

# Cyber-Crimson & Steely Slate Palette (Hermes Structure)
GRAY_LIGHT = "#E2E2EA"
GRAY_MUTED = "#8A8A9E"
GRAY_DARK = "#2E2E3A"

RED_NEON = "#FF1A40"
RED_HOT = "#E60026"
RED_DARK = "#88001C"

GREEN_NEON = "#00FF77"
CYAN = "#00F0FF"

# 1. Metallic Gray GUN ASCII Logo (Rendered OUTSIDE/ABOVE the panel)
GUN_GRAY_LOGO = """[bold #E2E2EA]██████╗ ██╗   ██╗███╗   ██╗[/]
[bold #E2E2EA]██╔════╝ ██║   ██║████╗  ██║[/]
[#8A8A9E]██║  ███╗██║   ██║██╔██╗ ██║[/]
[#8A8A9E]██║   ██║██║   ██║██║╚██╗██║[/]
[#4E4E60]╚██████╔╝╚██████╔╝██║ ╚████║[/]
[#4E4E60] ╚═════╝  ╚═════╝ ╚═╝  ╚═══╝[/]"""

# 2. Hand-Crafted High-Contrast All-Seeing Eye (Inverted PNG Geometry)
EYE_OF_PROVIDENCE_BRAILLE = """[#FF1A40]                    ⢀⡀                    [/]
[#FF1A40]                    ⡨⣕⡄                   [/]
[#E60026]                  ⢀⣽⠏⠹⣧⣄                 [/]
[#E60026]                 ⢤⣾⣻⡄ ⣟⣷⡧                [/]
[#E60026]                ⣰⡟⠁⠹  ⠿⠉⢿⣄⠄               [/]
[#FF1A40]              ⢀⣼⠟⢄⣀⢠⡄⢨⡄⣀⠈⢹⣯⣀              [/]
[#FF1A40]             ⢤⣾⣋⣶⣬⣫⣬⣭⣺⣿⣟⣰⡶⣙⣷⡥⡀            [/]
[#FF1A40]            ⣲⣿⣿⣿⣿⣿⣿⣿⠿⢿⣾⣿⣿⣿⣿⣬⣿⣖⠄           [/]
[#E60026]          ⢀⣽⣿⣿⣿⣿⣿⣿⣏⣾⣿⣤⡎⢿⣿⣿⣿⣿⣿⣿⣯⡂          [/]
[#E60026]         ⢬⣾⣃⣝⢿⣍⠛ ⠻⣿⣤⣍⣩⣼⡿⠛⠳⣛⣿⣿⢿⣿⣷⡥⡀        [/]
[#88001C]        ⢰⠟⠋ ⢙⡛⣿⣿⣶⣦⣄⣉⠉⣉⣁⣤⣴⣾⡿⠿⢃⡀ ⠉⠻⣆⠄       [/]
[#88001C]      ⢀⣼⢋⣠⣔⡿⠏ ⣠⠻⠛⠿⡗⢀⡀⢈⠉⠻⠷⠉⠈⣦⢀⠈⠻⢵⣦⣬⣯⡂     [/]
[#88001C]     ⠠⡾⠋⠿⠏⠉⢀⡴⡻⠃ ⣠⠎⠁⢠  ⣸ ⠐⣄⡀⠈⠫⣳⣄ ⠈⠋⠙⠵⡄    [/]
[#88001C]   ⠠⠐⠉⠓⠒⠒⠒⠒⠛⠛⠓⠒⠚⠛⠑⠒⠉⠓⠶⠾⠶⠶⠿⠷⠶⠲⠾⠿⠛⠒⠶⠒⠾⠘⠠⠄  [/]"""


def _get_engine_stats() -> tuple[int, int, int]:
    """Returns (sink_count, active_pack_count, total_pack_count) from the live registry.

    active_pack_count = packs with at least one sink (heuristic for "detection" packs).
    Propagator/type-only packs (e.g. concurrency, stdlib_file_io) are excluded from
    active_pack_count to avoid the misleading impression that all packs detect vulnerabilities.

    FRAGILITY NOTE: the criterion `len(pack.sinks) > 0` is heuristic.  A detection pack
    temporarily in development with 0 sinks will be misclassified as a propagator pack.
    TODO: add an explicit `role: detection | propagator | type` field to the YAML schema
    (models_schema.py) so the criterion becomes declarative rather than inferred.

    Falls back to (0, 0, 0) if the engine is unavailable (e.g. import errors)."""
    try:
        from security_auditor.analysis.models_loader import get_default_registry
        reg = get_default_registry()
        active = sum(1 for p in reg.packs.values() if p.sinks)
        return len(reg.sinks), active, len(reg.packs)
    except Exception:
        return 0, 0, 0


# --- Единственное место, где парсится результат unittest ---
def parse_unittest_summary(output: str) -> tuple[bool, int, int]:
    """
    Разбирает вывод `python -m unittest` вида:
        Ran 129 tests in 4.321s
        OK
    или:
        Ran 129 tests in 4.321s
        FAILED (failures=3, errors=1)

    Возвращает (passed, passed_count, total). Если формат вывода не
    распознан (например, суита упала раньше, чем успела что-то прогнать),
    возвращает (False, 0, 0) — fail-closed, а не "предположим что ОК".
    """
    ran_match = re.search(r'Ran (\d+) tests?', output)
    if not ran_match:
        return False, 0, 0
    total = int(ran_match.group(1))

    failed_match = re.search(r'FAILED \(([^)]*)\)', output)
    if failed_match:
        bad_count = sum(int(n) for n in re.findall(r'=(\d+)', failed_match.group(1)))
        return False, max(total - bad_count, 0), total

    if "OK" in output:
        return True, total, total

    # Ни "OK", ни "FAILED (...)" не найдено — формат неожиданный, не считаем успехом
    return False, 0, total


def _test_state_path(engine_dir: str) -> str:
    from .config import STATE_DIR
    return str(STATE_DIR / "test-state.json")


def _persist_test_state(engine_dir: str, state: dict) -> None:
    try:
        os.makedirs(os.path.dirname(_test_state_path(engine_dir)), exist_ok=True)
        with open(_test_state_path(engine_dir), "w") as f:
            json.dump(state, f)
    except OSError:
        pass  # persistence — nice to have; UI still reflects in-memory truth


def _load_test_state(engine_dir: str) -> dict | None:
    try:
        with open(_test_state_path(engine_dir)) as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError):
        return None


def format_test_badge(test_state: dict | None) -> str:
    """Единственное место, формирующее текст про тесты для заголовка/статуса."""
    if not test_state:
        return "[dim #8A8A9E]tests: not yet run[/]"
    if test_state.get("interrupted"):
        return "[bold #FFAA00]tests: interrupted[/]"
    total = test_state.get("total", 0)
    if total == 0:
        return "[bold #FF1A40]tests: run failed to produce results[/]"
    passed_count = test_state.get("passed_count", 0)
    if test_state.get("passed"):
        return f"[bold #00FF77]{total}/{total} PASS[/]"
    return f"[bold #FF1A40]{passed_count}/{total} PASS (FAILURES)[/]"


def print_hermes_screen(target_dir: str, status_msg: str = "Tactical Engine Online · Ready",
                         test_state: dict | None = None):
    """Renders the screen: Logo outside, followed by single framed panel matching Hermes."""
    
    # 1. Print Logo OUTSIDE and ABOVE the Box
    console.print(Text.from_markup(f"\n{GUN_GRAY_LOGO.strip()}\n"))
    
    # 2. Build Internal 2-Column Body (Left: Eye + Meta | Right: Tools & Models Stacked)
    body = Table.grid(padding=(0, 4), expand=True)
    body.add_column(width=44)       # Left Column (Eye & Session)
    body.add_column(ratio=1)        # Right Column (Tools, Models & Commands)
    
    # --- LEFT PANE ---
    left_table = Table.grid(padding=(0, 0))
    left_table.add_column()
    left_table.add_row(Text.from_markup(EYE_OF_PROVIDENCE_BRAILLE.strip("\n")))
    left_table.add_row(Text.from_markup("\n[bold #E2E2EA]GUN Core Engine[/] [dim #8A8A9E]·[/] [white]Autonomous S&D[/]"))
    left_table.add_row(Text.from_markup(f"[dim #8A8A9E]Target:[/] [bold #00F0FF]{os.path.basename(target_dir) or '/'}[/] [dim #8A8A9E]({target_dir})[/]"))
    left_table.add_row(Text.from_markup(f"[dim #8A8A9E]Session:[/] [bold #FF1A40]{time.strftime('%Y%m%d_%H%M%S')}[/]"))
    
    # --- RIGHT PANE ---
    right_table = Table.grid(padding=(0, 0))
    right_table.add_column()
    
    # Block 1: Available Tools & Execution Capabilities (Top)
    right_table.add_row(Text.from_markup("[bold #E2E2EA]Available Tools[/]"))
    tools = [
        ("sast-taint", "cross_module_taint, topological_scc_solver, field_path_stores"),
        ("dast-sandbox", "e5_bubblewrap_jail, network_isolation, syscall_filter"),
        ("verification", "unit_test_battery, patch_verifier, harness_synthesizer"),
        ("reporting", "sarif_210_exporter, json_diagnostics, triage_scorer")
    ]
    for t_cat, t_list in tools:
        right_table.add_row(Text.from_markup(f"[dim #FF1A40]{t_cat}:[/] [white]{t_list}[/]"))
        
    right_table.add_row(Text.from_markup("[dim #8A8A9E](and 4 more engine subsystems...)\n[/]"))
    
    # Block 2: Available Security Skills & Model Packs (Stacked Symmetrically Below)
    right_table.add_row(Text.from_markup("[bold #E2E2EA]Available Security Skills[/]"))
    skills = [
        ("ml-deserialization", "pytorch_weights, huggingface_remote_code, numpy_pickle, joblib"),
        ("llm-pipeline", "langchain_runnables, llamaindex_tools, openai_sdk, anthropic_sdk"),
        ("vector-query", "chroma_filters, pinecone_query, qdrant_where, milvus_dsl, lancedb"),
        ("rce-os-exec", "subprocess_popen, os_system, pty_spawn, posix_spawn, asyncio_shell"),
        ("archive-traversal", "tarslip_extractall, zipfile_traversal, shutil_copy, path_overwrite"),
        ("web-injections", "fastapi_params, django_orm, flask_request, aiohttp, xxe_lxml, ssti_jinja2"),
        ("ml-runtimes", "vllm_completions, triton_grpc_http, ollama_endpoints")
    ]
    for s_cat, s_list in skills:
        right_table.add_row(Text.from_markup(f"[dim #FF1A40]{s_cat}:[/] [white]{s_list}[/]"))
        
    _sink_count, _active_packs, _total_packs = _get_engine_stats()
    _stats_label = (
        f"{_sink_count} declarative sinks · {_active_packs} detection packs ({_total_packs} total incl. propagators)"
        if _sink_count else "loading engine stats..."
    )
    right_table.add_row(Text.from_markup(f"[dim #8A8A9E]{_stats_label}\n[/]"))
    
    # Block 3: Tactical Quick Command Bar
    quick_bar = (
        "[bold black on #FF1A40] 1: scan [/] [white]Quick Scan[/]   "
        "[bold black on #FF1A40] 2: deep [/] [white]Parallel (-j8)[/]   "
        "[bold black on #FF1A40] 3: test [/] [white]Run Verification[/]   "
        "[bold black on #FF1A40] 4: sarif [/] [white]Export[/]   "
        "[bold black on #FF1A40] 5: cd [/] [white]Switch Target[/]   "
        "[bold black on #4E4E60] q: exit [/]"
    )
    right_table.add_row(Text.from_markup(quick_bar))
    
    body.add_row(left_table, right_table)
    
    # Заголовок теперь берёт статус тестов из test_state, а не из хардкода
    test_badge = format_test_badge(test_state)
    panel_title = (
        f"[bold #FF1A40]GUN 1.0.0[/] [dim #8A8A9E]·[/] "
        f"{test_badge}"
    )
    
    panel = Panel(
        body,
        title=panel_title,
        title_align="left",
        border_style=Style(color=RED_NEON, bold=True),
        padding=(1, 2)
    )
    console.print(panel)


def execute_scan(target_dir: str, deep: bool = False, wait: bool = True):
    console.clear()
    console.print(Text.from_markup(f"[bold #FF1A40]▶ INITIATING GUN WHOLE-PROGRAM VULNERABILITY AUDIT[/]"))
    console.print(f"[dim #8A8A9E]Target:[/] [bold #00F0FF]{target_dir}[/]")
    console.print(f"[dim #8A8A9E]Mode:[/]   [#00FF77]{'Parallel Multiprocess (8 Workers, Cold Cache)' if deep else 'Single-Core SCC Worklist'}[/]\n")
    
    
    cmd = [sys.executable, "-m", "security_auditor.scan", target_dir]
    if deep:
        cmd.extend(["--workers", "8", "--no-cache"])
        
    start_t = time.time()
    
    try:
        with Progress(
            SpinnerColumn(spinner_name="dots12", style="bold #FF1A40"),
            TextColumn("[bold white]{task.description}"),
            TimeElapsedColumn(),
            console=console
        ) as progress:
            task = progress.add_task("[bold #FF1A40]Analyzing AST graphs, propagating taint and verifying sinks...", total=None)
            res = subprocess.run(cmd, capture_output=True, text=True)
            progress.update(task, description="[#00FF77]Scan completed.[/]")
    except KeyboardInterrupt:
        console.print("\n[bold #FFAA00]Scan interrupted by user.[/]")
        input("\nPress Enter to return...")
        return
        
    duration = time.time() - start_t
    console.print(f"\n[dim #8A8A9E]Scan finished in {duration:.2f}s (Exit code: {res.returncode})[/]\n")
    
    if res.returncode in (0, 1):
        if res.stdout.strip():
            console.print(Panel(res.stdout, border_style=GRAY_DARK, title="[bold #00FF77]SECURITY AUDIT REPORT[/]"))
        else:
            console.print(Panel("[bold #00FF77]✓ No findings reported by this scan[/]", border_style=GRAY_DARK))
    else:
        err_msg = res.stderr or res.stdout or "Unknown engine error"
        console.print(Panel(err_msg, border_style=RED_NEON, title="[bold #FF1A40]ENGINE EXECUTION ERROR[/]"))
        
    if wait:
        input("\n[dim #8A8A9E]Press Enter to return to Gun Operator Console...[/]")
    return res.returncode


def run_tests() -> dict:
    console.clear()
    console.print(Text.from_markup(f"[bold #FF1A40]▶ EXECUTING VERIFICATION SUITES...[/]\n"))
    
    from pathlib import Path
    engine_dir = os.getcwd()
    if not (Path(engine_dir) / "pyproject.toml").is_file() or not (Path(engine_dir) / "tests").is_dir():
        console.print("Developer tests require a source checkout and pip install -e '.[dev]'.")
        input("Press Enter to return...")
        return {"passed": False, "passed_count": 0, "total": 0}
    cmd = [sys.executable, "-m", "pytest", "tests", "-q"]

    try:
        with Progress(
            SpinnerColumn(spinner_name="dots12", style="bold #FF1A40"),
            TextColumn("[bold white]{task.description}"),
            TimeElapsedColumn(),
            console=console
        ) as progress:
            task = progress.add_task("[bold #FF1A40]Running verification battery...", total=None)
            res = subprocess.run(cmd, cwd=engine_dir, capture_output=True, text=True)
            progress.update(task, description="[#00FF77]Finished.[/]")
    except KeyboardInterrupt:
        console.print("\n[bold #FFAA00]Tests interrupted by user.[/]")
        input("\nPress Enter to return...")
        state = {"passed": False, "passed_count": 0, "total": 0, "interrupted": True}
        _persist_test_state(engine_dir, state)
        return state
        
    out = (res.stdout + "\n" + res.stderr).strip()
    match = re.search(r"(\d+) passed", out)
    passed_count = int(match.group(1)) if match else 0
    total = passed_count
    parsed_ok = passed_count > 0 and res.returncode == 0
    overall_passed = parsed_ok and res.returncode == 0 and "FAILED" not in out
    
    if overall_passed:
        panel_title_text = f"[bold #00FF77]✓ ALL {total} TEST SUITES PASSED (100% GREEN)[/]"
        border = GREEN_NEON
    else:
        panel_title_text = f"[bold #FF1A40]TEST SUITE FAILURES DETECTED ({passed_count}/{total} PASSED)[/]"
        border = RED_NEON
        
    console.print(Panel(out, border_style=border, title=panel_title_text))
    if wait:
        input("\n[dim #8A8A9E]Press Enter to return to Gun Operator Console...[/]")
    return res.returncode
    
    state = {
        "passed": overall_passed,
        "passed_count": passed_count,
        "total": total,
        "returncode": res.returncode,
        "timestamp": time.time(),
    }
    _persist_test_state(engine_dir, state)
    return state


def interactive_cli(target: str | None = None):
    """Main Hermes-style operator shell loop."""
    target_dir = os.path.abspath(target or os.getcwd())
    status_msg = "Engine Online · Ready"
    engine_dir = os.path.dirname(os.path.abspath(__file__))
    test_state = _load_test_state(engine_dir)  # переживает перезапуск процесса
    
    def sigint_handler(sig, frame):
        console.print("\n[bold #FF1A40]Shutting down Gun Operator Console... Goodbye.[/]")
        sys.exit(0)
        
    signal.signal(signal.SIGINT, sigint_handler)
    
    while True:
        console.clear()
        print_hermes_screen(target_dir, status_msg, test_state=test_state)
        
        try:
            raw_input = Prompt.ask(
                f"[bold #E2E2EA]gun[/][bold white]@[/][bold #00F0FF]{os.path.basename(target_dir) or '/'}[/] [bold #FF1A40]❯[/]"
            ).strip()
        except (KeyboardInterrupt, EOFError):
            console.print("\n[bold #FF1A40]Shutting down Gun Operator Console... Goodbye.[/]")
            break
            
        if not raw_input:
            continue
            
        cmd_head, _, cmd_arg = raw_input.partition(" ")
        cmd = cmd_head.lower()
        arg = cmd_arg.strip()
        
        if cmd in ("exit", "quit", "q"):
            console.print("[bold #FF1A40]Shutting down Gun Operator Console... Goodbye.[/]")
            break
            
        elif cmd in ("1", "scan"):
            execute_scan(target_dir, deep=False)
            status_msg = f"Last Scan: {time.strftime('%H:%M:%S')}"
            
        elif cmd in ("2", "deep"):
            execute_scan(target_dir, deep=True)
            status_msg = f"Last Deep Scan: {time.strftime('%H:%M:%S')}"
            
        elif cmd in ("3", "test", "tests"):
            test_state = run_tests()
            if test_state["passed"]:
                status_msg = f"Verification Battery Passed ({test_state['total']}/{test_state['total']} OK)"
            elif test_state.get("interrupted"):
                status_msg = "Verification Battery Interrupted"
            else:
                status_msg = f"Verification Battery FAILED ({test_state['passed_count']}/{test_state['total']} passed)"
            
        elif cmd in ("4", "sarif"):
            sarif_file = arg if arg else os.path.join(target_dir, "report.sarif")
            res = subprocess.run([sys.executable, "-m", "security_auditor.scan", target_dir, "--sarif", "-o", sarif_file], capture_output=True, text=True)
            status_msg = f"SARIF exported to: {sarif_file}" if res.returncode in (0, 1) else "SARIF export failed"
            
        elif cmd in ("5", "cd", "path"):
            if arg:
                new_path = os.path.expanduser(arg)
                if os.path.isdir(new_path):
                    target_dir = os.path.abspath(new_path)
                    status_msg = f"Target Switched: {target_dir}"
                else:
                    status_msg = f"Invalid directory: '{arg}'"
            else:
                new_path = Prompt.ask("[bold yellow]Enter target directory path[/]").strip()
                if os.path.isdir(os.path.expanduser(new_path)):
                    target_dir = os.path.abspath(os.path.expanduser(new_path))
                    status_msg = f"Target Switched: {target_dir}"
                    
        elif cmd in ("clear", "cls"):
            status_msg = "Screen refreshed"
            continue
            
        else:
            status_msg = f"Command: '{cmd}'. Press 1-5 or type 'scan', 'deep', 'test', 'sarif', 'cd', 'q'."


def main():
    parser = argparse.ArgumentParser(description="GUN terminal interface")
    from . import __version__
    parser.add_argument("--version", action="version", version=f"GUN {__version__}")
    parser.add_argument("target", nargs="?", default=None, help="Target directory to analyze")
    parser.add_argument("--scan", "-s", action="store_true", help="Direct fast scan")
    parser.add_argument("--deep", "-d", action="store_true", help="Direct deep scan with 8 workers")
    args = parser.parse_args()
    
    if args.scan or args.deep:
        return execute_scan(args.target or ".", deep=bool(args.deep), wait=False)
    else:
        interactive_cli(args.target)


if __name__ == "__main__":
    sys.exit(main())
