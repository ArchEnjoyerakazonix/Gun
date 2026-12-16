"""Stage-1 regressions. Runs with unittest (no third-party test runner required).

From repository root: python -m unittest discover -s tests -p test_audit_patch_stage1.py -v
Also collected by pytest. All snippets are analyzed, never executed.
"""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
from security_auditor.analysis import CrossModuleTaintEngine
from security_auditor.analysis.incremental import (IncrementalAnalyzer, finding_to_data,
    finding_from_data, value_to_data, value_from_data, _Cache)
from security_auditor.analysis.sarif_exporter import SARIFExporter
from security_auditor.analysis.values import Value, UrlShape


def analyze(source, solver="rounds", **options):
    engine = CrossModuleTaintEngine(solver=solver, **options)
    return engine, engine.analyze_source_code(source, file_path="sample.py")


def locations(findings):
    return sorted((f.cwe, f.sink_node.line_no, f.sink_node.col_no, f.tier) for f in findings)


class EvidenceTests(unittest.TestCase):
    def test_three_heuristics_are_audit(self):
        for src in ["def f(cursor,x):\n cursor.execute(f'SELECT {int(x)}')\n",
                    "def f(x):\n exec(f'a={x}')\nf('1')\n",
                    "def f(graph,x):\n graph.query(x)\n"]:
            with self.subTest(source=src):
                _, fs = analyze(src)
                self.assertTrue(fs)
                self.assertTrue(all(f.tier == "audit" for f in fs))
                self.assertTrue(all(e['kind'] == 'syntactic_heuristic' for f in fs for e in f.evidence))

    def test_real_source_survives_heuristic(self):
        _, fs = analyze("def f(request,cursor):\n cursor.execute(f'SELECT {request.args[\"x\"]}')\n")
        self.assertEqual(len(fs), 1)
        self.assertEqual(fs[0].tier, 'strict')
        self.assertEqual({e['kind'] for e in fs[0].evidence}, {'taint_flow', 'syntactic_heuristic'})
        self.assertEqual(fs[0].source_node.symbol_name, 'request.args')

    def test_real_source_eval_survives_heuristic(self):
        _, fs = analyze("def f(request):\n exec(f'a={request.args[\"x\"]}')\n")
        self.assertEqual(fs[0].tier, 'strict')
        self.assertIn('syntactic_heuristic', {e['kind'] for e in fs[0].evidence})

    def test_assumed_library_params_are_conditional(self):
        _, fs = analyze("import os\ndef emit(x):\n os.system(x)\n", assume_params_tainted=True)
        self.assertEqual(fs[0].tier, 'conditional')

    def test_two_sinks_same_line_are_distinct(self):
        _, fs = analyze("import os\ndef f(request):\n os.system(request.args['a']); os.system(request.args['b'])\n")
        self.assertEqual(len(fs), 2)
        self.assertNotEqual(fs[0].sink_node.col_no, fs[1].sink_node.col_no)

    def test_opaque_deserialization_is_candidate_not_proof(self):
        _, fs = analyze("import pickle,io\ndef f():\n return pickle.load(io.BytesIO(pickle.dumps({'a':1})))\n")
        self.assertTrue(fs)
        self.assertTrue(all(f.tier == 'audit' for f in fs))

    def test_finding_roundtrip_keeps_evidence(self):
        _, fs = analyze("def f(x):\n exec(f'a={x}')\n")
        self.assertEqual(finding_from_data(finding_to_data(fs[0])).to_dict(), fs[0].to_dict())

    def test_sarif_candidate_is_labeled(self):
        e, fs = analyze("def f(x):\n exec(f'a={x}')\n")
        doc = SARIFExporter().export(fs, analysis_status=e.completeness())
        result = doc['runs'][0]['results'][0]
        self.assertEqual(result['properties']['tier'], 'audit')
        self.assertIn('not established', result['message']['text'])
        self.assertTrue(doc['runs'][0]['invocations'][0]['executionSuccessful'])


class ReachabilityTests(unittest.TestCase):
    def check(self, src, expected):
        for solver in ('rounds', 'worklist'):
            with self.subTest(solver=solver):
                _, fs = analyze(src, solver)
                self.assertEqual([f.sink_node.line_no for f in fs if f.cwe == 'CWE-78'], expected)

    def test_after_return(self):
        self.check("import os\ndef f(request):\n return\n os.system(request.args['x'])\n", [])

    def test_after_raise(self):
        self.check("import os\ndef f(request):\n raise ValueError()\n os.system(request.args['x'])\n", [])

    def test_false_and(self):
        self.check("import os\ndef f(request):\n False and os.system(request.args['x'])\n", [])

    def test_true_or(self):
        self.check("import os\ndef f(request):\n True or os.system(request.args['x'])\n", [])

    def test_true_and(self):
        self.check("import os\ndef f(request):\n True and os.system(request.args['x'])\n", [3])

    def test_false_or(self):
        self.check("import os\ndef f(request):\n False or os.system(request.args['x'])\n", [3])

    def test_unknown_and_may_execute(self):
        self.check("import os\ndef f(request,flag):\n flag and os.system(request.args['x'])\n", [3])

    def test_returns_operand_not_bool(self):
        self.check("import os\ndef f(request):\n cmd=True and request.args['x']\n os.system(cmd)\n", [4])

    def test_both_if_branches_exit(self):
        self.check("import os\ndef f(request,flag):\n if flag:\n  return\n else:\n  raise ValueError()\n os.system(request.args['x'])\n", [])

    def test_only_one_if_branch_exits(self):
        self.check("import os\ndef f(request,flag):\n if flag:\n  return\n os.system(request.args['x'])\n", [5])

    def test_finally_executes_after_return(self):
        self.check("import os\ndef f(request):\n try:\n  return\n finally:\n  os.system(request.args['x'])\n os.system(request.args['y'])\n", [6])

    def test_try_else_not_after_return(self):
        self.check("import os\ndef f(request):\n try:\n  return\n except ValueError:\n  return\n else:\n  os.system(request.args['x'])\n", [])

    def test_finally_return_stops_continuation(self):
        self.check("import os\ndef f(request):\n try:\n  x=1\n finally:\n  return\n os.system(request.args['x'])\n", [])

    def test_break_stops_loop_body(self):
        self.check("import os\ndef f(request):\n for x in [1]:\n  break\n  os.system(request.args['x'])\n os.system(request.args['y'])\n", [6])

    def test_continue_stops_loop_body(self):
        self.check("import os\ndef f(request):\n for x in [1]:\n  continue\n  os.system(request.args['x'])\n", [])

    def test_static_if_return(self):
        self.check("import os\ndef f(request):\n if True:\n  return\n os.system(request.args['x'])\n", [])

    def test_shortcircuit_namedexpr_not_executed(self):
        self.check("import os\ndef f(request):\n cmd='safe'\n False and (cmd:=request.args['x'])\n os.system(cmd)\n", [])

    def test_unknown_shortcircuit_retains_other_branch(self):
        self.check("import os\ndef f(request,flag):\n cmd=request.args['x']\n flag and (cmd:='safe')\n os.system(cmd)\n", [5])


class BranchStateTests(unittest.TestCase):
    def test_both_directions_detect(self):
        for solver in ('rounds', 'worklist'):
            for a,b in [("request.args['x']", "'safe'"), ("'safe'", "request.args['x']")]:
                src=f"import os\ndef f(request,flag):\n d={{}}\n if flag:\n  d['cmd']={a}\n else:\n  d['cmd']={b}\n os.system(d['cmd'])\n"
                with self.subTest(solver=solver,a=a):
                    e,fs=analyze(src,solver)
                    self.assertEqual([f.sink_node.line_no for f in fs], [8])
                    self.assertTrue(e.converged)

    def test_safe_overwrite_after_join_kills(self):
        _,fs=analyze("import os\ndef f(request,flag):\n d={}\n if flag:\n  d['cmd']=request.args['x']\n else:\n  d['cmd']='safe'\n d['cmd']='fixed'\n os.system(d['cmd'])\n")
        self.assertEqual(fs, [])

    def test_alias_in_branch_is_preserved(self):
        _,fs=analyze("import os\ndef f(request,flag):\n d={}\n a=d\n if flag:\n  a['cmd']=request.args['x']\n else:\n  d['cmd']='safe'\n os.system(d['cmd'])\n")
        self.assertEqual(len(fs), 1)

    def test_no_cross_branch_write_read(self):
        _,fs=analyze("import os\ndef f(request,flag):\n d={'cmd':'safe'}\n if flag:\n  d['cmd']=request.args['x']\n else:\n  os.system(d['cmd'])\n")
        self.assertEqual(fs, [])

    def test_conditional_expression_side_effects(self):
        _,fs=analyze("import os\ndef f(request,flag):\n (d:={'cmd':request.args['x']}) if flag else (d:={'cmd':'safe'})\n os.system(d['cmd'])\n")
        self.assertEqual(len(fs), 1)

    def test_terminating_branch_does_not_infect_continuation(self):
        # This was clean on 988187a. Naive heap branch union introduced a NEW
        # false positive, which is why that candidate patch was rejected.
        _,fs=analyze("import os\ndef f(request,flag):\n d={'cmd':'safe'}\n if flag:\n  d['cmd']=request.args['x']\n  return\n else:\n  d['cmd']='safe'\n os.system(d['cmd'])\n")
        self.assertEqual(fs, [])

    def test_terminating_if_without_else_does_not_infect_continuation(self):
        _,fs=analyze("import os\ndef f(request,flag):\n d={'cmd':'safe'}\n if flag:\n  d['cmd']=request.args['x']\n  return\n os.system(d['cmd'])\n")
        self.assertEqual(fs, [])


class CompletenessTests(unittest.TestCase):
    def test_parse_error_is_incomplete(self):
        e,fs=analyze('def f(\n')
        self.assertEqual(fs, [])
        self.assertTrue(e.converged)
        self.assertFalse(e.analysis_complete)
        self.assertFalse(e.input_coverage_complete)
        self.assertTrue(e.completeness()['incomplete_reasons'])

    def test_valid_clean_file_is_complete(self):
        e,fs=analyze('x=1\n')
        self.assertTrue(e.analysis_complete)
        self.assertEqual(fs, [])

    def test_missing_file_resets_previous_results(self):
        e,_=analyze("import os\nos.system(input())\n")
        self.assertEqual(e.analyze_file('/path/that/does/not/exist/a.py'), [])
        self.assertFalse(e.analysis_complete)

    def test_explicit_solver_budget(self):
        e,_=analyze("import os\ndef a(x):\n return x\ndef b(request):\n os.system(a(request.args['x']))\n",max_rounds=1)
        self.assertFalse(e.analysis_complete)
        self.assertFalse(e.converged)

    def test_repository_file_limit(self):
        with tempfile.TemporaryDirectory() as t:
            Path(t,'a.py').write_text('x=1\n');Path(t,'b.py').write_text('x=2\n')
            e=CrossModuleTaintEngine();e.analyze_repository(t,max_files=1)
            self.assertFalse(e.analysis_complete)
            self.assertEqual(len(e.index.parse_errors), 1)

    def test_exact_file_limit_not_incomplete(self):
        with tempfile.TemporaryDirectory() as t:
            Path(t,'a.py').write_text('x=1\n')
            e=CrossModuleTaintEngine();e.analyze_repository(t,max_files=1)
            self.assertTrue(e.analysis_complete)

    def test_sarif_incomplete_without_findings(self):
        e,fs=analyze('def f(\n')
        doc=SARIFExporter().export(fs,analysis_status=e.completeness())
        inv=doc['runs'][0]['invocations'][0]
        self.assertFalse(inv['executionSuccessful'])
        self.assertTrue(inv['toolExecutionNotifications'])


class CacheTests(unittest.TestCase):
    def test_cold_warm_and_changed_cache(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t,'app.py');p.write_text("import os\ndef f(request):\n os.system(request.args['x'])\n")
            a=IncrementalAnalyzer();first=a.analyze_repository(t)
            warm=a.analyze_repository(t)
            self.assertEqual(warm.stats['mode'],'cache-hit')
            self.assertEqual(locations(first.findings),locations(warm.findings))
            self.assertEqual(first.findings[0].evidence,warm.findings[0].evidence)
            p.write_text('x=1\n')
            changed=a.analyze_repository(t)
            fresh=IncrementalAnalyzer().analyze_repository(t,use_cache=False)
            self.assertEqual(locations(changed.findings),locations(fresh.findings))
            self.assertEqual(changed.findings,[])

    def test_incremental_disconnected_component(self):
        with tempfile.TemporaryDirectory() as t:
            for i in range(6):Path(t,f'm{i}.py').write_text(f'def f{i}():\n return "safe"\n')
            a=IncrementalAnalyzer(max_incremental_fraction=.8)
            a.analyze_repository(t)
            Path(t,'m0.py').write_text("import os\ndef f0(request):\n os.system(request.args['x'])\n")
            inc=a.analyze_repository(t)
            full=IncrementalAnalyzer().analyze_repository(t,use_cache=False)
            self.assertEqual(inc.stats['mode'],'incremental')
            self.assertEqual(locations(inc.findings),locations(full.findings))

    def test_incomplete_survives_cache_hit(self):
        with tempfile.TemporaryDirectory() as t:
            Path(t,'bad.py').write_text('def f(\n')
            a=IncrementalAnalyzer();cold=a.analyze_repository(t);warm=a.analyze_repository(t)
            self.assertFalse(cold.stats['analysis_complete'])
            self.assertFalse(warm.stats['analysis_complete'])
            self.assertFalse(a.last_engine.analysis_complete)

    def test_value_roundtrip_raw_host(self):
        v=Value(urls=frozenset({UrlShape('http','unknown',True,'127.0.0.1')}))
        self.assertEqual(value_from_data(value_to_data(v)),v)

    def test_serialization_failure_is_degraded_not_exception(self):
        with tempfile.TemporaryDirectory() as t:
            c=_Cache(Path(t,'cache.sqlite3'))
            try:
                self.assertFalse(c.replace({'bad':{('tuple','key'):1}},{}))
                self.assertIn('cache write failed',c.degraded)
                self.assertFalse(c.db.in_transaction)
            finally:c.close()


class CLITests(unittest.TestCase):
    def cli(self,src,*args):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t,'app.py');p.write_text(src)
            return subprocess.run([sys.executable,'-m', 'security_auditor.scan',str(p),
                '--no-sca','--no-cache','-q',*args],cwd=ROOT,text=True,capture_output=True,timeout=60)

    def test_strict_default_excludes_heuristic(self):
        r=self.cli("def f(x):\n exec(f'a={x}')\n",'--json-report')
        self.assertEqual(r.returncode,0,r.stderr)
        doc=json.loads(r.stdout)
        self.assertEqual(doc['findings'],[])
        self.assertEqual(doc['stats']['findings_by_tier']['audit'],1)

    def test_all_preserves_audit_candidate(self):
        r=self.cli("def f(x):\n exec(f'a={x}')\n",'--json-report','--finding-tier','all')
        self.assertEqual(r.returncode,1,r.stderr)
        self.assertEqual(json.loads(r.stdout)['findings'][0]['tier'],'audit')

    def test_bounty_excludes_heuristic(self):
        r=self.cli("def f(graph,x):\n graph.query(x)\n",'--json','--bounty-mode')
        self.assertEqual(r.returncode,0,r.stderr)
        self.assertEqual(json.loads(r.stdout),[])

    def test_incomplete_exit_code_and_envelope(self):
        r=self.cli('def f(\n','--json-report')
        self.assertEqual(r.returncode,2,r.stderr)
        self.assertFalse(json.loads(r.stdout)['analysis']['analysis_complete'])
        self.assertIn('INCOMPLETE',r.stderr)

    def test_incomplete_legacy_json_exit(self):
        r=self.cli('def f(\n','--json')
        self.assertEqual(r.returncode,2,r.stderr)
        self.assertEqual(json.loads(r.stdout),[])

    def test_incomplete_sarif(self):
        r=self.cli('def f(\n','--sarif')
        self.assertEqual(r.returncode,2,r.stderr)
        inv=json.loads(r.stdout)['runs'][0]['invocations'][0]
        self.assertFalse(inv['executionSuccessful'])

    def test_real_source_kept_strict(self):
        r=self.cli("import os\ndef f(request):\n os.system(request.args['x'])\n",'--json-report')
        self.assertEqual(r.returncode,1,r.stderr)
        self.assertEqual(json.loads(r.stdout)['findings'][0]['tier'],'strict')


if __name__ == '__main__':
    unittest.main()
