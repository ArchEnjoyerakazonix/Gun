"""Independent dict transfer regressions; real engine, no dependencies.

Run: python -m unittest discover -s tests -p test_dict_operations_precision.py -v
Snippets are analyzed, not executed. Both solvers are checked.
"""
import ast
from pathlib import Path
import sys
import unittest
ROOT=Path(__file__).resolve().parents[2]
from security_auditor.analysis import CrossModuleTaintEngine
from security_auditor.analysis.values import BOTTOM, Value

CASES={
 'update_same_key_tainted':("d={'cmd':'safe'}\nd.update({'cmd':request.args['x']})\nos.system(d['cmd'])", True),
 'update_other_key_clean':("d={}\nd.update({'cmd':request.args['x'],'safe':'safe'})\nos.system(d['safe'])", False),
 'update_clean_overwrite':("d={'cmd':request.args['x']}\nd.update({'cmd':'safe'})\nos.system(d['cmd'])", False),
 'update_preserves_untouched':("d={'cmd':request.args['x']}\nd.update({'safe':'safe'})\nos.system(d['cmd'])", True),
 'update_empty_preserves':("d={'cmd':request.args['x']}\nd.update({})\nos.system(d['cmd'])", True),
 'update_no_args':("d={'cmd':request.args['x']}\nd.update()\nos.system(d['cmd'])", True),
 'update_keyword_taint':("d={'cmd':'safe'}\nd.update(cmd=request.args['x'])\nos.system(d['cmd'])", True),
 'update_keyword_clean':("d={'cmd':request.args['x']}\nd.update(cmd='safe')\nos.system(d['cmd'])", False),
 'update_keyword_overrides_mapping':("d={}\nd.update({'cmd':request.args['x']},cmd='safe')\nos.system(d['cmd'])", False),
 'update_keyword_other_field':("d={}\nd.update({'cmd':request.args['x']},safe='safe')\nos.system(d['safe'])", False),
 'update_source_alias':("d={}\ns={'cmd':request.args['x'],'safe':'safe'}\na=s\nd.update(a)\nos.system(d['safe'])", False),
 'update_receiver_alias':("d={'cmd':'safe'}\na=d\na.update({'cmd':request.args['x']})\nos.system(d['cmd'])", True),
 'update_self_snapshot':("d={'cmd':request.args['x'],'safe':'safe'}\nd.update(d)\nos.system(d['safe'])", False),
 'update_does_not_mutate_source':("src={'cmd':'safe'}\nd={}\nd.update(src)\nd['cmd']=request.args['x']\nos.system(src['cmd'])", False),
 'update_unknown_mapping_hits_existing':("d={'cmd':'safe'}\nd.update(request.args)\nos.system(d['cmd'])", True),
 'update_unknown_then_keyword_clean':("d={'cmd':'safe'}\nd.update(request.args,cmd='safe')\nos.system(d['cmd'])", False),
 'update_missing_tainted_read':("d={}\nd.update({'cmd':request.args['x']})\nos.system(d['cmd'])", True),
 'update_shallow_nested_alias':("nested={'cmd':'safe'}\ns={'record':nested}\nd={}\nd.update(s)\nnested['cmd']=request.args['x']\nos.system(d['record']['cmd'])", True),
 'unpack_clean_field':("src={'cmd':request.args['x'],'safe':'safe'}\nd={**src}\nos.system(d['safe'])", False),
 'unpack_tainted_field':("src={'cmd':request.args['x'],'safe':'safe'}\nd={**src}\nos.system(d['cmd'])", True),
 'unpack_literal_clean_field':("d={**{'cmd':request.args['x'],'safe':'safe'}}\nos.system(d['safe'])", False),
 'unpack_rightmost_clean':("src={'cmd':request.args['x']}\nd={**src,'cmd':'safe'}\nos.system(d['cmd'])", False),
 'unpack_rightmost_taint':("src={'cmd':request.args['x']}\nd={'cmd':'safe',**src}\nos.system(d['cmd'])", True),
 'unpack_multiple_clean_last':("a={'cmd':request.args['x']}\nb={'cmd':'safe'}\nd={**a,**b}\nos.system(d['cmd'])", False),
 'unpack_multiple_taint_last':("a={'cmd':request.args['x']}\nb={'cmd':'safe'}\nd={**b,**a}\nos.system(d['cmd'])", True),
 'unpack_missing_key_keeps_previous':("a={'cmd':request.args['x']}\nb={'other':'safe'}\nd={**a,**b}\nos.system(d['cmd'])", True),
 'unpack_new_outer_object':("src={'cmd':request.args['x']}\nd={**src}\nd['cmd']='safe'\nos.system(src['cmd'])", True),
 'unpack_shallow_nested_alias':("nested={'cmd':'safe'}\ns={'record':nested}\nd={**s}\nnested['cmd']=request.args['x']\nos.system(d['record']['cmd'])", True),
 'unpack_unknown_hits_existing':("d={'cmd':'safe',**request.args}\nos.system(d['cmd'])", True),
 'unpack_unknown_then_explicit_clean':("d={**request.args,'cmd':'safe'}\nos.system(d['cmd'])", False),
 'literal_dynamic_key_hits_existing':("d={'cmd':'safe',request.args['k']:request.args['x']}\nos.system(d['cmd'])", True),
 'literal_multiple_dynamic_values_survive':("d={request.args['k']:request.args['x'],request.args['k2']:'safe'}\nos.system(d[request.args['key']])", True),
 'setdefault_present_clean_return':("d={'cmd':'safe'}\nr=d.setdefault('cmd',request.args['x'])\nos.system(r)", False),
 'setdefault_present_clean_store':("d={'cmd':'safe'}\nd.setdefault('cmd',request.args['x'])\nos.system(d['cmd'])", False),
 'setdefault_present_zero':("d={'cmd':0}\nr=d.setdefault('cmd',request.args['x'])\nos.system(r)", False),
 'setdefault_present_false':("d={'cmd':False}\nr=d.setdefault('cmd',request.args['x'])\nos.system(r)", False),
 'setdefault_present_none':("d={'cmd':None}\nr=d.setdefault('cmd',request.args['x'])\nos.system(r)", False),
 'setdefault_present_tainted':("d={'cmd':request.args['x']}\nr=d.setdefault('cmd','safe')\nos.system(r)", True),
 'setdefault_absent_tainted_return':("d={}\nr=d.setdefault('cmd',request.args['x'])\nos.system(r)", True),
 'setdefault_absent_tainted_store':("d={}\nd.setdefault('cmd',request.args['x'])\nos.system(d['cmd'])", True),
 'setdefault_absent_clean':("d={}\nr=d.setdefault('cmd','safe')\nos.system(r)", False),
 'setdefault_default_none':("d={}\nr=d.setdefault('cmd')\nos.system(r)", False),
 'setdefault_second_call_keeps_first':("d={}\nd.setdefault('cmd','safe')\nr=d.setdefault('cmd',request.args['x'])\nos.system(r)", False),
 'setdefault_alias_present':("d={'cmd':'safe'}\na=d\nr=a.setdefault('cmd',request.args['x'])\nos.system(r)", False),
 'setdefault_unknown_key_keeps_default':("d={'safe':'safe'}\nr=d.setdefault(request.args['key'],request.args['x'])\nos.system(r)", True),
 'setdefault_unknown_key_keeps_existing':("d={'cmd':request.args['x']}\nr=d.setdefault(request.args['key'],'safe')\nos.system(r)", True),
 'setdefault_existing_container':("d={'r':{'cmd':'safe'}}\nr=d.setdefault('r',request.args['x'])\nos.system(r['cmd'])", False),
 'setdefault_after_unknown_writer':("d={}\nexternal(d)\nr=d.setdefault('cmd',request.args['x'])\nos.system(r)", True),
 'setdefault_deleted_key':("d={'cmd':'safe'}\ndel d['cmd']\nr=d.setdefault('cmd',request.args['x'])\nos.system(r)", True),
 'setdefault_branch_not_must_present':("d={}\nif flag:\n d['cmd']='safe'\nr=d.setdefault('cmd',request.args['x'])\nos.system(r)", True),
 'setdefault_inside_branch_after_delete':("d={'cmd':'safe'}\nif flag:\n del d['cmd']\n nr=d.setdefault('cmd',request.args['x'])\n os.system(nr)", True),
}


def source(body):
    return 'import os\ndef f(request,flag=False):\n'+'\n'.join(' '+line for line in body.splitlines())+'\n'


class DictPrecisionTests(unittest.TestCase):
    def check_case(self, code, expected):
        for solver in ('rounds','worklist'):
            with self.subTest(solver=solver):
                e=CrossModuleTaintEngine(solver=solver)
                fs=e.analyze_source_code(code,file_path='sample.py')
                self.assertTrue(e.converged)
                self.assertEqual(any(f.cwe=='CWE-78' for f in fs),expected)

    def test_user_update_method_not_builtin(self):
        self.check_case('import os\nclass Box:\n def update(self,x):\n  os.system(x)\ndef f(request):\n b=Box()\n b.update(request.args["x"])\n',True)

    def test_user_setdefault_method_not_builtin(self):
        self.check_case('import os\nclass Box:\n def setdefault(self,key,x):\n  return x\ndef f(request):\n b=Box()\n os.system(b.setdefault("key",request.args["x"]))\n',True)

    def test_default_argument_is_eagerly_evaluated(self):
        self.check_case(source('d={"cmd":"safe"}\nd.setdefault("cmd",os.system(request.args["x"]))'),True)

    def test_literal_key_evaluated_before_value(self):
        self.check_case(source('x="safe"\nd={(x:=request.args["x"]):x}\nos.system(d[request.args["key"]])'),True)

    def test_cross_module_mapping(self):
        sources={'a.py':'def make(request):\n return {"cmd":request.args["x"],"safe":"safe"}\n',
                 'b.py':'import os\nfrom a import make\ndef f(request):\n src=make(request)\n d={**src}\n os.system(d["cmd"])\n'}
        for solver in ('rounds','worklist'):
            e=CrossModuleTaintEngine(solver=solver)
            self.assertTrue(any(f.cwe=='CWE-78' for f in e.analyze_sources(sources)))

    def test_new_solve_does_not_reuse_dict_provenance(self):
        e=CrossModuleTaintEngine()
        e.analyze_source_code(source('d={"cmd":"safe"}\nd.update({"cmd":request.args["x"]})'),file_path='sample.py')
        fs=e.analyze_source_code('import os\nclass B:\n def update(self,x):\n  os.system(x)\ndef f(request):\n B().update(request.args["x"])\n',file_path='sample.py')
        self.assertTrue(any(f.cwe=='CWE-78' for f in fs))

for name,(body,expected) in CASES.items():
    def _case(self,body=body,expected=expected):
        self.check_case(source(body),expected)
    setattr(DictPrecisionTests,'test_'+name,_case)
# The loop variable must not stay in the module namespace: pytest collects a
# bare module-level ``test`` as a test function and errors on its ``self``.
del _case, name, body, expected

if __name__=='__main__':
    unittest.main()
