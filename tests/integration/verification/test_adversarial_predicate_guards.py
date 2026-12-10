"""Adversarial stress tests for Milestone 1 Branch Predicate Refinement.

Tested dimensions:
- Complex Boolean Expressions (conjunctions, disjunctions, negations, comparisons)
- Multiple Branch Conditions (if/elif/else chains, unvalidated fallbacks)
- Variable Reassignment in Guarded Branches (fresh taint, constants, aliasing, loops)
- Guard Clauses and Control Flow Termination (return, raise, nested ifs, non-terminating)
- Match/Case Guard Refinement with Tainted Subjects (patterns, mappings, sequences)
- Cross-CWE Differentiation and SSRF (CWE-601/918 suppressed; CWE-78/89/22/94 active)
- Interprocedural Guard Refinement and Control Flow Joins
"""

from __future__ import annotations

import unittest

try:
    from security_auditor.analysis import CrossModuleTaintEngine
except ModuleNotFoundError:
    from security_auditor.analysis import CrossModuleTaintEngine


def cwes(code: str, **kwargs) -> list[str]:
    engine = CrossModuleTaintEngine(**kwargs)
    return sorted({f.cwe for f in engine.analyze_source_code(code)})


def findings(code: str, **kwargs):
    engine = CrossModuleTaintEngine(**kwargs)
    return list(engine.analyze_source_code(code))


class TestAdversarialPredicateGuards(unittest.TestCase):

    # =========================================================================
    # Category A: Complex Boolean Expressions
    # =========================================================================

    def test_a1_and_conjunction_with_flag_safe(self):
        code = (
            "from django.utils.http import is_safe_url\n"
            "from django.shortcuts import redirect\n"
            "def view(request, flag):\n"
            "    u = request.GET.get('u')\n"
            "    if is_safe_url(u) and not flag:\n"
            "        return redirect(u)\n"
            "    return redirect('/')\n"
        )
        self.assertEqual(cwes(code), [])

    def test_a2_and_conjunction_with_other_condition_safe(self):
        code = (
            "from django.utils.http import url_has_allowed_host_and_scheme\n"
            "from django.shortcuts import redirect\n"
            "def view(request, val):\n"
            "    u = request.GET.get('u')\n"
            "    if val > 0 and url_has_allowed_host_and_scheme(u, allowed_hosts={'example.com'}):\n"
            "        return redirect(u)\n"
            "    return redirect('/')\n"
        )
        self.assertEqual(cwes(code), [])

    def test_a3_and_conjunction_both_urls_safe(self):
        code = (
            "from django.utils.http import is_safe_url\n"
            "from django.shortcuts import redirect\n"
            "def view(request):\n"
            "    u1 = request.GET.get('u1')\n"
            "    u2 = request.GET.get('u2')\n"
            "    if is_safe_url(u1) and is_safe_url(u2):\n"
            "        redirect(u1)\n"
            "        return redirect(u2)\n"
            "    return redirect('/')\n"
        )
        self.assertEqual(cwes(code), [])

    def test_a4_double_negation_safe(self):
        code = (
            "from django.utils.http import is_safe_url\n"
            "from django.shortcuts import redirect\n"
            "def view(request):\n"
            "    u = request.GET.get('u')\n"
            "    if not (not is_safe_url(u)):\n"
            "        return redirect(u)\n"
            "    return redirect('/')\n"
        )
        self.assertEqual(cwes(code), [])

    def test_a5_triple_negation_vulnerable(self):
        code = (
            "from django.utils.http import is_safe_url\n"
            "from django.shortcuts import redirect\n"
            "def view(request):\n"
            "    u = request.GET.get('u')\n"
            "    if not (not (not is_safe_url(u))):\n"
            "        return redirect(u)\n"
            "    return redirect('/')\n"
        )
        self.assertEqual(cwes(code), ["CWE-601"])

    def test_a6_or_disjunction_true_branch_vulnerable(self):
        code = (
            "from django.utils.http import is_safe_url\n"
            "from django.shortcuts import redirect\n"
            "def view(request, flag):\n"
            "    u = request.GET.get('u')\n"
            "    if is_safe_url(u) or flag:\n"
            "        return redirect(u)\n"
            "    return redirect('/')\n"
        )
        self.assertEqual(cwes(code), ["CWE-601"])

    def test_a7_or_disjunction_two_urls_vulnerable(self):
        code = (
            "from django.utils.http import is_safe_url\n"
            "from django.shortcuts import redirect\n"
            "def view(request):\n"
            "    u1 = request.GET.get('u1')\n"
            "    u2 = request.GET.get('u2')\n"
            "    if is_safe_url(u1) or is_safe_url(u2):\n"
            "        return redirect(u1)\n"
            "    return redirect('/')\n"
        )
        self.assertEqual(cwes(code), ["CWE-601"])

    def test_a8_demorgan_guard_clause_safe(self):
        code = (
            "from django.utils.http import is_safe_url\n"
            "from django.shortcuts import redirect\n"
            "def view(request):\n"
            "    u1 = request.GET.get('u1')\n"
            "    u2 = request.GET.get('u2')\n"
            "    if not (is_safe_url(u1) and is_safe_url(u2)):\n"
            "        return redirect('/')\n"
            "    redirect(u1)\n"
            "    return redirect(u2)\n"
        )
        self.assertEqual(cwes(code), [])

    def test_a9_demorgan_or_not_guard_clause_safe(self):
        code = (
            "from django.utils.http import is_safe_url\n"
            "from django.shortcuts import redirect\n"
            "def view(request):\n"
            "    u1 = request.GET.get('u1')\n"
            "    u2 = request.GET.get('u2')\n"
            "    if not is_safe_url(u1) or not is_safe_url(u2):\n"
            "        return redirect('/')\n"
            "    redirect(u1)\n"
            "    return redirect(u2)\n"
        )
        self.assertEqual(cwes(code), [])

    def test_a10_comparison_operators_safe_and_vulnerable(self):
        code_eq_true = (
            "from django.utils.http import is_safe_url\n"
            "from django.shortcuts import redirect\n"
            "def view(request):\n"
            "    u = request.GET.get('u')\n"
            "    if is_safe_url(u) == True:\n"
            "        return redirect(u)\n"
        )
        self.assertEqual(cwes(code_eq_true), [])

        code_neq_false = (
            "from django.utils.http import is_safe_url\n"
            "from django.shortcuts import redirect\n"
            "def view(request):\n"
            "    u = request.GET.get('u')\n"
            "    if is_safe_url(u) != False:\n"
            "        return redirect(u)\n"
        )
        self.assertEqual(cwes(code_neq_false), [])

        code_is_not_false = (
            "from django.utils.http import is_safe_url\n"
            "from django.shortcuts import redirect\n"
            "def view(request):\n"
            "    u = request.GET.get('u')\n"
            "    if is_safe_url(u) is not False:\n"
            "        return redirect(u)\n"
        )
        self.assertEqual(cwes(code_is_not_false), [])

        code_eq_false_vulnerable = (
            "from django.utils.http import is_safe_url\n"
            "from django.shortcuts import redirect\n"
            "def view(request):\n"
            "    u = request.GET.get('u')\n"
            "    if is_safe_url(u) == False:\n"
            "        return redirect(u)\n"
        )
        self.assertEqual(cwes(code_eq_false_vulnerable), ["CWE-601"])

        code_left_constant = (
            "from django.utils.http import is_safe_url\n"
            "from django.shortcuts import redirect\n"
            "def view(request):\n"
            "    u = request.GET.get('u')\n"
            "    if True == is_safe_url(u):\n"
            "        return redirect(u)\n"
        )
        self.assertEqual(cwes(code_left_constant), [])

    # =========================================================================
    # Category B: Multiple Branch Conditions (if/elif/else)
    # =========================================================================

    def test_b1_elif_guarded_safe(self):
        code = (
            "from django.utils.http import is_safe_url\n"
            "from django.shortcuts import redirect\n"
            "def view(request, mode):\n"
            "    u = request.GET.get('u')\n"
            "    if mode == 'home':\n"
            "        return redirect('/')\n"
            "    elif is_safe_url(u):\n"
            "        return redirect(u)\n"
            "    else:\n"
            "        return redirect('/')\n"
        )
        self.assertEqual(cwes(code), [])

    def test_b2_elif_guarded_else_vulnerable(self):
        code = (
            "from django.utils.http import is_safe_url\n"
            "from django.shortcuts import redirect\n"
            "def view(request, mode):\n"
            "    u = request.GET.get('u')\n"
            "    if mode == 'home':\n"
            "        return redirect('/')\n"
            "    elif is_safe_url(u):\n"
            "        return redirect('/')\n"
            "    else:\n"
            "        return redirect(u)\n"
        )
        self.assertEqual(cwes(code), ["CWE-601"])

    def test_b3_multiple_elif_chains_with_merge_safe(self):
        code = (
            "from django.utils.http import is_safe_url\n"
            "from django.shortcuts import redirect\n"
            "def view(request, mode):\n"
            "    u = request.GET.get('u')\n"
            "    if mode == 1:\n"
            "        dest = '/home'\n"
            "    elif mode == 2 and is_safe_url(u):\n"
            "        dest = u\n"
            "    elif is_safe_url(u):\n"
            "        dest = u\n"
            "    else:\n"
            "        dest = '/default'\n"
            "    return redirect(dest)\n"
        )
        self.assertEqual(cwes(code), [])

    def test_b4_multiple_elif_chains_with_single_unvalidated_path_vulnerable(self):
        code = (
            "from django.utils.http import is_safe_url\n"
            "from django.shortcuts import redirect\n"
            "def view(request, mode):\n"
            "    u = request.GET.get('u')\n"
            "    if mode == 1:\n"
            "        dest = '/home'\n"
            "    elif mode == 2:\n"
            "        dest = u  # unvalidated!\n"
            "    elif is_safe_url(u):\n"
            "        dest = u\n"
            "    else:\n"
            "        dest = '/default'\n"
            "    return redirect(dest)\n"
        )
        self.assertEqual(cwes(code), ["CWE-601"])

    # =========================================================================
    # Category C: Variable Reassignment in Guarded Branches
    # =========================================================================

    def test_c1_reassignment_with_fresh_taint_vulnerable(self):
        code = (
            "from django.utils.http import is_safe_url\n"
            "from django.shortcuts import redirect\n"
            "def view(request):\n"
            "    u = request.GET.get('u')\n"
            "    if is_safe_url(u):\n"
            "        u = request.GET.get('other')\n"
            "        return redirect(u)\n"
        )
        self.assertEqual(cwes(code), ["CWE-601"])

    def test_c2_reassignment_with_clean_constant_safe(self):
        code = (
            "from django.utils.http import is_safe_url\n"
            "from django.shortcuts import redirect\n"
            "def view(request):\n"
            "    u = request.GET.get('u')\n"
            "    if is_safe_url(u):\n"
            "        u = '/clean'\n"
            "        return redirect(u)\n"
        )
        self.assertEqual(cwes(code), [])

    def test_c3_aliasing_prior_to_reassignment_safe(self):
        code = (
            "from django.utils.http import is_safe_url\n"
            "from django.shortcuts import redirect\n"
            "def view(request):\n"
            "    u = request.GET.get('u')\n"
            "    if is_safe_url(u):\n"
            "        safe_dest = u\n"
            "        u = request.GET.get('other')\n"
            "        return redirect(safe_dest)\n"
        )
        self.assertEqual(cwes(code), [])

    def test_c4_reassignment_in_post_guard_clause_vulnerable(self):
        code = (
            "from django.utils.http import is_safe_url\n"
            "from django.shortcuts import redirect\n"
            "def view(request):\n"
            "    u = request.GET.get('u')\n"
            "    if not is_safe_url(u):\n"
            "        return redirect('/')\n"
            "    u = request.GET.get('other')\n"
            "    return redirect(u)\n"
        )
        self.assertEqual(cwes(code), ["CWE-601"])

    def test_c5_reassignment_in_loop_inside_guard_vulnerable(self):
        code = (
            "from django.utils.http import is_safe_url\n"
            "from django.shortcuts import redirect\n"
            "def view(request):\n"
            "    u = request.GET.get('u')\n"
            "    if is_safe_url(u):\n"
            "        for x in request.GET:\n"
            "            u = x\n"
            "        return redirect(u)\n"
        )
        self.assertEqual(cwes(code), ["CWE-601"])

    # =========================================================================
    # Category D: Guard Clauses & Control Flow Termination
    # =========================================================================

    def test_d1_non_terminating_guard_logger_vulnerable(self):
        code = (
            "import logging\n"
            "from django.utils.http import is_safe_url\n"
            "from django.shortcuts import redirect\n"
            "def view(request):\n"
            "    u = request.GET.get('u')\n"
            "    if not is_safe_url(u):\n"
            "        logging.warning('malicious url attempted')\n"
            "    return redirect(u)\n"
        )
        self.assertEqual(cwes(code), ["CWE-601"])

    def test_d2_nested_if_both_terminate_safe(self):
        code = (
            "from django.utils.http import is_safe_url\n"
            "from django.shortcuts import redirect\n"
            "def view(request, debug):\n"
            "    u = request.GET.get('u')\n"
            "    if not is_safe_url(u):\n"
            "        if debug:\n"
            "            raise ValueError('bad url')\n"
            "        else:\n"
            "            return redirect('/')\n"
            "    return redirect(u)\n"
        )
        self.assertEqual(cwes(code), [])

    def test_d3_nested_if_one_does_not_terminate_vulnerable(self):
        code = (
            "import logging\n"
            "from django.utils.http import is_safe_url\n"
            "from django.shortcuts import redirect\n"
            "def view(request, debug):\n"
            "    u = request.GET.get('u')\n"
            "    if not is_safe_url(u):\n"
            "        if debug:\n"
            "            return redirect('/')\n"
            "        else:\n"
            "            logging.warn('continuing anyway')\n"
            "    return redirect(u)\n"
        )
        self.assertEqual(cwes(code), ["CWE-601"])

    def test_d4_inverted_guard_early_return_post_block_vulnerable(self):
        code = (
            "from django.utils.http import is_safe_url\n"
            "from django.shortcuts import redirect\n"
            "def view(request):\n"
            "    u = request.GET.get('u')\n"
            "    if is_safe_url(u):\n"
            "        return redirect(u)\n"
            "    return redirect(u)\n"
        )
        self.assertEqual(cwes(code), ["CWE-601"])

    # =========================================================================
    # Category E: Match / Case Guard Refinement
    # =========================================================================

    def test_e1_match_subject_guarded_safe(self):
        code = (
            "from django.utils.http import is_safe_url\n"
            "from django.shortcuts import redirect\n"
            "def view(request):\n"
            "    u = request.GET.get('u')\n"
            "    match u:\n"
            "        case val if is_safe_url(val):\n"
            "            return redirect(val)\n"
            "        case _:\n"
            "            return redirect('/')\n"
        )
        self.assertEqual(cwes(code), [])

    def test_e2_match_subject_unguarded_vulnerable(self):
        code = (
            "from django.utils.http import is_safe_url\n"
            "from django.shortcuts import redirect\n"
            "def view(request):\n"
            "    u = request.GET.get('u')\n"
            "    match u:\n"
            "        case val:\n"
            "            return redirect(val)\n"
        )
        self.assertEqual(cwes(code), ["CWE-601"])

    def test_e3_match_subject_inverted_guard_vulnerable(self):
        code = (
            "from django.utils.http import is_safe_url\n"
            "from django.shortcuts import redirect\n"
            "def view(request):\n"
            "    u = request.GET.get('u')\n"
            "    match u:\n"
            "        case val if not is_safe_url(val):\n"
            "            return redirect(val)\n"
            "        case _:\n"
            "            return redirect('/')\n"
        )
        self.assertEqual(cwes(code), ["CWE-601"])

    def test_e4_match_sequence_destructuring_guarded_safe(self):
        code = (
            "from django.utils.http import is_safe_url\n"
            "from django.shortcuts import redirect\n"
            "def view(request):\n"
            "    items = [request.GET.get('u'), 'unused']\n"
            "    match items:\n"
            "        case [target, _] if is_safe_url(target):\n"
            "            return redirect(target)\n"
            "        case _:\n"
            "            return redirect('/')\n"
        )
        self.assertEqual(cwes(code), [])

    def test_e5_match_mapping_destructuring_guarded_safe(self):
        code = (
            "from django.utils.http import is_safe_url\n"
            "from django.shortcuts import redirect\n"
            "def view(request):\n"
            "    payload = {'url': request.GET.get('u')}\n"
            "    match payload:\n"
            "        case {'url': target} if is_safe_url(target):\n"
            "            return redirect(target)\n"
            "        case _:\n"
            "            return redirect('/')\n"
        )
        self.assertEqual(cwes(code), [])

    # =========================================================================
    # Category F: Cross-CWE Sinks & Interprocedural Propagation
    # =========================================================================

    def test_f1_command_injection_remains_active(self):
        code = (
            "import os\n"
            "from django.utils.http import is_safe_url\n"
            "def view(request):\n"
            "    cmd = request.GET.get('cmd')\n"
            "    if is_safe_url(cmd):\n"
            "        os.system(cmd)\n"
        )
        self.assertEqual(cwes(code), ["CWE-78"])

    def test_f2_sql_injection_remains_active(self):
        code = (
            "import sqlite3\n"
            "from django.utils.http import is_safe_url\n"
            "def view(request):\n"
            "    q = request.GET.get('q')\n"
            "    db = sqlite3.connect('db.sqlite')\n"
            "    if is_safe_url(q):\n"
            "        db.cursor().execute(q)\n"
        )
        self.assertEqual(cwes(code), ["CWE-89"])

    def test_f3_path_traversal_remains_active(self):
        code = (
            "from django.utils.http import is_safe_url\n"
            "def view(request):\n"
            "    p = request.GET.get('p')\n"
            "    if is_safe_url(p):\n"
            "        open(p, 'r')\n"
        )
        self.assertEqual(cwes(code), ["CWE-22"])

    def test_f4_code_eval_remains_active(self):
        code = (
            "from django.utils.http import is_safe_url\n"
            "def view(request):\n"
            "    expr = request.GET.get('expr')\n"
            "    if is_safe_url(expr):\n"
            "        eval(expr)\n"
        )
        self.assertEqual(cwes(code), ["CWE-94"])

    def test_f5_ssrf_suppressed_on_validated_url(self):
        code = (
            "import requests\n"
            "from django.utils.http import is_safe_url\n"
            "def view(request):\n"
            "    u = request.GET.get('u')\n"
            "    if is_safe_url(u):\n"
            "        return requests.get(u)\n"
        )
        self.assertEqual(cwes(code), [])

    def test_f6_interprocedural_helper_validation_safe(self):
        code = (
            "from django.utils.http import is_safe_url\n"
            "from django.shortcuts import redirect\n"
            "def sanitize_url(raw):\n"
            "    if is_safe_url(raw):\n"
            "        return raw\n"
            "    return '/'\n"
            "def view(request):\n"
            "    u = request.GET.get('u')\n"
            "    safe_u = sanitize_url(u)\n"
            "    return redirect(safe_u)\n"
        )
        self.assertEqual(cwes(code), [])

    def test_f7_interprocedural_helper_leaky_fallback_vulnerable(self):
        code = (
            "from django.utils.http import is_safe_url\n"
            "from django.shortcuts import redirect\n"
            "def sanitize_url(raw):\n"
            "    if is_safe_url(raw):\n"
            "        return raw\n"
            "    return raw\n"
            "def view(request):\n"
            "    u = request.GET.get('u')\n"
            "    leaky_u = sanitize_url(u)\n"
            "    return redirect(leaky_u)\n"
        )
        self.assertEqual(cwes(code), ["CWE-601"])


if __name__ == "__main__":
    unittest.main()
