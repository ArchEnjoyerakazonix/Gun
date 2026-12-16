import pytest

from security_auditor.evaluation.runners_t60 import CrossModuleEngineRunner


@pytest.mark.parametrize("condition", ["True", "False", "not False"])
@pytest.mark.parametrize("replace_input", [True, False])
def test_selected_binding(tmp_path, condition, replace_input):
    initial, replacement = "'fixed'", "input()"
    if replace_input:
        initial, replacement = replacement, initial
    branches = [f"(x := {replacement})", "None"]
    if condition == "False":
        branches.reverse()
    code = (f"x = {initial}\n"
            f"{branches[0]} if {condition} else {branches[1]}\n"
            "open(x)\n")
    path = tmp_path / "example.py"
    path.write_text(code)
    findings = CrossModuleEngineRunner().scan_file(str(path))
    assert bool(findings) == (not replace_input)
