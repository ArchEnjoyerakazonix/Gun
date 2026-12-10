"""A repo-defined predicate proves confinement by its body, never by its name.

chainlit rejected all five CWE-22 attempts with one helper::

    def is_path_inside(child_path: Path, parent_path: Path) -> bool:
        return parent_path.resolve() in child_path.resolve().parents

    @router.get("/public/{filename:path}")
    async def serve_public_file(filename: str):
        base_path = Path(public_dir)
        file_path = (base_path / filename).resolve()
        if not is_path_inside(file_path, base_path):
            raise HTTPException(status_code=400, detail="Invalid filename")
        return FileResponse(file_path)

The engine could not see through the call and reported the endpoint anyway.
CWE-22 is 40% of what a real repository scan emits, so this is the single
largest source of false positives we have measured.

The dangerous way to fix it is to trust the name ``is_path_inside``. Every
negative case below is a function with that exact name that proves nothing --
if any of them stops being reported, the fix has degenerated into suppression
by identifier.
"""
import os
import sys

import pytest


from security_auditor.analysis import CrossModuleTaintEngine


HELPER = (
    "from pathlib import Path\n"
    "def is_path_inside(child_path, parent_path):\n"
    "    return parent_path.resolve() in child_path.resolve().parents\n"
)

ENDPOINT = (
    "from fastapi import FastAPI, HTTPException\n"
    "from fastapi.responses import FileResponse\n"
    "app = FastAPI()\n"
    "PUBLIC = '/srv/public'\n"
)


def _cwes(src: str):
    engine = CrossModuleTaintEngine(assume_params_tainted=True)
    return {f.cwe for f in engine.analyze_source_code(src, file_path="app.py")}


# ------------------------------------------------------------------ positive

def test_chainlit_shape_is_not_reported():
    src = HELPER + ENDPOINT + (
        "@app.get('/public/{filename:path}')\n"
        "def serve(filename: str):\n"
        "    base_path = Path(PUBLIC)\n"
        "    file_path = (base_path / filename).resolve()\n"
        "    if not is_path_inside(file_path, base_path):\n"
        "        raise HTTPException(status_code=400)\n"
        "    return FileResponse(file_path)\n"
    )
    assert "CWE-22" not in _cwes(src)


def test_positive_form_of_the_same_guard_is_not_reported():
    # ``if guard(x, base): use(x)`` -- the confinement is proven on the true
    # branch instead of by a terminating false branch.
    src = HELPER + ENDPOINT + (
        "@app.get('/public/{filename:path}')\n"
        "def serve(filename: str):\n"
        "    base_path = Path(PUBLIC)\n"
        "    file_path = (base_path / filename).resolve()\n"
        "    if is_path_inside(file_path, base_path):\n"
        "        return FileResponse(file_path)\n"
        "    raise HTTPException(status_code=400)\n"
    )
    assert "CWE-22" not in _cwes(src)


def test_is_relative_to_body_is_also_a_proof():
    src = (
        "from pathlib import Path\n"
        "def is_path_inside(child_path, parent_path):\n"
        "    return child_path.resolve().is_relative_to(parent_path)\n"
    ) + ENDPOINT + (
        "@app.get('/public/{filename:path}')\n"
        "def serve(filename: str):\n"
        "    base_path = Path(PUBLIC)\n"
        "    file_path = (base_path / filename).resolve()\n"
        "    if not is_path_inside(file_path, base_path):\n"
        "        raise HTTPException(status_code=400)\n"
        "    return FileResponse(file_path)\n"
    )
    assert "CWE-22" not in _cwes(src)


# ------------------------------------------------------------------ negative
# Every one of these keeps the name and loses the proof.

def test_a_predicate_that_always_returns_true_proves_nothing():
    src = (
        "from pathlib import Path\n"
        "def is_path_inside(child_path, parent_path):\n"
        "    return True\n"
    ) + ENDPOINT + (
        "@app.get('/public/{filename:path}')\n"
        "def serve(filename: str):\n"
        "    base_path = Path(PUBLIC)\n"
        "    file_path = (base_path / filename).resolve()\n"
        "    if not is_path_inside(file_path, base_path):\n"
        "        raise HTTPException(status_code=400)\n"
        "    return FileResponse(file_path)\n"
    )
    assert "CWE-22" in _cwes(src)


def test_a_result_that_is_never_tested_proves_nothing():
    src = HELPER + ENDPOINT + (
        "@app.get('/public/{filename:path}')\n"
        "def serve(filename: str):\n"
        "    base_path = Path(PUBLIC)\n"
        "    file_path = (base_path / filename).resolve()\n"
        "    is_path_inside(file_path, base_path)\n"
        "    return FileResponse(file_path)\n"
    )
    assert "CWE-22" in _cwes(src)


def test_checking_one_path_and_opening_another_proves_nothing():
    src = HELPER + ENDPOINT + (
        "@app.get('/public/{filename:path}')\n"
        "def serve(filename: str, other: str):\n"
        "    base_path = Path(PUBLIC)\n"
        "    checked = (base_path / filename).resolve()\n"
        "    opened = (base_path / other).resolve()\n"
        "    if not is_path_inside(checked, base_path):\n"
        "        raise HTTPException(status_code=400)\n"
        "    return FileResponse(opened)\n"
    )
    assert "CWE-22" in _cwes(src)


def test_a_path_rebuilt_after_the_check_proves_nothing():
    src = HELPER + ENDPOINT + (
        "@app.get('/public/{filename:path}')\n"
        "def serve(filename: str, again: str):\n"
        "    base_path = Path(PUBLIC)\n"
        "    file_path = (base_path / filename).resolve()\n"
        "    if not is_path_inside(file_path, base_path):\n"
        "        raise HTTPException(status_code=400)\n"
        "    file_path = (base_path / again).resolve()\n"
        "    return FileResponse(file_path)\n"
    )
    assert "CWE-22" in _cwes(src)


def test_a_refusal_branch_that_falls_through_proves_nothing():
    # No raise and no return: execution reaches FileResponse either way, so the
    # check confines nothing.
    src = HELPER + ENDPOINT + (
        "import logging\n"
        "@app.get('/public/{filename:path}')\n"
        "def serve(filename: str):\n"
        "    base_path = Path(PUBLIC)\n"
        "    file_path = (base_path / filename).resolve()\n"
        "    if not is_path_inside(file_path, base_path):\n"
        "        logging.warning('suspicious path')\n"
        "    return FileResponse(file_path)\n"
    )
    assert "CWE-22" in _cwes(src)


def test_an_attacker_controlled_root_proves_nothing():
    # Confinement under a root the attacker also chooses is no confinement.
    src = HELPER + ENDPOINT + (
        "@app.get('/public/{filename:path}')\n"
        "def serve(filename: str, root: str):\n"
        "    base_path = Path(root)\n"
        "    file_path = (base_path / filename).resolve()\n"
        "    if not is_path_inside(file_path, base_path):\n"
        "        raise HTTPException(status_code=400)\n"
        "    return FileResponse(file_path)\n"
    )
    assert "CWE-22" in _cwes(src)


def test_the_arguments_in_the_wrong_order_prove_nothing():
    # is_path_inside(child, parent) called as (parent, child): what is proven
    # confined is the base, not the user's path.
    src = HELPER + ENDPOINT + (
        "@app.get('/public/{filename:path}')\n"
        "def serve(filename: str):\n"
        "    base_path = Path(PUBLIC)\n"
        "    file_path = (base_path / filename).resolve()\n"
        "    if not is_path_inside(base_path, file_path):\n"
        "        raise HTTPException(status_code=400)\n"
        "    return FileResponse(file_path)\n"
    )
    assert "CWE-22" in _cwes(src)
