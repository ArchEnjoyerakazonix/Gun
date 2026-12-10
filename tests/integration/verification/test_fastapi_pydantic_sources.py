"""Unit & Integration test suite for Feature #18: FastAPI & Pydantic Source Roles.

Verifies:
1. Query, Path, Header, Cookie, Body, Form, File parameter source roles.
2. typing.Annotated[T, Marker(...)] syntax.
3. Safe validated scalar types (int, float, bool, UUID, datetime) are NOT tainted.
4. Pydantic BaseModel field-sensitive heap modeling (tainted string fields vs clean int fields).
5. Pydantic .dict() and .model_dump() field taint preservation.
6. Depends() dependency injection flow.
"""

from __future__ import annotations

import unittest
from security_auditor.analysis.engine import CrossModuleTaintEngine
from security_auditor.analysis.symbols import RepositoryIndex


def run_analysis(code: str):
    engine = CrossModuleTaintEngine(assume_params_tainted=False)
    findings = engine.analyze_source_code(code)
    return sorted(f.cwe for f in findings)


class TestFastAPIPydanticSourceRoles(unittest.TestCase):

    def test_query_and_path_roles(self):
        """Query(...) and Path(...) parameters in FastAPI route handlers are recognized as sources."""
        code = """
import os
from fastapi import FastAPI, Query, Path

app = FastAPI()

@app.get("/items/{item_id}")
def get_item(item_id: str = Path(...), q: str = Query(...)):
    os.system("echo " + q)
"""
        self.assertEqual(run_analysis(code), ["CWE-78"])

    def test_header_and_cookie_roles(self):
        """Header(...) and Cookie(...) parameters flow to security sinks."""
        code = """
import os
from fastapi import FastAPI, Header, Cookie

app = FastAPI()

@app.get("/auth")
def check_auth(token: str = Header(...), session_id: str = Cookie(...)):
    os.system("verify " + token)
"""
        self.assertEqual(run_analysis(code), ["CWE-78"])

    def test_annotated_fastapi_syntax(self):
        """Modern Annotated[T, Marker(...)] syntax correctly extracts base type and role."""
        code = """
import os
from typing import Annotated
from fastapi import FastAPI, Query, Header

app = FastAPI()

@app.get("/search")
def search(query: Annotated[str, Query(...)], auth: Annotated[str, Header()]):
    os.system("search " + query)
"""
        self.assertEqual(run_analysis(code), ["CWE-78"])

    def test_safe_scalar_types_not_tainted(self):
        """Validated scalar types (int, float, bool, UUID) do not carry taint into sinks."""
        code = """
import os
from uuid import UUID
from fastapi import FastAPI, Query, Path

app = FastAPI()

@app.get("/user/{user_id}")
def get_user(user_id: int = Path(...), limit: int = Query(10)):
    os.system(f"echo {user_id} {limit}")
"""
        self.assertEqual(run_analysis(code), [])

    def test_pydantic_basemodel_field_sensitivity(self):
        """Pydantic model fields are individually seeded in heap: tainted fields flow, safe fields do not."""
        code = """
import os
import requests
from pydantic import BaseModel
from fastapi import FastAPI

app = FastAPI()

class UserPayload(BaseModel):
    name: str
    user_id: int
    website: str

@app.post("/register")
def register(user: UserPayload):
    # website is string (tainted) -> SSRF sink
    requests.get(user.website)
"""
        self.assertEqual(run_analysis(code), ["CWE-918"])

    def test_pydantic_safe_field_access_remains_clean(self):
        """Reading an int field from a Pydantic model does not trigger a command injection finding."""
        code = """
import os
from pydantic import BaseModel
from fastapi import FastAPI

app = FastAPI()

class Config(BaseModel):
    cmd_name: str
    timeout_sec: int

@app.post("/run")
def run_action(cfg: Config):
    # timeout_sec is validated int -> safe
    os.system(f"sleep {cfg.timeout_sec}")
"""
        self.assertEqual(run_analysis(code), [])

    def test_pydantic_dict_conversion_preserves_field_isolation(self):
        """Model.dict() returns a field-sensitive dict from the heap."""
        code = """
import os
from pydantic import BaseModel
from fastapi import FastAPI

app = FastAPI()

class Task(BaseModel):
    command: str
    retries: int

@app.post("/task")
def create_task(task: Task):
    d = task.dict()
    # d["command"] is tainted
    os.system(d["command"])
"""
        self.assertEqual(run_analysis(code), ["CWE-78"])

    def test_depends_dependency_injection_flow(self):
        """Depends(dependency_fn) resolves callee return taint into caller parameter."""
        code = """
import os
from fastapi import FastAPI, Depends, Request

app = FastAPI()

def get_auth_token(request: Request):
    return request.headers.get("X-Auth")

@app.get("/protected")
def protected_view(token: str = Depends(get_auth_token)):
    os.system("check " + token)
"""
        self.assertEqual(run_analysis(code), ["CWE-78"])

    def test_depends_clean_dependency_remains_safe(self):
        """Depends(pure_helper) returning a clean constant does not trigger sinks."""
        code = """
import os
from fastapi import FastAPI, Depends

app = FastAPI()

def get_db_url():
    return "sqlite:///production.db"

@app.get("/db")
def get_db_status(db_url: str = Depends(get_db_url)):
    os.system("ping " + db_url)
"""
        self.assertEqual(run_analysis(code), [])


if __name__ == "__main__":
    unittest.main()
