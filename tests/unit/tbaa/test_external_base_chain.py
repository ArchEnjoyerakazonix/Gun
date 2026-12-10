import pytest
import ast
from security_auditor.analysis.symbols import RepositoryIndex, ClassInfo, ModuleInfo

def build_test_index() -> RepositoryIndex:
    idx = RepositoryIndex()
    # Mock module
    tree = ast.Module(body=[], type_ignores=[])
    mod = ModuleInfo(
        name="myapp",
        file="myapp.py",
        tree=tree,
        imports={"BaseModel": "pydantic.BaseModel"}
    )
    # Child -> pydantic.BaseModel
    info_child = ClassInfo(
        fqn="myapp.Child",
        module="myapp",
        name="Child",
        node=ast.ClassDef(name="Child", bases=[], keywords=[], body=[], decorator_list=[]),
        file="myapp.py",
        bases=("BaseModel",),
        methods={}
    )
    # Sibling -> pydantic.BaseModel
    info_sibling = ClassInfo(
        fqn="myapp.Sibling",
        module="myapp",
        name="Sibling",
        node=ast.ClassDef(name="Sibling", bases=[], keywords=[], body=[], decorator_list=[]),
        file="myapp.py",
        bases=("BaseModel",),
        methods={}
    )
    # Unrelated -> (no bases, implicit object)
    info_unrelated = ClassInfo(
        fqn="myapp.Unrelated",
        module="myapp",
        name="Unrelated",
        node=ast.ClassDef(name="Unrelated", bases=[], keywords=[], body=[], decorator_list=[]),
        file="myapp.py",
        bases=(),
        methods={}
    )
    
    idx.modules = {"myapp": mod}
    idx.classes = {
        "myapp.Child": info_child,
        "myapp.Sibling": info_sibling,
        "myapp.Unrelated": info_unrelated
    }
    return idx

def test_external_base_chain_retains_unindexed_fqns():
    idx = build_test_index()
    
    chain_child = idx.base_chain("myapp.Child")
    assert chain_child == ["myapp.Child", "pydantic.BaseModel"], \
        "External FQNs (like pydantic.BaseModel) must not be silently dropped."
        
def test_no_implicit_object_ancestor_regression():
    idx = build_test_index()
    
    chain_unrelated = idx.base_chain("myapp.Unrelated")
    assert "builtins.object" not in chain_unrelated, \
        "Implicit 'object' must not be in base_chain to prevent false-positive intersections."
    assert "object" not in chain_unrelated, \
        "Implicit 'object' must not be in base_chain."
    assert chain_unrelated == ["myapp.Unrelated"]

def are_types_incompatible(type_a: str, type_b: str, repo_index: RepositoryIndex) -> bool:
    if type_a == type_b:
        return False
    
    chain_a = set(repo_index.base_chain(type_a))
    chain_b = set(repo_index.base_chain(type_b))
    
    if type_b in chain_a or type_a in chain_b:
        return False
        
    return True

def test_types_provably_incompatible():
    idx = build_test_index()
    
    # A) Upcast: Child vs BaseModel (False, they are compatible)
    assert are_types_incompatible("myapp.Child", "pydantic.BaseModel", idx) is False, \
        "Subtype vs Supertype MUST NOT be disjoint."
        
    # B) Sibling Leaf Classes: Child vs Sibling (True, they are disjoint under closed-world)
    assert are_types_incompatible("myapp.Child", "myapp.Sibling", idx) is True, \
        "Sibling leaf classes with a common external base MUST be disjoint under closed-world."
        
    # C) Unrelated (True, disjoint)
    assert are_types_incompatible("myapp.Child", "myapp.Unrelated", idx) is True

