"""CWE-89 recall: graph-database query injection (Cypher / graph queries).

``graph.query(...)`` / ``graph.execute_query(...)`` on a graph-DB client
(Neo4j / Kuzu / Arango / langchain ``Neo4jGraph``) runs an attacker-influenceable
query -- the modern RAG pattern where an LLM-generated Cypher string reaches the
graph (``self.graph.query(generated_cypher)``). Modelled as CWE-89-class and
fired source-agnostically when the query argument is non-constant.

Precision boundary: only a *graph-shaped* receiver name matches (so a plain
``session.query(...)`` ORM builder or ``obj.query(...)`` stays clean), and a
constant query is never flagged.

Grounded in a real CVE: langchain GraphCypherQAChain (GHSA-45pg-36p6-83v9 /
CVE-2024-8309), ``self.graph.query(generated_cypher)``.
"""
import os
import sys

import pytest


from security_auditor.analysis import CrossModuleTaintEngine


def cwes(src: str):
    engine = CrossModuleTaintEngine()
    return {f.cwe for f in engine.analyze_source_code(src, file_path="t.py")}


# --------------------------------------------------------------- recall (flag)

def test_graph_query_llm_variable_flags():
    # The langchain shape: a computed (LLM-generated) cypher string, a bare var.
    src = (
        "class C:\n"
        "    def run(self, inputs):\n"
        "        generated = self.chain.run(inputs)\n"
        "        return self.graph.query(generated)\n"
    )
    assert "CWE-89" in cwes(src)


def test_graph_query_fstring_flags():
    src = "def f(graph, name):\n    return graph.query(f'MATCH (n) WHERE n.x = {name}')\n"
    assert "CWE-89" in cwes(src)


def test_graph_execute_query_concat_flags():
    src = "def f(neo4j_client, x):\n    return neo4j_client.execute_query('MATCH ' + x)\n"
    assert "CWE-89" in cwes(src)


# --------------------------------------------------------------- precision (clean)

def test_graph_query_constant_is_clean():
    assert "CWE-89" not in cwes("def f(graph):\n    return graph.query('MATCH (n) RETURN n')\n")


def test_sqlalchemy_session_query_is_clean():
    # session.query(Model) is an ORM query BUILDER, not a raw sink -- "session"
    # is not a graph receiver and .query is not a raw-execute tail.
    src = "def f(session, model, x):\n    return session.query(model).filter_by(id=x)\n"
    assert "CWE-89" not in cwes(src)


def test_non_graph_receiver_query_is_clean():
    src = "def f(client, x):\n    return client.query(x)\n"
    assert "CWE-89" not in cwes(src)


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
