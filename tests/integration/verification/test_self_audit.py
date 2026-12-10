"""Self-audit regression suite: scanning the scanner.

Each test pins a weakness that an adversarial audit of ``security_auditor``
itself found and that was then remediated. The identifiers (SA-00x) match the
findings table in ``ENTERPRISE_AUDIT_REPORT.md``.

* SA-001 CWE-22   E4 staging accepted absolute / ``..`` patch targets.
* SA-002 CWE-94   audited code executed with the parent environment intact
                  and no resource limits.
* SA-003 CWE-732  threat-intel opened SQLite read-write, creating a stray DB.
* SA-004 CWE-943  ``cve_id`` was interpolated into ``LIKE`` unescaped, so
                  ``%`` acted as a wildcard.
* SA-005 CWE-770  AdvisoryStore did an unbounded ``fetchall()`` and treated a
                  schema mismatch as "no advisories" (silent fail-open).
* SA-006          the analysis cache had no schema-migration path.
* SA-007          cache writes used a DEFERRED transaction, so two concurrent
                  CI writers could tear the manifest.
* SA-008          a corrupt cache file aborted the whole scan.

Run:  python -m unittest security_auditor.verification.test_self_audit -v
"""

from __future__ import annotations

import os
import sqlite3
import stat
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from security_auditor.analysis.incremental import _Cache
from security_auditor.analysis.supplychain import AdvisoryStore
from security_auditor.knowledge.threat_intel import lookup_exploitdb_incidents
from security_auditor.remediation.pipeline import PatchVerificationPipeline

MODULE_COLUMNS = ("path", "module_name", "mtime_ns", "size", "source_hash",
                  "ast_hash", "metadata")


def module_record(name: str = "m") -> dict:
    return {"module_name": name, "mtime_ns": 1, "size": 2,
            "source_hash": "a", "ast_hash": "b", "metadata": {}}


# ---------------------------------------------------------------- SA-001


class TestPatchTargetContainment(unittest.TestCase):
    """SA-001: the E4 staging root must be inescapable."""

    def setUp(self):
        self.contained = PatchVerificationPipeline._contained_path

    def test_rejects_absolute_path(self):
        with TemporaryDirectory() as base:
            with self.assertRaises(ValueError):
                self.contained(base, "/etc/passwd")

    def test_rejects_parent_traversal(self):
        with TemporaryDirectory() as base:
            for hostile in ("../escape.py", "../../etc/passwd",
                            "a/../../escape.py", ".."):
                with self.subTest(path=hostile):
                    with self.assertRaises(ValueError):
                        self.contained(base, hostile)

    def test_accepts_ordinary_relative_path(self):
        with TemporaryDirectory() as base:
            resolved = self.contained(base, "pkg/mod.py")
            root = os.path.realpath(base)
            self.assertTrue(resolved.startswith(root + os.sep))
            self.assertTrue(resolved.endswith(os.path.join("pkg", "mod.py")))

    def test_normalizes_redundant_segments_inside_root(self):
        with TemporaryDirectory() as base:
            resolved = self.contained(base, "pkg/./sub/../mod.py")
            self.assertTrue(resolved.startswith(os.path.realpath(base) + os.sep))


# ---------------------------------------------------------------- SA-002


class TestSandboxedExecution(unittest.TestCase):
    """SA-002: audited code runs with a scrubbed env and hard rlimits."""

    def test_environment_is_scrubbed(self):
        env = PatchVerificationPipeline._sandbox_env()
        self.assertEqual(env["PATH"], "/usr/bin:/bin")
        self.assertEqual(env["HOME"], "/nonexistent")
        self.assertEqual(env["NO_PROXY"], "*")
        self.assertEqual(env["PYTHONNOUSERSITE"], "1")
        for leaky in ("LD_PRELOAD", "LD_LIBRARY_PATH", "PYTHONSTARTUP",
                      "HTTP_PROXY", "AWS_SECRET_ACCESS_KEY"):
            self.assertNotIn(leaky, env)

    def test_limits_hook_is_callable(self):
        pipeline = PatchVerificationPipeline(timeout=5)
        self.assertTrue(callable(pipeline._sandbox_limits()))

    @unittest.skipUnless(sys.platform.startswith("linux"),
                         "rlimit enforcement is POSIX-specific")
    def test_file_size_limit_is_enforced_in_child(self):
        """A scanned module cannot fill the CI disk."""
        pipeline = PatchVerificationPipeline(timeout=30,
                                            max_file_bytes=256 * 1024)
        with TemporaryDirectory() as workspace:
            script = Path(workspace) / "greedy.py"
            script.write_text(
                "open('big.bin','wb').write(b'x' * (8 * 1024 * 1024))\n",
                encoding="utf-8")
            completed = pipeline._run_sandboxed(
                [sys.executable, "-I", "-S", "-E", str(script)], workspace)
            self.assertNotEqual(completed.returncode, 0)
            produced = Path(workspace) / "big.bin"
            if produced.exists():
                self.assertLessEqual(produced.stat().st_size, 1024 * 1024)

    @unittest.skipUnless(sys.platform.startswith("linux"),
                         "rlimit enforcement is POSIX-specific")
    def test_child_cannot_read_parent_secrets_from_env(self):
        pipeline = PatchVerificationPipeline(timeout=30)
        os.environ["SA_SELF_AUDIT_SECRET"] = "leaked-token"
        try:
            with TemporaryDirectory() as workspace:
                script = Path(workspace) / "peek.py"
                script.write_text(
                    "import os\n"
                    "print(os.environ.get('SA_SELF_AUDIT_SECRET', 'ABSENT'))\n",
                    encoding="utf-8")
                completed = pipeline._run_sandboxed(
                    [sys.executable, "-I", "-S", "-E", str(script)], workspace)
                self.assertIn("ABSENT", completed.stdout)
                self.assertNotIn("leaked-token", completed.stdout)
        finally:
            os.environ.pop("SA_SELF_AUDIT_SECRET", None)


# ------------------------------------------------------- SA-003 / SA-004


class TestThreatIntelSqlHardening(unittest.TestCase):

    @staticmethod
    def _seed(path: Path) -> None:
        conn = sqlite3.connect(str(path))
        conn.execute("CREATE TABLE exploitdb_cases (edb_id TEXT, "
                     "description TEXT, platform TEXT, file_path TEXT, "
                     "cve_id TEXT)")
        conn.executemany(
            "INSERT INTO exploitdb_cases VALUES (?,?,?,?,?)",
            [("1", "a", "linux", "a.py", "CVE-2021-44228"),
             ("2", "b", "linux", "b.py", "CVE-2022-22965"),
             ("3", "c", "win", "c.py", "CVE-2023-1234")])
        conn.commit()
        conn.close()

    def test_missing_database_is_not_created(self):
        """SA-003: a read must never materialize a new database file."""
        with TemporaryDirectory() as directory:
            absent = Path(directory) / "nope.sqlite"
            self.assertEqual(lookup_exploitdb_incidents("CVE-2021-44228",
                                                        str(absent)), [])
            self.assertFalse(absent.exists())

    def test_read_only_database_is_usable(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "intel.sqlite"
            self._seed(path)
            os.chmod(path, stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)
            try:
                rows = lookup_exploitdb_incidents("CVE-2021-44228", str(path))
            finally:
                os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
            self.assertEqual([r["edb_id"] for r in rows], ["1"])

    def test_like_wildcards_are_escaped(self):
        """SA-004: ``%`` and ``_`` must be literals, not wildcards."""
        with TemporaryDirectory() as directory:
            path = Path(directory) / "intel.sqlite"
            self._seed(path)
            self.assertEqual(lookup_exploitdb_incidents("%", str(path)), [])
            self.assertEqual(lookup_exploitdb_incidents("%CVE%", str(path)), [])
            self.assertEqual(
                lookup_exploitdb_incidents("CVE-2021-4423_", str(path)), [])
            self.assertEqual(
                [r["edb_id"] for r in
                 lookup_exploitdb_incidents("CVE-2022-22965", str(path))],
                ["2"])

    def test_empty_identifier_short_circuits(self):
        self.assertEqual(lookup_exploitdb_incidents("", None), [])


# ---------------------------------------------------------------- SA-005


class TestAdvisoryStoreHardening(unittest.TestCase):

    def test_directory_is_not_a_database(self):
        with TemporaryDirectory() as directory:
            store = AdvisoryStore(directory)
            self.assertFalse(store.available)
            self.assertEqual(store.advisories_for(["flask"]), [])

    def test_partial_schema_reports_error_instead_of_failing_open(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "cases.sqlite"
            conn = sqlite3.connect(str(path))
            conn.execute("CREATE TABLE security_cases "
                         "(case_id TEXT, severity TEXT)")
            conn.commit()
            conn.close()
            store = AdvisoryStore(str(path))
            self.assertTrue(store.available)
            self.assertEqual(store.advisories_for(["flask"]), [])
            self.assertIsNotNone(store.schema_error)
            self.assertIn("missing column", store.schema_error)

    def test_row_ceiling_is_configurable_and_applied(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "cases.sqlite"
            conn = sqlite3.connect(str(path))
            conn.execute(
                "CREATE TABLE security_cases (case_id TEXT, "
                "identifiers_json TEXT, severity TEXT, cisa_kev_listed INT, "
                "affected_packages_json TEXT, vulnerable_revisions_json TEXT, "
                "sinks_json TEXT)")
            conn.executemany(
                "INSERT INTO security_cases VALUES (?,?,?,?,?,?,?)",
                [("c%d" % i, '["CVE-2020-0001"]', "HIGH", 0,
                  '[{"name": "flask"}]', "[]", "[]") for i in range(50)])
            conn.commit()
            conn.close()
            store = AdvisoryStore(str(path), max_rows=5)
            self.assertEqual(store.max_rows, 5)
            self.assertLessEqual(len(store.advisories_for(["flask"])), 5)
            self.assertIsNone(store.schema_error)

    def test_default_row_ceiling_is_bounded(self):
        self.assertIsInstance(AdvisoryStore.DEFAULT_MAX_ROWS, int)
        self.assertGreater(AdvisoryStore.DEFAULT_MAX_ROWS, 0)


# ------------------------------------------------- SA-006 / 007 / 008


class TestCacheHardening(unittest.TestCase):

    def test_stale_table_shape_is_migrated(self):
        """SA-006: an incompatible cache is rebuilt, never trusted."""
        with TemporaryDirectory() as directory:
            path = Path(directory) / "cache.sqlite3"
            conn = sqlite3.connect(str(path))
            conn.execute("CREATE TABLE modules (path TEXT PRIMARY KEY)")
            conn.execute("CREATE TABLE kv (key TEXT PRIMARY KEY, value TEXT)")
            conn.commit()
            conn.close()

            cache = _Cache(path)
            try:
                self.assertIsNotNone(cache.degraded)
                cols = {row[1] for row in
                        cache.db.execute("PRAGMA table_info(modules)")}
                for column in MODULE_COLUMNS:
                    self.assertIn(column, cols)
                self.assertTrue(cache.replace({"meta": {"schema": 3}},
                                              {"a.py": module_record()}))
                self.assertEqual(cache.get_json("table_version", None),
                                 _Cache.TABLE_VERSION)
            finally:
                cache.close()

    def test_corrupt_cache_is_recovered_not_fatal(self):
        """SA-008: a truncated or foreign file must not abort the scan."""
        with TemporaryDirectory() as directory:
            path = Path(directory) / "cache.sqlite3"
            path.write_bytes(b"this is definitely not a sqlite database\n" * 8)

            cache = _Cache(path)
            try:
                self.assertIsNotNone(cache.degraded)
                self.assertTrue(cache.replace({"meta": {"schema": 3}},
                                              {"a.py": module_record()}))
                self.assertEqual(cache.get_json("meta", {}), {"schema": 3})
            finally:
                cache.close()

    def test_write_is_atomic_and_lost_race_is_not_fatal(self):
        """SA-007: a concurrent writer gets False, never a torn manifest."""
        with TemporaryDirectory() as directory:
            path = Path(directory) / "cache.sqlite3"
            cache = _Cache(path)
            rival = None
            try:
                self.assertTrue(cache.replace({"meta": {"round": 1}},
                                              {"a.py": module_record("a")}))

                # Simulate a rival CI job holding the write lock.
                cache.db.execute("PRAGMA busy_timeout=100")
                rival = sqlite3.connect(str(path), timeout=5.0,
                                        isolation_level=None)
                rival.execute("PRAGMA busy_timeout=100")
                rival.execute("BEGIN EXCLUSIVE")

                self.assertFalse(cache.replace({"meta": {"round": 2}},
                                               {"b.py": module_record("b")}))
                self.assertIsNotNone(cache.degraded)

                rival.execute("ROLLBACK")
                rival.close()
                rival = None

                # The committed value survived the failed write untouched...
                self.assertEqual(cache.get_json("meta", {}), {"round": 1})
                self.assertEqual(list(cache.modules()), ["a.py"])
                # ...and the writer recovers once the lock clears.
                self.assertTrue(cache.replace({"meta": {"round": 3}},
                                              {"b.py": module_record("b")}))
                self.assertEqual(cache.get_json("meta", {}), {"round": 3})
            finally:
                if rival is not None:
                    rival.close()
                cache.close()

    def test_healthy_cache_reports_no_degradation(self):
        with TemporaryDirectory() as directory:
            cache = _Cache(Path(directory) / "cache.sqlite3")
            try:
                self.assertIsNone(cache.degraded)
                self.assertTrue(cache.replace({}, {}))
            finally:
                cache.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
