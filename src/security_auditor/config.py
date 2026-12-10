"""Installed resources and user-owned writable directories."""
import os
from pathlib import Path

PACKAGE_ROOT = Path(__file__).resolve().parent
RESOURCE_ROOT = PACKAGE_ROOT / "resources"
PROJECT_ROOT = Path(os.environ.get("GUN_PROJECT_ROOT", Path.cwd())).resolve()
CORPORA_ROOT = Path(os.environ.get("GUN_CORPORA_DIR", PROJECT_ROOT / "benchmarks" / "corpora"))
DEFAULT_DATA_DIR = Path(os.environ.get(
    "SECURITY_AUDITOR_DATA_DIR",
    Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share")) / "gun",
))
STATE_DIR = Path(os.environ.get("XDG_STATE_HOME", Path.home() / ".local" / "state")) / "gun"
DATABASE_PATH = Path(os.environ.get("SECURITY_AUDITOR_DB", DEFAULT_DATA_DIR / "security_cases.sqlite"))
POLICY_PATH = Path(os.environ.get("SECURITY_AUDITOR_POLICY", RESOURCE_ROOT / "policies" / "rules.yaml"))
CORPUS_V1_DIR = CORPORA_ROOT / "v1"
CORPUS_V2_DIR = CORPORA_ROOT / "v2"
CORPUS_V21_DIR = CORPORA_ROOT / "v21"
CORPUS_V22_DIR = CORPORA_ROOT / "v22"
CORPUS_CVE_DIR = CORPORA_ROOT / "cve"
