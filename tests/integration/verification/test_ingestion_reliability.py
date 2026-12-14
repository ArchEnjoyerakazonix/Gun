"""Regression tests for isolated and live advisory ingestion."""
import contextlib
import io
import json
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

import pytest

from security_auditor.ingestion.exploitdb import ingest_exploitdb
from security_auditor.ingestion.ghsa import ghsa_live_sync
from security_auditor.normalization.normalize_advisory import init_normalized_security_db


@pytest.mark.parametrize('status,body', [(500, b'error'), (200, b'not-json'), (200, b'{"vulns": {}}')])
def test_osv_http_and_malformed_responses_are_errors(monkeypatch, status, body):
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            self.send_response(status)
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    monkeypatch.setattr(ghsa_live_sync, 'OSV_API_ENDPOINT', f'http://127.0.0.1:{server.server_port}/query')
    try:
        with pytest.raises(ghsa_live_sync.OSVSyncError):
            ghsa_live_sync.query_osv_for_package('demo')
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def test_exploitdb_current_and_legacy_date_fields(tmp_path, monkeypatch):
    data = (b'id,file,description,date_published,date,author,type,platform,port,codes,verified\n'
            b'1,a.py,one,2024-02-03,,a,remote,python,,,1\n'
            b'2,b.py,two,,2021-04-05,b,remote,python,,,0\n')
    monkeypatch.setattr(ingest_exploitdb, 'EXPLOITDB_RAW_DIR', tmp_path / 'raw')
    with patch('urllib.request.urlopen', return_value=contextlib.closing(io.BytesIO(data))):
        result = ingest_exploitdb.run_exploitdb_sync(db_path=str(tmp_path / 'test.sqlite'))
    with sqlite3.connect(tmp_path / 'test.sqlite') as db:
        dates = db.execute('select date_published from exploitdb_cases order by edb_id').fetchall()
    assert result['synced'] == 2
    assert dates == [('2024-02-03',), ('2021-04-05',)]


def test_osv_failure_is_not_reported_as_success_or_partially_written(tmp_path, monkeypatch, capsys):
    def query(name):
        if name == 'broken':
            raise ghsa_live_sync.OSVSyncError('network failure')
        return [{'id': 'GHSA-test', 'aliases': []}]
    db_path = tmp_path / 'test.sqlite'
    monkeypatch.setattr(ghsa_live_sync, 'query_osv_for_package', query)
    monkeypatch.setattr(ghsa_live_sync, 'init_normalized_security_db', lambda: init_normalized_security_db(str(db_path)))
    with pytest.raises(ghsa_live_sync.OSVSyncError):
        ghsa_live_sync.sync_live_python_advisories(['ok', 'broken'])
    assert not db_path.exists()
    assert 'Imported' not in capsys.readouterr().out


def test_osv_deduplicates_preserves_existing_and_does_not_invent_evidence(tmp_path, monkeypatch):
    advisory = {'id': 'GHSA-first', 'aliases': ['CVE-2024-1234'], 'affected': []}
    duplicate = {'id': 'PYSEC-second', 'aliases': ['CVE-2024-1234'], 'affected': []}
    db_path = str(tmp_path / 'test.sqlite')
    monkeypatch.setattr(ghsa_live_sync, 'query_osv_for_package', lambda name: [advisory, duplicate])
    monkeypatch.setattr(ghsa_live_sync, 'init_normalized_security_db', lambda: init_normalized_security_db(db_path))
    assert ghsa_live_sync.sync_live_python_advisories(['demo']) == 1
    with sqlite3.connect(db_path) as db:
        rows = db.execute('select identifiers_json,severity,sources_json,sinks_json from security_cases').fetchall()
    assert len(rows) == 1
    ids, severity, sources, sinks = rows[0]
    assert json.loads(ids)['ghsa'] == 'GHSA-first'
    assert severity == 'UNKNOWN'
    assert json.loads(sources) == json.loads(sinks) == []
    with sqlite3.connect(db_path) as db:
        db.execute("update security_cases set cisa_kev_listed = 1, sources_json = ?", ('[{"symbol":"curated"}]',))
    assert ghsa_live_sync.sync_live_python_advisories(['demo']) == 0
    with sqlite3.connect(db_path) as db:
        assert db.execute('select cisa_kev_listed,sources_json from security_cases').fetchone() == (1, '[{"symbol":"curated"}]')


@pytest.mark.parametrize('name', ['osv', 'ghsa', 'nvd', 'kev'])
def test_sample_ingesters_require_isolated_database(tmp_path, monkeypatch, name):
    import importlib
    module = importlib.import_module(f'security_auditor.ingestion.{name}.ingest_{name}')
    production = tmp_path / 'production.sqlite'
    monkeypatch.setattr(module, 'DATABASE_PATH', production)
    with pytest.raises(ValueError, match='explicit sample_db'):
        getattr(module, f'run_{name}_ingestion')(str(tmp_path / 'raw'))
    assert not production.exists()
    db = tmp_path / 'sample.sqlite'
    getattr(module, f'run_{name}_ingestion')(str(tmp_path / 'raw'), sample_db=str(db))
    assert db.exists()
    assert not production.exists()
