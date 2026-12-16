from security_auditor.analysis.incremental import IncrementalAnalyzer


def test_no_cache_does_not_create_or_touch_cache(tmp_path):
    (tmp_path / 'app.py').write_text('import os\nos.system("constant")\n')
    explicit_cache = tmp_path / 'separate' / 'cache.sqlite3'
    result = IncrementalAnalyzer(cache_path=str(explicit_cache)).analyze_repository(
        str(tmp_path), use_cache=False)
    assert result.stats['mode'] == 'full'
    assert not explicit_cache.exists()
    assert not explicit_cache.parent.exists()
    assert not (tmp_path / '.sec-audit').exists()


def test_no_cache_leaves_existing_cache_untouched(tmp_path):
    (tmp_path / 'app.py').write_text('x = 1\n')
    cache_path = tmp_path / 'cache.sqlite3'
    cache_path.write_bytes(b'not a sqlite cache')
    IncrementalAnalyzer(cache_path=str(cache_path)).analyze_repository(
        str(tmp_path), use_cache=False)
    assert cache_path.read_bytes() == b'not a sqlite cache'
