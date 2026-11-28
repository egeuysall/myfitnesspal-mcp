import importlib.util
import sqlite3
import urllib.error
from pathlib import Path

import pytest

from myfitnesspal_mcp import auth

SCRIPT = Path(__file__).parents[1] / "deploy" / "cloudflare" / "state_sync.py"
spec = importlib.util.spec_from_file_location("state_sync", SCRIPT)
state_sync = importlib.util.module_from_spec(spec)
spec.loader.exec_module(state_sync)


@pytest.fixture
def store(monkeypatch):
    files = {}
    monkeypatch.setattr(state_sync, "download", files.get)
    monkeypatch.setattr(state_sync, "upload", files.__setitem__)
    return files


def test_database_and_files_survive_a_wiped_disk(tmp_path, store):
    paths = {"data.db": tmp_path / "data.db", "oauth.json": tmp_path / "oauth.json"}
    connection = sqlite3.connect(paths["data.db"])
    connection.execute("CREATE TABLE pins (food TEXT)")
    connection.execute("INSERT INTO pins VALUES ('oats')")
    connection.commit()
    paths["oauth.json"].write_text("{}")
    state_sync.sync(paths, {})
    connection.close()
    for path in paths.values():
        path.unlink()

    state_sync.restore(paths)

    restored = sqlite3.connect(paths["data.db"])
    assert restored.execute("SELECT food FROM pins").fetchall() == [("oats",)]
    restored.close()
    assert paths["oauth.json"].stat().st_mode & 0o777 == 0o600


def test_unchanged_files_are_not_uploaded_again(tmp_path, store):
    paths = {"oauth.json": tmp_path / "oauth.json"}
    paths["oauth.json"].write_text("{}")
    saved = {}
    state_sync.sync(paths, saved)
    store.clear()
    state_sync.sync(paths, saved)
    assert store == {}


def test_failed_download_stops_the_boot(monkeypatch):
    def fail(url, timeout):
        raise urllib.error.HTTPError(url, 500, "boom", {}, None)

    monkeypatch.setattr(state_sync.urllib.request, "urlopen", fail)
    with pytest.raises(urllib.error.HTTPError):
        state_sync.download("cookies.json")


def test_rotated_cookie_wins_until_the_seed_changes(tmp_path, monkeypatch):
    monkeypatch.setattr(auth.config, "cookies_path", lambda: tmp_path / "c.json")
    monkeypatch.delenv("MFP_COOKIE", raising=False)
    marker = tmp_path / "seed.sha256"
    state_sync.apply_cookie_seed("first", marker)
    auth.save_cookies({auth.SESSION_COOKIE: "rotated"})
    state_sync.apply_cookie_seed("first", marker)
    assert auth.load_cookies() == {auth.SESSION_COOKIE: "rotated"}
    state_sync.apply_cookie_seed("second", marker)
    assert auth.load_cookies() == {auth.SESSION_COOKIE: "second"}


def test_renewal_failure_never_prints_the_cookie(monkeypatch, capsys):
    monkeypatch.setattr(auth, "load_cookies", lambda: {auth.SESSION_COOKIE: "s3cret"})

    def reject(cookies):
        raise RuntimeError(f"rejected {cookies}")

    monkeypatch.setattr(state_sync.mfp_client, "CurlCffiClient", reject)
    state_sync.renew_cookie()
    output = capsys.readouterr().err
    assert "failed: RuntimeError" in output
    assert "s3cret" not in output
