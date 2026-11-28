"""Runs the server on Cloudflare Containers, whose disk is wiped on every
restart: restores saved files first, then uploads whatever changes."""

import hashlib
import os
import signal
import sqlite3
import subprocess
import sys
import tempfile
import threading
import urllib.error
import urllib.request
from pathlib import Path

from myfitnesspal_mcp import auth, config, mfp_client, session_persistence

STORE_URL = "http://state.internal/"
SYNC_SECONDS = 5
RENEW_SECONDS = 12 * 60 * 60
SERVER_COMMAND = ["mfp-mcp", "--http", "--host", "0.0.0.0", "--port", "8484"]


def state_paths() -> dict[str, Path]:
    return {
        "cookies.json": config.cookies_path(),
        "oauth.json": config.data_dir() / "oauth.json",
        "data.db": config.database_path(),
        "seed.sha256": config.data_dir() / "seed.sha256",
    }


def download(name: str) -> bytes | None:
    try:
        with urllib.request.urlopen(STORE_URL + name, timeout=30) as response:
            return response.read()
    except urllib.error.HTTPError as exc:
        # Only "never saved" may start empty. Any other failure must stop the
        # boot, or the empty files would overwrite the saved ones.
        if exc.code == 404:
            return None
        raise


def upload(name: str, data: bytes) -> None:
    request = urllib.request.Request(STORE_URL + name, data=data, method="PUT")
    with urllib.request.urlopen(request, timeout=30):
        pass


def snapshot(name: str, path: Path) -> bytes | None:
    if not path.exists():
        return None
    if name != "data.db":
        return path.read_bytes()
    with tempfile.TemporaryDirectory() as directory:
        copy_path = Path(directory) / name
        source = sqlite3.connect(path)
        target = sqlite3.connect(copy_path)
        try:
            source.backup(target)
        finally:
            source.close()
            target.close()
        return copy_path.read_bytes()


def restore(paths: dict[str, Path]) -> dict[str, str]:
    saved = {}
    for name, path in paths.items():
        data = download(name)
        if data is None:
            continue
        path.touch(mode=0o600)
        path.write_bytes(data)
        saved[name] = hashlib.sha256(data).hexdigest()
    return saved


def sync(paths: dict[str, Path], saved: dict[str, str]) -> None:
    for name, path in paths.items():
        try:
            data = snapshot(name, path)
            if data is None:
                continue
            digest = hashlib.sha256(data).hexdigest()
            if saved.get(name) != digest:
                upload(name, data)
                saved[name] = digest
        except (OSError, sqlite3.Error) as exc:
            # The next pass retries. Class name only, never file contents.
            print(f"state sync of {name} failed: {type(exc).__name__}", file=sys.stderr)


def apply_cookie_seed(seed: str, marker: Path) -> None:
    """MyFitnessPal rotates the cookie, so the saved one wins until the secret
    itself changes. MFP_COOKIE would pin the old one instead."""
    if not seed:
        return
    digest = hashlib.sha256(seed.encode()).hexdigest()
    if marker.exists() and marker.read_text() == digest:
        return
    auth.save_cookies(auth.parse_cookie_input(seed))
    marker.write_text(digest)


def renew_cookie() -> None:
    """Each sign-in extends the MyFitnessPal session by 30 days, so doing it on
    a schedule keeps an unused connector from expiring."""
    cookies = auth.load_cookies()
    if not cookies:
        return
    try:
        client = mfp_client.CurlCffiClient(cookies)
        session_persistence.persist_session(client)
        result = "renewed" if client.session_renewed else "not renewed"
    except Exception as exc:
        # The class name only: exception text could quote a cookie.
        result = f"failed: {type(exc).__name__}"
    print(f"MyFitnessPal session {result}", file=sys.stderr)


def keep_renewing(stopping: threading.Event) -> None:
    while not stopping.is_set():
        renew_cookie()
        stopping.wait(RENEW_SECONDS)


def main() -> int:
    paths = state_paths()
    saved = restore(paths)
    apply_cookie_seed(os.environ.pop("MFP_COOKIE_SEED", ""), paths["seed.sha256"])
    if not os.environ.get("MFP_USERNAME"):
        os.environ.pop("MFP_USERNAME", None)

    server = subprocess.Popen(SERVER_COMMAND)
    stopping = threading.Event()

    def stop(signum, _frame):
        stopping.set()
        server.send_signal(signum)

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    threading.Thread(target=keep_renewing, args=(stopping,), daemon=True).start()

    while server.poll() is None:
        sync(paths, saved)
        if stopping.wait(SYNC_SECONDS):
            server.wait(timeout=30)
    sync(paths, saved)
    return 0 if stopping.is_set() else server.returncode


if __name__ == "__main__":
    raise SystemExit(main())
