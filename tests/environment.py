#!/usr/bin/env python3
"""Verify database provisioning, first-run configuration, and restart."""
import json, os, pathlib, socket, sqlite3, subprocess, sys, tempfile, time, urllib.request

MIGRATIONS = pathlib.Path(__file__).resolve().parents[1] / 'src' / 'migrations'
SCHEMA_VERSION = max([1] + [int(path.name.split('_', 1)[0]) for path in MIGRATIONS.glob('[0-9]*_*.sql')])

def verify_schema(path):
    with sqlite3.connect(path) as db:
        actual = db.execute('SELECT version FROM op_schema_version').fetchone()
        assert actual == (SCHEMA_VERSION,), f'Expected schema version {SCHEMA_VERSION}, got {actual}'

def run(binary, root, url, password=None):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    env = dict(os.environ, ORIGINPILOT_DATA=str(root), ORIGINPILOT_LISTEN=f"127.0.0.1:{port}", ORIGINPILOT_DATABASE_URL=url)
    env.pop("ORIGINPILOT_ADMIN_PASSWORD", None)
    if password:
        env["ORIGINPILOT_ADMIN_PASSWORD"] = password
    with tempfile.TemporaryFile() as log:
        p = subprocess.Popen([str(pathlib.Path(binary).resolve())], env=env, stdout=log, stderr=log)
        base = f"http://127.0.0.1:{port}"
        def request(path, data=None):
            req = urllib.request.Request(base + path, data=None if data is None else json.dumps(data).encode(), headers={"Content-Type": "application/json", "X-OriginPilot-Request": "1"})
            with urllib.request.urlopen(req, timeout=5) as response:
                return json.load(response)
        try:
            for _ in range(100):
                try:
                    status = request("/api/status")
                    break
                except OSError:
                    if p.poll() is not None:
                        raise RuntimeError("server stopped")
                    time.sleep(.2)
            else:
                raise RuntimeError("server did not start")
            assert status["environment_database"] == ("sqlite" if url.startswith("sqlite:") else "postgresql")
            if status["initialized"]:
                request("/api/login", {"password": "environment-test-password"})
            else:
                assert not password
                token = (root / "setup-token").read_text()
                request("/api/setup", {"token": token, "password": "environment-test-password"})
                assert request("/api/status")["initialized"]
        except BaseException:
            log.seek(0)
            print(log.read().decode(errors="replace"), file=sys.stderr)
            raise
        finally:
            p.terminate()
            try:
                p.wait(timeout=10)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()

with tempfile.TemporaryDirectory() as d:
    root = pathlib.Path(d)
    path = root / "db.sqlite"
    run(sys.argv[1], root, f"sqlite://{path}")
    assert path.exists()
    verify_schema(path)
    run(sys.argv[1], root, f"sqlite://{path}", "different-password-is-ignored")
    verify_schema(path)
with tempfile.TemporaryDirectory() as d:
    root = pathlib.Path(d)
    run(sys.argv[1], root, f"sqlite://{root / 'headless.sqlite'}", "environment-test-password")
if os.getenv("TEST_POSTGRES_URL"):
    import uuid
    from urllib.parse import urlsplit, urlunsplit
    url = urlsplit(os.environ["TEST_POSTGRES_URL"])
    url = urlunsplit(url._replace(path="/originpilot_env_" + uuid.uuid4().hex[:12]))
    with tempfile.TemporaryDirectory() as d:
        run(sys.argv[1], pathlib.Path(d), url, "environment-test-password")
print("Environment database initialization and restart passed")
