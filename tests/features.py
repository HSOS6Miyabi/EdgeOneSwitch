#!/usr/bin/env python3
"""Exercise feature switches through a running service, optionally under QEMU."""
import http.cookiejar
import json
import os
import pathlib
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

binary = str(pathlib.Path(sys.argv[1]).resolve())
command = [*sys.argv[2:], binary]
disabled = "monitor,simulation,automatic,ddns,public_monitor,origin_groups,manual_checks,cloud_verify,discovery,reports,notifications,accounts,registration"
with tempfile.TemporaryDirectory() as root, tempfile.TemporaryFile() as log:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    env = dict(os.environ, ORIGINPILOT_DATA=root,
               ORIGINPILOT_LISTEN=f"127.0.0.1:{port}",
               ORIGINPILOT_DATABASE_URL=f"sqlite://{root}/db.sqlite",
               ORIGINPILOT_ADMIN_PASSWORD="router-test-password",
               ORIGINPILOT_DISABLE_FEATURES=disabled)
    p = subprocess.Popen(command, env=env, stdout=log, stderr=log)
    client = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    def request(path, method="GET", payload=None, expected=200):
        req = urllib.request.Request(f"http://127.0.0.1:{port}"+path, method=method,
            data=None if payload is None else json.dumps(payload).encode(),
            headers={"Content-Type":"application/json", "X-OriginPilot-Request":"1"})
        try:
            with client.open(req, timeout=20) as res:
                assert res.status == expected, (path,res.status,expected)
                return json.load(res)
        except urllib.error.HTTPError as e:
            assert e.code == expected, (path,e.code,expected,e.read())
            return json.load(e)
    try:
        for _ in range(300):
            try:
                status = request("/api/status")
                break
            except OSError:
                if p.poll() is not None:
                    raise RuntimeError("service exited")
                time.sleep(.2)
        else:
            raise RuntimeError("service failed to start")
        assert status["initialized"] and not status["registration_enabled"]
        assert all(status["features"][name] is False for name in disabled.split(","))
        request("/api/login","POST",{"password":"router-test-password"})
        assert request("/api/overview")["features"] == status["features"]
        for path, method in [
            ("/api/discover","POST"),("/api/notifications","GET"),
            ("/api/notifications/test","POST"),("/api/accounts","GET"),
            ("/api/registration","PUT"),("/api/register","POST"),
            ("/api/sites/unused/probe","POST"),("/api/sites/unused/verify","POST"),
            ("/api/sites/unused/report","GET")]:
            request(path,method,{} if method!="GET" else None,403)
        request("/api/logout","POST",{})
    except BaseException:
        log.seek(0)
        print(log.read().decode(errors="replace"),file=sys.stderr)
        raise
    finally:
        p.terminate()
        try:
            p.wait(timeout=20)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()
print("Feature switches and service startup passed")
