#!/usr/bin/env python3
"""Stdlib integration tests for the local junq web API (no third-party deps)."""

from __future__ import annotations

import http.cookiejar
import importlib.util
import json
import os
import pathlib
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import zipfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
WEB = ROOT / "tools" / "junq_web.py"


def free_port() -> int:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def find_binary(name: str) -> str:
    candidates = [
        os.environ.get("JUNQ_BIN_DIR", ""),
        str(ROOT / "build-check"),
        str(ROOT / "build"),
    ]
    for base in candidates:
        if base:
            for suffix in ("", ".exe"):
                path = pathlib.Path(base) / (name + suffix)
                if path.is_file():
                    return str(path)
    return name


def find_client() -> str:
    return find_binary("junq-client")


def import_web():
    spec = importlib.util.spec_from_file_location("junq_web_test", str(WEB))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class Client:
    def __init__(self, base: str):
        self.base = base
        self.cj = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.cj))

    def call(self, method: str, path: str, body=None, headers=None, raw=False):
        data = None if body is None else json.dumps(body).encode("utf-8")
        hdrs = {"Content-Type": "application/json"}
        if headers:
            hdrs.update(headers)
        req = urllib.request.Request(self.base + path, data=data,
                                     method=method, headers=hdrs)
        try:
            with self.opener.open(req, timeout=30) as resp:
                payload = resp.read().decode("utf-8")
                if raw:
                    return resp.status, payload, dict(resp.headers)
                ctype = resp.headers.get("Content-Type", "")
                if "json" in ctype:
                    return resp.status, json.loads(payload)
                return resp.status, payload
        except urllib.error.HTTPError as exc:
            payload = exc.read().decode("utf-8")
            try:
                parsed = json.loads(payload or "{}")
            except ValueError:
                parsed = {"raw": payload}
            if raw:
                return exc.code, payload, dict(exc.headers)
            return exc.code, parsed


class TestFailure(Exception):
    pass


def check(condition, message=""):
    if not condition:
        raise TestFailure(message or "check failed")


def start_server(port: int, state_path: str, log_path: str, extra_env=None):
    log = open(log_path, "w", encoding="utf-8")
    env = os.environ.copy()
    if extra_env:
        env.update(extra_env)
    proc = subprocess.Popen(
        [sys.executable, "-u", str(WEB), "--port", str(port),
         "--data", state_path, "--junq-client", find_client()],
        stdout=log, stderr=subprocess.STDOUT, text=True, env=env,
    )
    base = f"http://127.0.0.1:{port}"
    deadline = time.time() + 8
    while time.time() < deadline:
        if proc.poll() is not None:
            log.close()
            raise TestFailure("server exited: " +
                              pathlib.Path(log_path).read_text(
                                  encoding="utf-8", errors="replace")[-800:])
        try:
            with urllib.request.urlopen(base + "/api/status", timeout=1) as r:
                if r.status == 200:
                    return proc, log
        except Exception:
            time.sleep(0.1)
    proc.terminate()
    log.close()
    raise TestFailure("server startup timeout")


def main() -> int:
    work = pathlib.Path(tempfile.mkdtemp(prefix="junq-web-api-"))
    port = free_port()
    state_path = work / "state.json"
    proc = None
    log = None
    rate_proc = None
    rate_log = None
    try:
        proc, log = start_server(port, str(state_path), str(work / "web.log"))
        c = Client(f"http://127.0.0.1:{port}")

        # Security headers on API and static responses.
        st, _, hdrs = c.call("GET", "/api/status", raw=True)
        check(st == 200 and hdrs.get("X-Content-Type-Options") == "nosniff",
              hdrs)
        check(hdrs.get("X-Frame-Options") == "DENY", hdrs)
        check("default-src 'self'" in hdrs.get("Content-Security-Policy", ""),
              hdrs)
        st, html, hdrs = c.call("GET", "/", raw=True)
        check(st == 200 and "text/html" in hdrs.get("Content-Type", ""), hdrs)

        st, d = c.call("POST", "/api/pin/setup", {"pin": "1234"})
        check(st == 200, (st, d))
        if os.name == "posix":
            check((state_path.stat().st_mode & 0o777) == 0o600,
                  oct(state_path.stat().st_mode & 0o777))

        # Token creation helpers.
        st, d = c.call("POST", "/api/tokens", {"label": "ro", "scope": "read"})
        check(st == 200, (st, d))
        ro_token = d["token"]
        st, d = c.call("POST", "/api/tokens", {"label": "rw", "scope": "full"})
        check(st == 200, (st, d))
        rw_token = d["token"]
        ro = Client(f"http://127.0.0.1:{port}")
        rw = Client(f"http://127.0.0.1:{port}")

        # Read-only token cannot mark chat read or send receipts.
        st, d = ro.call("GET", "/api/chats/alexey/messages",
                        headers={"Authorization": f"Bearer {ro_token}"})
        check(st == 200 and d["chat"]["unread"] == 1, (st, d.get("chat")))
        st, d = ro.call("GET", "/api/chats/team/messages?mark_read=1",
                        headers={"Authorization": f"Bearer {ro_token}"})
        check(st == 200 and d["chat"]["unread"] == 2, (st, d.get("chat")))
        st, d = rw.call("GET", "/api/chats/team/messages",
                        headers={"Authorization": f"Bearer {rw_token}"})
        check(st == 200 and d["chat"]["unread"] == 2, (st, d.get("chat")))
        st, d = rw.call("GET", "/api/chats/team/messages?mark_read=1",
                        headers={"Authorization": f"Bearer {rw_token}"})
        check(st == 200 and d["chat"]["unread"] == 0, (st, d.get("chat")))
        st, d = ro.call("POST", "/api/chats/alexey/messages",
                        {"text": "nope", "options": {"pow_bits": 0, "hops": 1,
                                                     "cover": False}},
                        headers={"Authorization": f"Bearer {ro_token}"})
        check(st == 403 and d["error"] == "forbidden", (st, d))

        # Scoped token: TTL, chat list, methods.
        st, d = c.call("POST", "/api/tokens",
                       {"label": "scoped", "scope": "full", "ttl_days": 7,
                        "chats": ["alexey"], "methods": ["GET"]})
        check(st == 200, (st, d))
        scoped = d["token"]
        meta = d["token_meta"]
        check(meta["expires_at"] > int(time.time() * 1000), meta)
        check(meta["chats"] == ["alexey"] and meta["methods"] == ["GET"], meta)
        sc = Client(f"http://127.0.0.1:{port}")
        sh = {"Authorization": f"Bearer {scoped}"}
        st, d = sc.call("GET", "/api/state", headers=sh)
        check(st == 200 and [x["id"] for x in d["chats"]] == ["alexey"],
              (st, d))
        st, d = sc.call("GET", "/api/chats/team/messages", headers=sh)
        check(st == 403 and d["error"] == "chat_forbidden", (st, d))
        st, d = sc.call("POST", "/api/chats/alexey/messages",
                        {"text": "nope", "options": {"pow_bits": 0,
                                                     "hops": 1,
                                                     "cover": False}},
                        headers=sh)
        check(st == 403 and d["error"] == "method_forbidden", (st, d))

        st, d = c.call("POST", "/api/tokens",
                       {"label": "poster", "scope": "full",
                        "chats": ["alexey"], "methods": ["POST"]})
        check(st == 200, (st, d))
        poster = d["token"]
        po = Client(f"http://127.0.0.1:{port}")
        ph = {"Authorization": f"Bearer {poster}"}
        st, d = po.call("GET", "/api/state", headers=ph)
        check(st == 403 and d["error"] == "method_forbidden", (st, d))
        st, d = po.call("POST", "/api/chats/team/messages",
                        {"text": "nope", "options": {"pow_bits": 0,
                                                     "hops": 1,
                                                     "cover": False}},
                        headers=ph)
        check(st == 403 and d["error"] == "chat_forbidden", (st, d))
        st, d = po.call("POST", "/api/chats/alexey/messages",
                        {"text": "poster-ok", "options": {"pow_bits": 0,
                                                          "hops": 1,
                                                          "cover": False}},
                        headers=ph)
        check(st == 200, (st, d))

        st, d = c.call("POST", "/api/tokens", {"label": "bad", "ttl_days": -1})
        check(st == 400 and d["error"] == "bad_ttl", (st, d))
        st, d = c.call("POST", "/api/tokens", {"label": "bad",
                                               "chats": ["missing"]})
        check(st == 400 and d["error"] == "bad_chat_scope", (st, d))
        st, d = c.call("POST", "/api/tokens", {"label": "bad",
                                               "methods": ["PATCH"]})
        check(st == 400 and d["error"] == "bad_methods", (st, d))

        # CSRF/Origin guard for POST.
        st, d = c.call("POST", "/api/chats/alexey/messages",
                       {"text": "csrf", "options": {"pow_bits": 0, "hops": 1,
                                                    "cover": False}},
                       headers={"Origin": "http://evil.example"})
        check(st == 403 and d["error"] == "csrf_origin", (st, d))
        st, d = c.call("POST", "/api/chats/alexey/messages",
                       {"text": "csrf-site", "options": {"pow_bits": 0,
                                                         "hops": 1,
                                                         "cover": False}},
                       headers={"Sec-Fetch-Site": "cross-site"})
        check(st == 403 and d["error"] == "csrf_origin", (st, d))
        st, d = c.call("POST", "/api/chats/alexey/messages",
                       {"text": "same-origin", "options": {"pow_bits": 0,
                                                           "hops": 1,
                                                           "cover": False}},
                       headers={"Origin": f"http://127.0.0.1:{port}",
                                "Sec-Fetch-Site": "same-origin"})
        check(st == 200, (st, d))

        # Rate limit on a dedicated server with a small burst.
        rate_port = free_port()
        rate_work = work / "rate"
        rate_work.mkdir()
        rate_proc, rate_log = start_server(
            rate_port, str(rate_work / "state.json"),
            str(rate_work / "web.log"),
            {"JUNQ_WEB_RATE_BURST": "10",
             "JUNQ_WEB_RATE_WINDOW_MS": "10000"},
        )
        rc = Client(f"http://127.0.0.1:{rate_port}")
        st, d = rc.call("POST", "/api/pin/setup", {"pin": "1234"})
        check(st == 200, (st, d))
        st, d = rc.call("POST", "/api/tokens",
                        {"label": "rate", "scope": "read"})
        check(st == 200, (st, d))
        rl = Client(f"http://127.0.0.1:{rate_port}")
        rh = {"Authorization": f"Bearer {d['token']}"}
        limited = None
        for index in range(20):
            st, body = rl.call("GET", "/api/state", headers=rh)
            if st == 429:
                limited = (index, body)
                break
        check(limited is not None and limited[1]["error"] == "rate_limited",
              limited)
        check(limited[1]["retry_after_ms"] > 0, limited)
        st, _, hdrs = rl.call("GET", "/api/state", headers=rh, raw=True)
        check(st == 429 and hdrs.get("Retry-After"), (st, hdrs))
        st, metrics, _ = rc.call("GET", "/api/metrics", raw=True)
        check(st == 200 and "junq_web_api_rate_limited_total " in metrics,
              metrics)
        line = [l for l in metrics.splitlines()
                if l.startswith("junq_web_api_rate_limited_total ")][0]
        check(int(line.split()[1]) >= 1, line)
        rate_proc.terminate()
        rate_proc.wait(timeout=4)
        rate_proc = None
        rate_log.close()
        rate_log = None

        # Bind guard refuses non-loopback without --allow-remote.
        guard = subprocess.run(
            [sys.executable, str(WEB), "--host", "0.0.0.0",
             "--port", str(free_port()), "--data", str(work / "guard.json"),
             "--junq-client", find_client()],
            capture_output=True, text=True, timeout=10,
        )
        check(guard.returncode == 2 and "--allow-remote" in guard.stderr,
              (guard.returncode, guard.stderr))

        # Profile backup requires an existing profile.
        st, d = c.call("POST", "/api/junq/profile/backup", {})
        check(st == 409 and d["error"] == "profile_missing", (st, d))

        # Contact pub file format is validated and bad files are rejected.
        bad_pub = work / "bad.pub"
        bad_pub.write_text("NOT-A-JUNQ-PUB\n", encoding="ascii")
        st, d = c.call("POST", "/api/chats",
                       {"name": "Bad", "contact": {
                           "node_id": "0" * 64,
                           "pub_file": str(bad_pub)}})
        check(st == 400 and d["error"] == "bad_pub_file", (st, d))

        # junqctl CLI over REST: status/metrics/send/doctor.
        ctl = find_binary("junqctl")
        ctl_url = f"http://127.0.0.1:{port}"
        res = subprocess.run(
            [ctl, "--url", ctl_url, "--token", ro_token, "status"],
            capture_output=True, text=True, timeout=10)
        check(res.returncode == 0 and '"chats"' in res.stdout, (res.returncode,
                                                               res.stderr))
        res = subprocess.run(
            [ctl, "--url", ctl_url, "--token", ro_token, "metrics"],
            capture_output=True, text=True, timeout=10)
        check(res.returncode == 0 and "junq_web_up 1" in res.stdout,
              (res.returncode, res.stderr))
        res = subprocess.run(
            [ctl, "--url", ctl_url, "--token", rw_token, "send",
             "alexey", "ctl-hello", "--instant", "--pow-bits", "1"],
            capture_output=True, text=True, timeout=10)
        check(res.returncode == 0 and '"messages"' in res.stdout,
              (res.returncode, res.stderr))
        res = subprocess.run(
            [ctl, "--url", ctl_url, "--token", ro_token, "send",
             "alexey", "denied"],
            capture_output=True, text=True, timeout=10)
        check(res.returncode != 0, (res.returncode, res.stdout, res.stderr))

        session_cookie = None
        for cookie in c.cj:
            if cookie.name == "junq_session":
                session_cookie = cookie.value
        check(bool(session_cookie), "session cookie missing")
        res = subprocess.run(
            [ctl, "--url", ctl_url, "--cookie",
             f"junq_session={session_cookie}", "doctor"],
            capture_output=True, text=True, timeout=15)
        check(res.returncode == 0 and '"checks"' in res.stdout,
              (res.returncode, res.stderr))

        # Unit checks: expired token, interrupted-message recovery, mode.
        jw = import_web()
        unit_dir = work / "unit"
        unit_dir.mkdir()
        app = jw.AppState(unit_dir / "state.json", reconcile=False)
        token, _ = app.create_api_token("exp", "full", 1, None, None)
        check(app.verify_api_token_record(token) is not None)
        app.state["api_tokens"][0]["expires_at"] = jw.now_ms() - 1
        app.save()
        check(app.verify_api_token_record(token) is None)
        check(app.list_api_tokens()[0]["expired"] is True)

        chat = app.state["chats"][0]
        stale = {
            "id": "m_stale",
            "text": "in flight at restart",
            "out": True,
            "ts": jw.now_ms(),
            "status": "sent",
            "transport": "junq",
            "stages": [],
        }
        chat["messages"].append(stale)
        app.save()
        app2 = jw.AppState(unit_dir / "state.json")
        recovered = app2.state["chats"][0]["messages"][-1]
        check(recovered["status"] == "failed" and recovered["interrupted"],
              recovered)
        check(any(s.get("key") == "interrupted"
                  for s in recovered.get("stages", [])), recovered)
        check(any(e.get("action") == "interrupted_messages_recovered"
                  for e in app2.list_audit(20)), app2.list_audit(20))
        if os.name == "posix":
            mode = (unit_dir / "state.json").stat().st_mode & 0o777
            check(mode == 0o600, oct(mode))

        # Profile backup packs profile/ into a 0600 zip under backups/.
        prof = unit_dir / "profile"
        prof.mkdir()
        (prof / "junq.id").write_bytes(b"encrypted-identity")
        (prof / "junq.pub").write_text("JQPUB1\n", encoding="ascii")
        app2.state.setdefault("profile", {})["junq"] = {
            "name": "Unit",
            "node_id": "a" * 64,
            "dir": "profile",
            "pub_file": "profile/junq.pub",
            "sign_pk": "",
        }
        app2.save()
        res = app2.backup_junq_profile()
        archive = pathlib.Path(res["path"])
        check(res["ok"] and archive.is_file() and res["bytes"] > 0, res)
        with zipfile.ZipFile(archive) as zf:
            names = set(zf.namelist())
        check("profile/junq.id" in names and "profile/junq.pub" in names,
              names)
        if os.name == "posix":
            check((archive.stat().st_mode & 0o777) == 0o600,
                  oct(archive.stat().st_mode & 0o777))
        check(any(e.get("action") == "profile_backup"
                  for e in app2.list_audit(20)), app2.list_audit(20))

        print("WEB_API_OK")
        return 0
    finally:
        for p, out in ((rate_proc, rate_log), (proc, log)):
            if p is not None:
                p.terminate()
                try:
                    p.wait(timeout=4)
                except Exception:
                    p.kill()
            if out is not None:
                out.close()
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    import traceback

    try:
        raise SystemExit(main())
    except TestFailure as exc:
        print(f"WEB_API_FAIL: {exc}", file=sys.stderr)
        traceback.print_exc()
        raise SystemExit(1)
