#!/usr/bin/env python3
"""Live local-network test: web profiles, relay PoW policy, instant flag and ACK."""

from __future__ import annotations

import http.cookiejar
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

ROOT = pathlib.Path(__file__).resolve().parent.parent
WEB = ROOT / "tools" / "junq_web.py"


def free_port() -> int:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def find_bin(name: str) -> str:
    candidates = [os.environ.get("JUNQ_BIN_DIR", ""),
                  str(ROOT / "build-check"), str(ROOT / "build")]
    for base in candidates:
        if not base:
            continue
        for suffix in ("", ".exe"):
            path = pathlib.Path(base) / (name + suffix)
            if path.is_file():
                return str(path)
    raise RuntimeError(f"binary not found: {name}")


class Client:
    def __init__(self, base: str):
        self.base = base
        self.cj = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.cj))

    def call(self, method: str, path: str, body=None):
        data = None if body is None else json.dumps(body).encode("utf-8")
        req = urllib.request.Request(
            self.base + path, data=data, method=method,
            headers={"Content-Type": "application/json"})
        try:
            with self.opener.open(req, timeout=30) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8")
            try:
                return exc.code, json.loads(raw or "{}")
            except ValueError:
                return exc.code, {"raw": raw}


def check(cond, msg=""):
    if not cond:
        raise RuntimeError(msg or "check failed")


def wait_http(base: str, timeout: float = 8.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(base + "/api/status", timeout=1) as r:
                if r.status == 200:
                    return
        except Exception:
            time.sleep(0.1)
    raise RuntimeError("web start timeout")


def setup_web(work: pathlib.Path, port: int, sub: str, client_bin: str,
              procs: list):
    data_dir = work / sub
    data_dir.mkdir()
    log = open(work / f"{sub}.log", "w", encoding="utf-8")
    proc = subprocess.Popen(
        [sys.executable, "-u", str(WEB), "--port", str(port),
         "--data", str(data_dir / "state.json"),
         "--junq-client", client_bin],
        stdout=log, stderr=subprocess.STDOUT, text=True, cwd=str(data_dir),
    )
    procs.append((proc, log))
    base = f"http://127.0.0.1:{port}"
    wait_http(base)
    c = Client(base)
    st, d = c.call("POST", "/api/pin/setup", {"pin": "1234"})
    check(st == 200, (st, d))
    st, d = c.call("POST", "/api/junq/profile/create", {"name": sub.upper()})
    check(st == 200, (st, d))
    return c, d["junq"]["node_id"], d["junq"]["pub_path"]


def wait_sent(client: Client, chat_id: str, text: str, timeout: float = 25):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        st, d = client.call("GET", f"/api/chats/{chat_id}/messages")
        for msg in d.get("messages", []):
            if msg.get("text") == text and msg.get("out"):
                last = msg
                for stage in msg.get("stages", []):
                    if stage.get("key") == "sent_network":
                        return msg, stage
        time.sleep(0.15)
    raise RuntimeError(f"sent_network timeout for {text}: {last}")


def main() -> int:
    work = pathlib.Path(tempfile.mkdtemp(prefix="junq-web-net-"))
    node_bin = find_bin("junq-node")
    client_bin = find_bin("junq-client")
    env = os.environ.copy()
    env["JUNQ_PASS"] = "testpass"
    procs: list[tuple[subprocess.Popen, object]] = []
    try:
        relay_dir = work / "relay"
        init = subprocess.run(
            [node_bin, "--init", "--dir", str(relay_dir), "--name", "r"],
            env=env, capture_output=True, text=True, timeout=60)
        check(init.returncode == 0, init.stderr or init.stdout)
        relay_id = ""
        for line in init.stdout.splitlines():
            if line.startswith("node_id="):
                relay_id = line.split("=", 1)[1].strip()
        check(bool(relay_id))
        relay_port = free_port()
        relay_log = open(work / "relay.log", "w", encoding="utf-8")
        relay_proc = subprocess.Popen(
            [node_bin, "--run", "--dir", str(relay_dir),
             "--listen", str(relay_port), "--bind-any",
             "--forward-delay-min-ms", "30", "--forward-delay-max-ms", "80",
             "--require-pow", "1", "--pow-min-bits", "0",
             "--allow-instant", "1", "--beacon-threshold", "1",
             "--name", "r"],
            env=env, stdout=relay_log, stderr=subprocess.STDOUT, text=True,
        )
        procs.append((relay_proc, relay_log))
        relay_started = time.time()
        time.sleep(1.2)
        relay_hop = f"{relay_id}:{relay_dir / 'junq.pub'}"

        port_a = free_port()
        port_b = free_port()
        ca, a_id, a_pub = setup_web(work, port_a, "aweb", client_bin, procs)
        cb, b_id, b_pub = setup_web(work, port_b, "bweb", client_bin, procs)
        peer = f"127.0.0.1:{relay_port}"
        for c in (ca, cb):
            st, d = c.call("POST", "/api/junq/network",
                           {"peer": peer, "relay_hop": relay_hop})
            check(st == 200, (st, d))
        st, d = ca.call("POST", "/api/chats",
                        {"name": "B", "contact": {"node_id": b_id,
                                                  "pub_file": b_pub}})
        check(st == 200, (st, d))
        a_chat = d["chat"]["id"]
        st, d = cb.call("POST", "/api/chats",
                        {"name": "A", "contact": {"node_id": a_id,
                                                  "pub_file": a_pub}})
        check(st == 200, (st, d))
        b_chat = d["chat"]["id"]

        # Wait for both workers.
        deadline = time.time() + 30
        while time.time() < deadline:
            st, da = ca.call("GET", "/api/junq/storage")
            st2, db = cb.call("GET", "/api/junq/storage")
            if (da.get("storage", {}).get("worker_running") and
                    db.get("storage", {}).get("worker_running")):
                break
            time.sleep(0.5)
        # A single-relay beacon finalizes its first seed at the next 15s
        # epoch boundary; leaf workers fetch it over the signed JGS control
        # response and then pay a verifiable route ticket.
        remaining = 18.0 - (time.time() - relay_started)
        if remaining > 0:
            time.sleep(remaining)
        time.sleep(1.5)

        times = {}
        for bits, text in ((0, "net-pow-0"), (3, "net-pow-3")):
            st, d = ca.call("POST", f"/api/chats/{a_chat}/messages",
                            {"text": text,
                             "options": {"pow_bits": bits, "hops": 2,
                                         "cover": False, "instant": True}})
            check(st == 200, (st, d))
            msg, stage = wait_sent(ca, a_chat, text)
            times[text] = stage["ts"] - msg["ts"]
        check(times["net-pow-3"] - times["net-pow-0"] > 500, times)

        # Both messages must arrive and ACK must mark the outgoing delivered.
        seen = set()
        ack_deadline = time.time() + 30
        while time.time() < ack_deadline:
            st, db = cb.call("GET", f"/api/chats/{b_chat}/messages")
            for msg in db.get("messages", []):
                if not msg.get("out") and msg.get("text") in (
                        "net-pow-0", "net-pow-3"):
                    seen.add(msg["text"])
            st, da = ca.call("GET", f"/api/chats/{a_chat}/messages")
            statuses = {
                m.get("text"): m.get("status") for m in da.get("messages", [])
                if m.get("out") and m.get("text") in ("net-pow-0", "net-pow-3")
            }
            if (seen == {"net-pow-0", "net-pow-3"} and
                    all(s in ("delivered", "read")
                        for s in statuses.values()) and
                    len(statuses) == 2):
                break
            time.sleep(0.4)
        check(seen == {"net-pow-0", "net-pow-3"}, seen)
        check(all(s in ("delivered", "read") for s in statuses.values()),
              statuses)
        print("WEB_NETWORK_OK", times, statuses)
        return 0
    finally:
        for proc, log in reversed(procs):
            proc.terminate()
            try:
                proc.wait(timeout=4)
            except Exception:
                proc.kill()
            try:
                log.close()
            except Exception:
                pass
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
