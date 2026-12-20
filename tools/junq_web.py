#!/usr/bin/env python3
"""junq local web interface (Telegram-style MVP).

Serves the static UI from ../web and a small local JSON API with PIN login.
State is persisted to a JSON file; no third-party dependencies.
"""

from __future__ import annotations

import argparse
import atexit
import base64
import hashlib
import hmac
import ipaddress
import json
import mimetypes
import os
import queue
import re
import secrets
import shutil
import socket
import subprocess
import sys
import threading
import time
from http import cookies, server as http_server
from pathlib import Path
from urllib.parse import parse_qs, urlparse

PIN_RE = re.compile(r"^\d{4,8}$")
PBKDF2_ITERATIONS = 120_000
SESSION_TTL_MS = 24 * 60 * 60 * 1000
MAX_BODY = 1 * 1024 * 1024
LOGIN_MAX_FAILURES = 5
LOGIN_FAILURE_WINDOW_MS = 5 * 60 * 1000
LOGIN_LOCKOUT_MS = 60 * 1000
AUTOLOCK_OPTIONS = (0, 1, 5, 15, 30)
AUDIT_LIMIT = 200
OFFLINE_FALLBACK_MS = 8000
def _env_positive_float(name: str, default: float) -> float:
    try:
        value = float(os.environ.get(name, ""))
        return value if value > 0 else default
    except ValueError:
        return default


def _env_positive_int(name: str, default: int) -> int:
    try:
        value = int(os.environ.get(name, ""))
        return value if value > 0 else default
    except ValueError:
        return default


API_RATE_BURST = _env_positive_float("JUNQ_WEB_RATE_BURST", 240.0)
API_RATE_WINDOW_MS = _env_positive_int("JUNQ_WEB_RATE_WINDOW_MS", 10_000)
API_RATE_REFILL_PER_MS = API_RATE_BURST / API_RATE_WINDOW_MS
TOKEN_TTL_MAX_DAYS = 365
JUNQ_WEB_VERSION = "0.1"


def now_ms() -> int:
    return int(time.time() * 1000)


def new_id(prefix: str) -> str:
    return f"{prefix}_{secrets.token_hex(8)}"


def make_summary(chat: dict) -> dict:
    messages = chat.get("messages") or []
    last = messages[-1] if messages else None
    return {
        "id": chat["id"],
        "name": chat.get("name", "Чат"),
        "type": chat.get("type", "user"),
        "status": chat.get("status", ""),
        "online": bool(chat.get("online", False)),
        "avatar_color": chat.get("avatar_color", "#3390ec"),
        "unread": int(chat.get("unread", 0)),
        "pinned": bool(chat.get("pinned", False)),
        "last_message": last.get("text", "") if last else "",
        "last_sender": last.get("sender", "") if last else "",
        "last_out": bool(last.get("out", False)) if last else False,
        "last_ts": int(last.get("ts", 0)) if last else 0,
        "transport": "junq" if isinstance(chat.get("contact"), dict)
        else "demo",
        "contact_node_id": (str(chat["contact"].get("node_id", ""))
                            if isinstance(chat.get("contact"), dict) else ""),
        "contact_fingerprint": (str(chat["contact"].get("fingerprint", ""))
                                if isinstance(chat.get("contact"), dict) else ""),
    }


def pow_meta(bits: int) -> dict:
    bits = max(0, min(4, int(bits)))
    cost_ms = 1500 * (1 << bits)
    weight = 1 if bits == 0 else (1 << bits) * bits
    params = "Argon2id V0" if bits == 0 else f"Argon2id V0×{1 << bits}"
    return {
        "bits": bits,
        "params": params,
        "cost_ms": cost_ms,
        "weight": weight,
    }


def route_meta(hops: int, cover: bool) -> dict:
    hops = max(1, min(3, int(hops)))
    return {
        "hops": hops,
        "delay_budget_ms": hops * 1000,
        "cover": bool(cover),
    }


def short_node(node_id: str) -> str:
    text = str(node_id or "").strip().lower()
    return f"{text[:8]}…" if len(text) > 10 else text


def relay_node_id(relay_hop: str) -> str:
    text = str(relay_hop or "").strip()
    return text.split(":", 1)[0] if ":" in text else ""


def read_public_identity(pub_file: str) -> tuple[str, str]:
    path = Path(str(pub_file or "")).expanduser()
    if not path.is_file():
        raise ValueError("bad_pub_file")
    try:
        raw = path.read_text(encoding="ascii", errors="strict")
    except (OSError, UnicodeError):
        raise ValueError("bad_pub_file")
    lines = raw.splitlines()
    if len(lines) < 3 or lines[0].strip() != "JQPUB1":
        raise ValueError("bad_pub_file")
    sign_pk = lines[1].strip().lower()
    kem_pk = lines[2].strip().lower()
    if (not re.fullmatch(r"[0-9a-f]+", sign_pk) or
            not re.fullmatch(r"[0-9a-f]+", kem_pk) or
            len(sign_pk) > 20000 or len(kem_pk) > 20000):
        raise ValueError("bad_pub_file")
    return sign_pk, kem_pk


def contact_fingerprint(node_id: str, sign_pk: str) -> str:
    digest = hashlib.sha256(
        ("junq-contact-fingerprint-v1:" +
         str(node_id or "").strip().lower() + ":" +
         str(sign_pk or "").strip().lower()).encode("ascii", "ignore")
    ).hexdigest()[:32]
    return "-".join(digest[i:i + 4] for i in range(0, 32, 4))


def offline_mailbox_salt(node_a: str, node_b: str) -> str:
    pair = ":".join(sorted([
        str(node_a or "").strip().lower(),
        str(node_b or "").strip().lower(),
    ]))
    return hashlib.sha256(
        ("junq-offline-mailbox-v1:" + pair).encode("utf-8")
    ).hexdigest()[:32]


# Offline mailbox reads the current and previous hour-start columns.
OFFLINE_MAILBOX_HOURS = 6
OFFLINE_MAILBOX_MAX_HOURS = 6


def valid_hop_spec(spec: str) -> bool:
    text = str(spec or "").strip()
    if ":" not in text:
        return False
    node, _, path = text.partition(":")
    if not re.fullmatch(r"[0-9a-f]{64}", node) or not path:
        return False
    return Path(path).expanduser().is_file()


def duration_label(cost_ms: int) -> str:
    if cost_ms % 1000 == 0:
        return f"{cost_ms // 1000} с"
    return f"{cost_ms / 1000:.1f} с"


def make_stages(
    out: bool,
    status: str,
    ts: int,
    pow_bits: int,
    hops: int,
    cover: bool,
) -> list[dict]:
    p = pow_meta(pow_bits)
    r = route_meta(hops, cover)
    cost = duration_label(p["cost_ms"])
    route_detail = f"{r['hops']} хоп(а) · бюджет {duration_label(r['delay_budget_ms'])}"
    if r["cover"]:
        route_detail += " · cover вкл"
    if out:
        stages = [
            {"key": "created", "label": "Создано", "detail": "Локальная сессия",
             "ts": ts},
            {"key": "pow", "label": "PoW оплачен",
             "detail": f"{p['bits']} бит · {cost} · {p['params']}",
             "ts": ts + 1},
            {"key": "routed", "label": "Передано в onion-маршрут",
             "detail": route_detail, "ts": ts + 2},
        ]
        if status in ("delivered", "read"):
            stages.append({
                "key": "delivered", "label": "Доставлено",
                "detail": "BS-local / федерация (прототип)", "ts": ts + 3,
            })
        if status == "read":
            stages.append({
                "key": "read", "label": "Прочитано",
                "detail": "получатель открыл чат", "ts": ts + 4,
            })
        return stages
    return [
        {"key": "created", "label": "Создано отправителем",
         "detail": "удалённая сторона", "ts": ts},
        {"key": "pow", "label": "PoW проверен",
         "detail": f"{p['bits']} бит · {p['params']}", "ts": ts + 1},
        {"key": "received", "label": "Получено",
         "detail": "локальная федерация (прототип)", "ts": ts + 2},
    ]


def default_chats() -> list[dict]:
    t = now_ms()

    def msg(
        text: str,
        out: bool,
        minutes_ago: int,
        sender: str = "",
        pow_bits: int = 0,
        hops: int = 3,
        cover: bool = False,
    ) -> dict:
        ts = t - minutes_ago * 60_000
        status = "read" if out else "received"
        p = pow_meta(pow_bits)
        r = route_meta(hops, cover)
        item = {
            "id": new_id("m"),
            "text": text,
            "out": out,
            "ts": ts,
            "status": status,
            "pow": p,
            "route": r,
            "cover": r["cover"],
            "stages": make_stages(out, status, ts, pow_bits, hops, cover),
        }
        if sender:
            item["sender"] = sender
        return item

    return [
        {
            "id": "saved",
            "name": "Избранное",
            "type": "saved",
            "status": "сохранённые сообщения",
            "online": False,
            "avatar_color": "#3390ec",
            "unread": 0,
            "pinned": True,
            "messages": [
                msg("Заметки, ссылки и файлы будут здесь.\n"
                    "Это локальное веб-представление junq.", True, 180),
            ],
        },
        {
            "id": "junq",
            "name": "junq",
            "type": "service",
            "status": "официальный сервис",
            "online": True,
            "avatar_color": "#2aabee",
            "unread": 0,
            "pinned": True,
            "messages": [
                msg("Добро пожаловать в junq!",
                    False, 65, "junq"),
                msg("Это веб-прототип интерфейса. Ядро уже умеет "
                    "PQ-шифрование, onion-маршруты, blind storage, "
                    "seed-историю и синхронизацию федераций.",
                    False, 64, "junq"),
                msg("Следующие шаги — подключить локальный демон, "
                    "автоподбор маршрутов и доставку сообщений.",
                    False, 63, "junq"),
            ],
        },
        {
            "id": "alexey",
            "name": "Алексей",
            "type": "user",
            "status": "был(а) недавно",
            "online": False,
            "avatar_color": "#e17076",
            "unread": 1,
            "pinned": False,
            "messages": [
                msg("Привет! Как продвигается junq?",
                    False, 34),
                msg("База готова, переходим к веб-интерфейсу.",
                    True, 31),
                msg("Отлично! Скинь скрин, когда будет готово.",
                    False, 27),
            ],
        },
        {
            "id": "team",
            "name": "Команда junq",
            "type": "group",
            "status": "3 участника",
            "online": False,
            "avatar_color": "#7f91a4",
            "unread": 2,
            "pinned": False,
            "messages": [
                msg("Собрали макет чата в стиле Telegram.",
                    False, 120, "Марина"),
                msg("Добавим экран входа по PIN-коду.",
                    False, 116, "Илья"),
                msg("Ок, начинаем с веба в браузере.",
                    True, 110),
            ],
        },
    ]


def default_state() -> dict:
    return {
        "version": 1,
        "pin": None,
        "profile": {"name": "Вы", "username": "@junq"},
        "settings": {"theme": "light", "autolock_minutes": 15},
        "chats": default_chats(),
        "api_tokens": [],
        "audit_log": [],
        "created_at": now_ms(),
    }


def derive_vault_key(pin: str, salt: bytes, iterations: int) -> bytes:
    return hashlib.pbkdf2_hmac(
        "sha256", pin.encode("utf-8"), salt + b":junq-vault-v1", iterations,
        dklen=32,
    )


def encrypt_vault_secret(secret: str, key: bytes) -> dict:
    nonce = secrets.token_bytes(16)
    data = secret.encode("utf-8")
    stream = bytearray()
    counter = 0
    while len(stream) < len(data):
        stream.extend(hmac.new(
            key, b"junq-vault-v1" + nonce + counter.to_bytes(8, "big"),
            hashlib.sha256).digest())
        counter += 1
    ciphertext = bytes(a ^ b for a, b in zip(data, stream))
    tag = hmac.new(key, b"junq-vault-tag-v1" + nonce + ciphertext,
                   hashlib.sha256).digest()
    return {
        "algorithm": "hmac-sha256-ctr+v1",
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
        "tag": base64.b64encode(tag).decode("ascii"),
    }


def decrypt_vault_secret(record: dict, key: bytes) -> str | None:
    try:
        nonce = base64.b64decode(record["nonce"])
        ciphertext = base64.b64decode(record["ciphertext"])
        expected_tag = base64.b64decode(record["tag"])
    except (KeyError, ValueError, TypeError):
        return None
    actual_tag = hmac.new(key, b"junq-vault-tag-v1" + nonce + ciphertext,
                          hashlib.sha256).digest()
    if not hmac.compare_digest(actual_tag, expected_tag):
        return None
    stream = bytearray()
    counter = 0
    while len(stream) < len(ciphertext):
        stream.extend(hmac.new(
            key, b"junq-vault-v1" + nonce + counter.to_bytes(8, "big"),
            hashlib.sha256).digest())
        counter += 1
    plain = bytes(a ^ b for a, b in zip(ciphertext, stream))
    try:
        return plain.decode("utf-8")
    except UnicodeDecodeError:
        return None


class AppState:
    def __init__(self, path: Path, reconcile: bool = True):
        self.path = path
        self.lock = threading.RLock()
        self.sessions: dict[str, int] = {}
        self.session_activity: dict[str, int] = {}
        self.login_failures: list[int] = []
        self.login_locked_until = 0
        self.subscribers: list[queue.Queue] = []
        self.vault_key: bytes | None = None
        self.active_passphrase: str | None = None
        self.junq_client_override: str | None = None
        self.inbox_lock = threading.RLock()
        self.inbox_process: subprocess.Popen | None = None
        self.inbox_thread: threading.Thread | None = None
        self.inbox_config = None
        self.inbox_contact_chats: list[str] = []
        self.pending_sends: dict[str, dict] = {}
        self.storage_lock = threading.Lock()
        self._offline_check_lock = threading.Lock()
        self._offline_check_pending = False
        self.offline_inflight: set[tuple[str, str]] = set()
        self._worker_restart_timer: threading.Timer | None = None
        self._worker_restart_generation = 0
        self._api_rate: dict[str, tuple[float, int]] = {}
        self.rate_limited_count = 0
        self.state = self._load()
        if reconcile:
            self._reconcile_interrupted_messages()

    def _reconcile_interrupted_messages(self) -> None:
        changed = False
        with self.lock:
            for chat in self.state.get("chats", []):
                for msg in chat.get("messages", []):
                    if (msg.get("out") and msg.get("transport") == "junq"
                            and msg.get("status") == "sent"):
                        msg["status"] = "failed"
                        msg["interrupted"] = True
                        stages = msg.setdefault("stages", [])
                        if not any(s.get("key") == "interrupted"
                                   for s in stages):
                            stages.append({
                                "key": "interrupted",
                                "label": "Отправка прервана",
                                "detail": (
                                    "веб-сервер был перезапущен до "
                                    "подтверждения доставки; отправьте "
                                    "сообщение повторно"
                                ),
                                "ts": now_ms(),
                            })
                        changed = True
            if changed:
                self._save_locked()
                self.audit("interrupted_messages_recovered",
                           "stale sent messages marked failed")

    def _load(self) -> dict:
        if self.path.exists():
            try:
                with self.path.open("r", encoding="utf-8") as f:
                    data = json.load(f)
                if isinstance(data, dict):
                    data.setdefault("pin", None)
                    data.setdefault("profile", {"name": "Вы",
                                                "username": "@junq"})
                    data.setdefault("settings", {"theme": "light"})
                    data["settings"].setdefault("autolock_minutes", 15)
                    data.setdefault("chats", [])
                    data.setdefault("api_tokens", [])
                    data.setdefault("audit_log", [])
                    return data
            except (OSError, ValueError):
                pass
        state = default_state()
        self.state = state
        self._save_locked()
        return state

    def _save_locked(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(self.path.suffix + ".tmp")
        with tmp.open("w", encoding="utf-8") as f:
            json.dump(self.state, f, ensure_ascii=False, indent=2)
            f.flush()
            os.fsync(f.fileno())
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, self.path)

    def save(self) -> None:
        with self.lock:
            self._save_locked()

    # ---- PIN / sessions ----
    @staticmethod
    def _derive_pin(pin: str, salt: bytes, iterations: int) -> bytes:
        return hashlib.pbkdf2_hmac("sha256", pin.encode("utf-8"), salt,
                                   iterations)

    def has_pin(self) -> bool:
        with self.lock:
            return self.state.get("pin") is not None

    def set_pin(self, pin: str) -> None:
        salt = secrets.token_bytes(16)
        digest = self._derive_pin(pin, salt, PBKDF2_ITERATIONS)
        with self.lock:
            self.state["pin"] = {
                "algorithm": "pbkdf2-sha256",
                "iterations": PBKDF2_ITERATIONS,
                "salt": base64.b64encode(salt).decode("ascii"),
                "hash": base64.b64encode(digest).decode("ascii"),
            }
            self._save_locked()

    def verify_pin(self, pin: str) -> bool:
        with self.lock:
            record = self.state.get("pin")
            if not isinstance(record, dict):
                return False
            try:
                salt = base64.b64decode(record["salt"])
                expected = base64.b64decode(record["hash"])
                iterations = int(record.get("iterations", PBKDF2_ITERATIONS))
            except (KeyError, ValueError, TypeError):
                return False
        actual = self._derive_pin(pin, salt, iterations)
        return hmac.compare_digest(actual, expected)

    def audit(self, action: str, detail: str = "") -> None:
        entry = {
            "ts": now_ms(),
            "action": str(action)[:64],
            "detail": str(detail)[:200],
        }
        with self.lock:
            log = self.state.setdefault("audit_log", [])
            log.append(entry)
            if len(log) > AUDIT_LIMIT:
                del log[: len(log) - AUDIT_LIMIT]
            self._save_locked()

    def list_audit(self, limit: int = 50) -> list[dict]:
        limit = max(1, min(int(limit), AUDIT_LIMIT))
        with self.lock:
            log = list(self.state.get("audit_log", []))
        return list(reversed(log[-limit:]))

    def login_lock_remaining(self) -> int:
        with self.lock:
            locked_until = self.login_locked_until
            now = now_ms()
            if locked_until > now:
                return locked_until - now
            if locked_until:
                self.login_locked_until = 0
            return 0

    def _prune_login_failures_locked(self, now: int) -> None:
        self.login_failures = [
            ts for ts in self.login_failures
            if now - ts <= LOGIN_FAILURE_WINDOW_MS
        ]

    def login_attempts_left(self) -> int:
        with self.lock:
            now = now_ms()
            if self.login_locked_until > now:
                return 0
            self._prune_login_failures_locked(now)
            return max(0, LOGIN_MAX_FAILURES - len(self.login_failures))

    def record_login_failure(self) -> int:
        with self.lock:
            now = now_ms()
            if self.login_locked_until > now:
                return self.login_locked_until - now
            self._prune_login_failures_locked(now)
            self.login_failures.append(now)
            if len(self.login_failures) >= LOGIN_MAX_FAILURES:
                self.login_failures = []
                self.login_locked_until = now + LOGIN_LOCKOUT_MS
                return LOGIN_LOCKOUT_MS
            return 0

    def clear_login_failures(self) -> None:
        with self.lock:
            self.login_failures = []
            self.login_locked_until = 0

    def _autolock_ms_locked(self) -> int:
        settings = self.state.get("settings") or {}
        try:
            minutes = int(settings.get("autolock_minutes", 15))
        except (TypeError, ValueError):
            minutes = 15
        return max(0, minutes) * 60 * 1000

    def create_session(self) -> str:
        token = secrets.token_urlsafe(32)
        now = now_ms()
        with self.lock:
            self.sessions[token] = now + SESSION_TTL_MS
            self.session_activity[token] = now
        return token

    def check_session(self, token: str | None) -> bool:
        if not token:
            return False
        autolocked = False
        empty = False
        valid = False
        with self.lock:
            expires = self.sessions.get(token)
            if expires is None:
                return False
            now = now_ms()
            if expires < now:
                self.sessions.pop(token, None)
                self.session_activity.pop(token, None)
                empty = not self.sessions
            else:
                autolock_ms = self._autolock_ms_locked()
                last = self.session_activity.get(token, now)
                if autolock_ms > 0 and now - last > autolock_ms:
                    self.sessions.pop(token, None)
                    self.session_activity.pop(token, None)
                    autolocked = True
                    empty = not self.sessions
                else:
                    self.session_activity[token] = now
                    valid = True
        if autolocked:
            self.audit("session_autolocked", "idle timeout")
        if empty:
            self.lock_vault()
        return valid

    def drop_session(self, token: str | None) -> None:
        empty = False
        if token:
            with self.lock:
                self.sessions.pop(token, None)
                self.session_activity.pop(token, None)
                empty = not self.sessions
        if empty:
            self.lock_vault()

    def change_pin(self, old_pin: str, new_pin: str) -> None:
        if self.login_lock_remaining() > 0:
            raise ValueError("login_locked")
        if not self.verify_pin(old_pin):
            self.record_login_failure()
            self.audit("pin_change_fail", "wrong current PIN")
            raise ValueError("bad_old_pin")
        with self.lock:
            salt = secrets.token_bytes(16)
            digest = self._derive_pin(new_pin, salt, PBKDF2_ITERATIONS)
            new_key = derive_vault_key(new_pin, salt, PBKDF2_ITERATIONS)
            junq = (self.state.get("profile") or {}).get("junq")
            if isinstance(junq, dict) and isinstance(
                    junq.get("passphrase_enc"), dict):
                if self.active_passphrase is None:
                    raise ValueError("vault_locked")
                junq["passphrase_enc"] = encrypt_vault_secret(
                    self.active_passphrase, new_key)
            self.state["pin"] = {
                "algorithm": "pbkdf2-sha256",
                "iterations": PBKDF2_ITERATIONS,
                "salt": base64.b64encode(salt).decode("ascii"),
                "hash": base64.b64encode(digest).decode("ascii"),
            }
            self.vault_key = new_key
            self.sessions.clear()
            self.session_activity.clear()
            self.login_failures = []
            self.login_locked_until = 0
            self._save_locked()
        self.audit("pin_changed", "")

    def unlock_vault(self, pin: str) -> bool:
        with self.lock:
            record = self.state.get("pin")
            if not isinstance(record, dict):
                return False
            try:
                salt = base64.b64decode(record["salt"])
                iterations = int(record.get("iterations", PBKDF2_ITERATIONS))
            except (KeyError, ValueError, TypeError):
                return False
            key = derive_vault_key(pin, salt, iterations)
            junq = (self.state.get("profile") or {}).get("junq")
            passphrase = None
            if isinstance(junq, dict) and isinstance(junq.get("passphrase_enc"), dict):
                passphrase = decrypt_vault_secret(junq["passphrase_enc"], key)
                if passphrase is None:
                    return False
            self.vault_key = key
            self.active_passphrase = passphrase
        self.sync_inbox_worker()
        self._schedule_offline_check()
        return True

    def lock_vault(self) -> None:
        self.stop_inbox_worker()
        with self.lock:
            self.vault_key = None
            self.active_passphrase = None

    # ---- local junq profile ----
    def _find_junq_binary(self, name: str) -> str | None:
        candidates: list[Path] = []
        if name == "junq-client" and self.junq_client_override:
            candidates.append(Path(self.junq_client_override))
        if name == "junq-node" and self.junq_client_override:
            candidates.append(Path(self.junq_client_override).with_name("junq-node"))
        env_dir = os.environ.get("JUNQ_BIN_DIR")
        if env_dir:
            candidates.append(Path(env_dir) / name)
        root = Path(__file__).resolve().parent.parent
        for folder in ("bin", "build-check", "build", "build-debug",
                       "build-release"):
            candidates.append(root / folder / name)
        which = shutil.which(name)
        if which:
            candidates.append(Path(which))
        for candidate in candidates:
            for path in (candidate, candidate.with_name(candidate.name + ".exe")):
                if path.is_file() and os.access(path, os.X_OK):
                    return str(path)
        return None

    def find_junq_client(self) -> str | None:
        return self._find_junq_binary("junq-client")

    def find_junq_node(self) -> str | None:
        return self._find_junq_binary("junq-node")

    # ---- real inbox worker (junq-node child) ----
    def _inbox_desired_config(self):
        with self.lock:
            junq = (self.state.get("profile") or {}).get("junq")
            if not isinstance(junq, dict) or self.active_passphrase is None:
                return None
            profile_dir = self.path.parent / junq.get("dir", "profile")
            if not (profile_dir / "junq.id").is_file():
                return None
            network = junq.get("network")
            if not isinstance(network, dict):
                return None
            peer = str(network.get("peer", "")).strip()
            relay_hop = str(network.get("relay_hop", "")).strip()
            if not peer or not relay_hop:
                return None
            contacts: list[tuple[str, str]] = []
            for chat in self.state.get("chats", []):
                contact = chat.get("contact")
                if isinstance(contact, dict):
                    pub_file = str(contact.get("pub_file", ""))
                    node_id = str(contact.get("node_id", "")).strip()
                    if pub_file and Path(pub_file).is_file():
                        spec = f"{node_id}:{pub_file}" if node_id else pub_file
                        contacts.append((str(chat.get("id", "")), spec))
                        if len(contacts) >= 8:
                            break
            if not contacts:
                return None
            binary = self.find_junq_node()
            if binary is None:
                return None
            return (
                binary,
                str(profile_dir),
                peer,
                relay_hop,
                tuple(contacts),
                self.active_passphrase,
                str(junq.get("name") or "web"),
            )

    def _stop_inbox_locked(self) -> None:
        proc = self.inbox_process
        thread = self.inbox_thread
        pending = list(self.pending_sends.items())
        self.pending_sends.clear()
        self.inbox_process = None
        self.inbox_thread = None
        self.inbox_config = None
        self.inbox_contact_chats = []
        if proc is not None:
            try:
                if proc.stdin is not None:
                    proc.stdin.close()
            except OSError:
                pass
            try:
                proc.wait(timeout=1.5)
            except Exception:
                try:
                    proc.terminate()
                    proc.wait(timeout=1.5)
                except Exception:
                    try:
                        proc.kill()
                        proc.wait(timeout=1)
                    except Exception:
                        pass
            try:
                if proc.stdout is not None:
                    proc.stdout.close()
            except OSError:
                pass
            try:
                if proc.stdin is not None:
                    proc.stdin.close()
            except OSError:
                pass
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=1)
        for _, meta in pending:
            self._resolve_pending(meta, False, "worker_stopped")

    def _cancel_worker_restart_locked(self) -> None:
        self._worker_restart_generation += 1
        if self._worker_restart_timer is not None:
            self._worker_restart_timer.cancel()
            self._worker_restart_timer = None

    def _schedule_worker_restart(self, delay: float = 1.5) -> None:
        with self.inbox_lock:
            self._cancel_worker_restart_locked()
            generation = self._worker_restart_generation

            def restart() -> None:
                with self.inbox_lock:
                    if generation != self._worker_restart_generation:
                        return
                    self._worker_restart_timer = None
                self.sync_inbox_worker()

            timer = threading.Timer(delay, restart)
            timer.daemon = True
            self._worker_restart_timer = timer
            timer.start()

    def stop_inbox_worker(self) -> None:
        with self.inbox_lock:
            self._cancel_worker_restart_locked()
            self._stop_inbox_locked()

    def _inbox_reader(self, proc: subprocess.Popen, chat_ids: list[str]) -> None:
        try:
            for raw in proc.stdout:
                line = raw.rstrip("\r\n")
                if line.startswith("JUNQ_INBOX "):
                    self._handle_inbox_line(line, chat_ids)
                elif line.startswith("JUNQ_SEND "):
                    self._handle_send_line(line)
                elif line.startswith("JUNQ_ACK "):
                    self._handle_ack_line(line)
                elif line.startswith("JUNQ_READ "):
                    self._handle_read_line(line)
        except (OSError, ValueError):
            pass
        finally:
            pending = []
            with self.inbox_lock:
                if self.inbox_process is proc:
                    self.inbox_process = None
                    self.inbox_thread = None
                    self.inbox_config = None
                    self.inbox_contact_chats = []
                    pending = list(self.pending_sends.items())
                    self.pending_sends.clear()
            for _, meta in pending:
                self._resolve_pending(meta, False, "worker_exited")

    def _parse_kv_line(self, line: str) -> dict:
        fields = {}
        for token in line.split(" ")[1:]:
            if "=" in token:
                key, value = token.split("=", 1)
                fields[key] = value
        return fields

    def _handle_inbox_line(self, line: str, chat_ids: list[str]) -> None:
        fields = self._parse_kv_line(line)
        try:
            idx = int(fields.get("contact", "-1"))
            length = int(fields.get("len", "-1"))
            data = bytes.fromhex(fields.get("hex", ""))
        except ValueError:
            return
        if idx < 0 or idx >= len(chat_ids) or len(data) != length:
            return
        text = data.decode("utf-8", errors="replace")
        remote_id = fields.get("id", "")
        self._deliver_inbox(chat_ids[idx], text,
                            remote_id if remote_id else None)

    def _resolve_pending(self, meta: dict, ok: bool, code: str,
                         route_ids: list[str] | None = None) -> None:
        if meta.get("kind") == "receipt":
            if not ok:
                attempt = int(meta.get("attempt", 1))
                if (attempt < 3 and meta.get("chat_id") and
                        meta.get("payload_hex")):
                    self._schedule_control_retry(str(meta["chat_id"]), meta,
                                                  1.5)
                else:
                    control = meta.get("control", "receipt")
                    self.audit(f"{control}_send_failed", f"code={code}")
            return
        self._apply_send_result(
            meta["chat_id"], meta["message_id"], ok, code,
            meta.get("hops", 2), meta.get("cover", False),
            route_ids=route_ids,
        )

    def _handle_send_line(self, line: str) -> None:
        fields = self._parse_kv_line(line)
        send_id = fields.get("id", "")
        with self.inbox_lock:
            meta = self.pending_sends.pop(send_id, None)
        if meta is None:
            return
        ok = fields.get("ok") == "1"
        code = fields.get("code", "send_failed")
        route_ids = None
        route_field = fields.get("route", "")
        if route_field:
            parsed = [
                token for token in route_field.split(",")
                if re.fullmatch(r"[0-9a-f]{64}", token)
            ]
            if parsed:
                route_ids = parsed
        self._resolve_pending(meta, ok, code, route_ids)

    def _find_outgoing(self, token: str):
        for chat in self.state.get("chats", []):
            for msg in chat.get("messages", []):
                if not msg.get("out") or msg.get("transport") != "junq":
                    continue
                if msg.get("id") == token:
                    return chat, msg
        return None, None

    def _handle_ack_line(self, line: str) -> None:
        fields = self._parse_kv_line(line)
        token = fields.get("id", "")
        if not token:
            return
        update = None
        chat_summary = None
        chat_id_out = None
        with self.lock:
            chat, msg = self._find_outgoing(token)
            if msg is not None:
                if msg.get("status") in ("delivered", "read", "failed"):
                    return
                msg["status"] = "delivered"
                stages = msg.setdefault("stages", [])
                if not any(s.get("key") == "delivered" for s in stages):
                    stages.append({
                        "key": "delivered",
                        "label": "Доставлено",
                        "detail": "подтверждение получателя (ACK)",
                        "ts": now_ms(),
                    })
                update = dict(msg)
                chat_summary = make_summary(chat)
                chat_id_out = chat.get("id")
                self._save_locked()
        if update is not None and chat_id_out is not None:
            self.publish("message_update", {
                "chat_id": chat_id_out,
                "message": update,
                "chat": chat_summary,
            })

    def _handle_read_line(self, line: str) -> None:
        fields = self._parse_kv_line(line)
        token = fields.get("id", "")
        if not token:
            return
        update = None
        chat_summary = None
        chat_id_out = None
        with self.lock:
            chat, msg = self._find_outgoing(token)
            if msg is not None:
                if msg.get("status") in ("read", "failed"):
                    return
                stages = msg.setdefault("stages", [])
                if not any(s.get("key") == "delivered" for s in stages):
                    stages.append({
                        "key": "delivered",
                        "label": "Доставлено",
                        "detail": "подтверждение получателя (ACK)",
                        "ts": now_ms(),
                    })
                if not any(s.get("key") == "read" for s in stages):
                    stages.append({
                        "key": "read",
                        "label": "Прочитано",
                        "detail": "получатель открыл чат",
                        "ts": now_ms(),
                    })
                msg["status"] = "read"
                update = dict(msg)
                chat_summary = make_summary(chat)
                chat_id_out = chat.get("id")
                self._save_locked()
        if update is not None and chat_id_out is not None:
            self.publish("message_update", {
                "chat_id": chat_id_out,
                "message": update,
                "chat": chat_summary,
            })

    def _deliver_inbox(self, chat_id: str, text: str,
                       remote_id: str | None = None,
                       offline: bool = False) -> bool:
        with self.lock:
            chat = self.find_chat(chat_id)
            if chat is None:
                return False
            if remote_id:
                for existing in chat.get("messages", []):
                    if (existing.get("transport") == "junq" and
                            existing.get("remote_id") == remote_id):
                        return False
            ts = now_ms()
            route = route_meta(2, False)
            junq = (self.state.get("profile") or {}).get("junq")
            network = junq.get("network") if isinstance(junq, dict) else None
            self_id = str(junq.get("node_id", "")) \
                if isinstance(junq, dict) else ""
            contact = chat.get("contact") \
                if isinstance(chat.get("contact"), dict) else None
            if isinstance(network, dict) and network.get("relay_hop"):
                relay_id = relay_node_id(network.get("relay_hop", ""))
                route["path"] = [
                    {"node_id": relay_id, "role": "relay"},
                    {"node_id": self_id, "role": "exit"},
                ]
                if network.get("peer"):
                    route["peer"] = str(network.get("peer"))
            if contact is not None:
                route["from"] = str(contact.get("node_id", ""))
            message = {
                "id": new_id("m"),
                "text": text,
                "out": False,
                "ts": ts,
                "status": "received",
                "transport": "junq",
                "pow": pow_meta(0),
                "route": route,
                "cover": False,
                "stages": make_stages(False, "received", ts, 0, 2, False),
            }
            if remote_id:
                message["remote_id"] = remote_id
            if offline:
                message["offline"] = True
                message.setdefault("stages", []).append({
                    "key": "offline_received",
                    "label": "Из офлайн-хранилища",
                    "detail": "Blind Storage · BS-global",
                    "ts": ts + 1,
                })
            chat.setdefault("messages", []).append(message)
            chat["unread"] = int(chat.get("unread", 0)) + 1
            self._save_locked()
            summary = make_summary(chat)
        self.publish("chat_message", {"chat_id": chat_id,
                                      "messages": [message],
                                      "chat": summary})
        return True

    def sync_inbox_worker(self) -> None:
        desired = self._inbox_desired_config()
        with self.inbox_lock:
            self._cancel_worker_restart_locked()
            if (self.inbox_process is not None and
                    self.inbox_process.poll() is None and
                    self.inbox_config == desired):
                return
            self._stop_inbox_locked()
            if desired is None:
                return
            (binary, profile_dir, peer, relay_hop, contacts, passphrase,
             name) = desired
            cmd = [binary, "--run", "--dir", profile_dir, "--peer", peer,
                   "--trusted-entry", relay_hop, "--inbox-protocol",
                   "--control-stdin", "--name", name, "--pass-env", "JUNQ_PASS"]
            for _, pub_file in contacts:
                cmd.extend(["--contact", pub_file])
            env = os.environ.copy()
            env["JUNQ_PASS"] = passphrase
            try:
                proc = subprocess.Popen(
                    cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT, text=True, encoding="utf-8",
                    errors="replace", bufsize=1, env=env,
                )
            except OSError:
                return
            chat_ids = [chat_id for chat_id, _ in contacts]
            self.inbox_process = proc
            self.inbox_config = desired
            self.inbox_contact_chats = chat_ids
            thread = threading.Thread(
                target=self._inbox_reader, args=(proc, list(chat_ids)),
                daemon=True,
            )
            self.inbox_thread = thread
            thread.start()

    def junq_profile_public(self) -> dict:
        with self.lock:
            junq = (self.state.get("profile") or {}).get("junq")
            unlocked = self.vault_key is not None
            ready = self.active_passphrase is not None
            if not isinstance(junq, dict):
                return {
                    "exists": False,
                    "unlocked": unlocked,
                    "passphrase_ready": ready,
                    "binary": self.find_junq_client(),
                }
            profile_dir = self.path.parent / junq.get("dir", "profile")
            pub_path = self.path.parent / junq.get("pub_file",
                                                   "profile/junq.pub")
            sign_pk = str(junq.get("sign_pk", ""))
            node_id = str(junq.get("node_id", ""))
            return {
                "exists": True,
                "name": junq.get("name", ""),
                "node_id": node_id,
                "profile_dir": str(profile_dir),
                "pub_path": str(pub_path),
                "created_at": int(junq.get("created_at", 0)),
                "sign_pk": sign_pk,
                "fingerprint": (contact_fingerprint(node_id, sign_pk)
                                if sign_pk else ""),
                "unlocked": unlocked,
                "passphrase_ready": ready,
                "binary": self.find_junq_client(),
            }

    def junq_network_public(self) -> dict:
        with self.lock:
            junq = (self.state.get("profile") or {}).get("junq")
            net = junq.get("network") if isinstance(junq, dict) else None
            peer = str(net.get("peer", "")) if isinstance(net, dict) else ""
            relay_hop = str(net.get("relay_hop", "")) if isinstance(net, dict) else ""
            return {
                "configured": bool(peer and relay_hop),
                "peer": peer,
                "relay_hop": relay_hop,
            }

    def update_junq_network(self, peer: str, relay_hop: str) -> dict:
        with self.lock:
            junq = (self.state.get("profile") or {}).get("junq")
            if not isinstance(junq, dict):
                raise ValueError("profile_missing")
            junq["network"] = {"peer": peer, "relay_hop": relay_hop}
            self._save_locked()
        self.audit("network_updated", f"peer={peer} relay={relay_hop}")
        self.sync_inbox_worker()
        self._schedule_offline_check()
        return self.junq_network_public()

    # ---- blind storage / first-contact via profile CLI ----
    def storage_public(self) -> dict:
        with self.lock:
            junq = (self.state.get("profile") or {}).get("junq")
            unlocked = self.vault_key is not None
            passphrase_ready = self.active_passphrase is not None
            binary = self.find_junq_client() is not None
            worker_running = (self.inbox_process is not None and
                              self.inbox_process.poll() is None)
            if not isinstance(junq, dict):
                return {
                    "configured": False,
                    "profile_exists": False,
                    "unlocked": unlocked,
                    "passphrase_ready": passphrase_ready,
                    "binary": binary,
                    "worker_running": worker_running,
                    "mode": "global",
                    "target_hop": "",
                    "effective_target_hop": "",
                    "columns": 8,
                    "hours": OFFLINE_MAILBOX_HOURS,
                    "recipients": [],
                }
            network = junq.get("network") if isinstance(junq.get("network"), dict) else {}
            relay_hop = str(network.get("relay_hop", "")).strip()
            cfg = junq.get("storage") if isinstance(junq.get("storage"), dict) else {}
            mode = str(cfg.get("mode", "global"))
            if mode not in ("local", "global"):
                mode = "global"
            target = str(cfg.get("target_hop", "")).strip() or relay_hop
            try:
                columns = int(cfg.get("columns", 8))
            except (TypeError, ValueError):
                columns = 8
            if columns < 1 or columns > 256:
                columns = 8
            try:
                hours = int(cfg.get("hours", OFFLINE_MAILBOX_HOURS))
            except (TypeError, ValueError):
                hours = OFFLINE_MAILBOX_HOURS
            if hours < 1 or hours > OFFLINE_MAILBOX_MAX_HOURS:
                hours = OFFLINE_MAILBOX_HOURS
            profile_dir = self.path.parent / junq.get("dir", "profile")
            own_pub = self.path.parent / junq.get("pub_file", "profile/junq.pub")
            recipients = [{
                "label": "Я (профиль)",
                "pub_file": str(own_pub),
                "node_id": str(junq.get("node_id", "")),
            }]
            for chat in self.state.get("chats", []):
                contact = chat.get("contact")
                if isinstance(contact, dict):
                    pub_file = str(contact.get("pub_file", ""))
                    if pub_file and Path(pub_file).is_file():
                        recipients.append({
                            "label": str(chat.get("name", "контакт")),
                            "pub_file": pub_file,
                            "node_id": str(contact.get("node_id", "")),
                        })
            return {
                "configured": bool(network.get("peer") and relay_hop),
                "profile_exists": (profile_dir / "junq.id").is_file(),
                "node_id": str(junq.get("node_id", "")),
                "pub_path": str(own_pub),
                "peer": str(network.get("peer", "")),
                "relay_hop": relay_hop,
                "unlocked": unlocked,
                "passphrase_ready": passphrase_ready,
                "binary": binary,
                "worker_running": worker_running,
                "mode": mode,
                "target_hop": str(cfg.get("target_hop", "")).strip(),
                "effective_target_hop": target,
                "peer": str(cfg.get("peer", "")).strip(),
                "effective_peer": str(cfg.get("peer") or
                                      network.get("peer", "")).strip(),
                "columns": columns,
                "hours": hours,
                "recipients": recipients,
            }

    def update_junq_storage(self, mode: str, target_hop: str,
                            columns: int, peer: str = "",
                            hours: int = OFFLINE_MAILBOX_HOURS) -> dict:
        if mode not in ("local", "global"):
            raise ValueError("bad_mode")
        try:
            columns = int(columns)
        except (TypeError, ValueError):
            raise ValueError("bad_columns")
        if columns < 1 or columns > 256:
            raise ValueError("bad_columns")
        try:
            hours = int(hours)
        except (TypeError, ValueError):
            raise ValueError("bad_hours")
        if hours < 1 or hours > OFFLINE_MAILBOX_MAX_HOURS:
            raise ValueError("bad_hours")
        target_hop = str(target_hop or "").strip()
        if target_hop and not valid_hop_spec(target_hop):
            raise ValueError("bad_target_hop")
        peer = str(peer or "").strip()
        if peer:
            host, _, port_text = peer.rpartition(":")
            try:
                port = int(port_text)
            except ValueError:
                port = 0
            if not host or port < 1 or port > 65535:
                raise ValueError("bad_peer")
        with self.lock:
            junq = (self.state.get("profile") or {}).get("junq")
            if not isinstance(junq, dict):
                raise ValueError("profile_missing")
            junq["storage"] = {
                "mode": mode,
                "target_hop": target_hop,
                "peer": peer,
                "columns": columns,
                "hours": hours,
                "configured": True,
            }
            self._save_locked()
        self.audit("storage_config_updated",
                   f"{mode} columns={columns} hours={hours} "
                   f"peer={peer or 'relay'} "
                   f"target={short_node(relay_node_id(target_hop))}")
        return self.storage_public()

    def _storage_cli_context(self, params: dict) -> dict:
        with self.lock:
            junq = (self.state.get("profile") or {}).get("junq")
            if not isinstance(junq, dict):
                raise ValueError("profile_missing")
            network = junq.get("network") \
                if isinstance(junq.get("network"), dict) else {}
            peer = str(network.get("peer", "")).strip()
            relay_hop = str(network.get("relay_hop", "")).strip()
            if not peer or not relay_hop:
                raise ValueError("network_not_configured")
            if self.active_passphrase is None:
                raise ValueError("vault_locked")
            passphrase = self.active_passphrase
            profile_dir = self.path.parent / junq.get("dir", "profile")
            if not (profile_dir / "junq.id").is_file():
                raise ValueError("profile_missing")
            own_pub = str(self.path.parent /
                          junq.get("pub_file", "profile/junq.pub"))
            cfg = junq.get("storage") \
                if isinstance(junq.get("storage"), dict) else {}
        mode = str(params.get("mode") or cfg.get("mode", "global"))
        if mode not in ("local", "global"):
            raise ValueError("bad_mode")
        try:
            columns = int(params.get("columns", cfg.get("columns", 8)))
        except (TypeError, ValueError):
            raise ValueError("bad_columns")
        if columns < 1 or columns > 256:
            raise ValueError("bad_columns")
        target = str(params.get("target_hop") or
                     cfg.get("target_hop") or relay_hop).strip()
        if not valid_hop_spec(target):
            raise ValueError("bad_target_hop")
        try:
            hours = int(cfg.get("hours", OFFLINE_MAILBOX_HOURS))
        except (TypeError, ValueError):
            hours = OFFLINE_MAILBOX_HOURS
        if hours < 1 or hours > OFFLINE_MAILBOX_MAX_HOURS:
            hours = OFFLINE_MAILBOX_HOURS
        storage_peer = str(params.get("peer") or cfg.get("peer") or
                           peer).strip()
        if not storage_peer or ":" not in storage_peer:
            raise ValueError("bad_peer")
        if storage_peer != peer:
            hops = [target]
        else:
            hops = [relay_hop] if target == relay_hop else [relay_hop, target]
        binary = self.find_junq_client()
        if binary is None:
            raise FileNotFoundError("junq_client_not_found")
        return {
            "binary": binary,
            "profile_dir": str(profile_dir),
            "peer": storage_peer,
            "same_peer": storage_peer == peer,
            "target_hop": target,
            "hops": hops,
            "passphrase": passphrase,
            "mode": mode,
            "columns": columns,
            "hours": hours,
            "own_pub": own_pub,
        }

    def _run_storage_cli(self, ctx: dict, op_args: list[str],
                         timeout: int = 45) -> tuple[int, str, str]:
        cmd = [ctx["binary"], "--dir", ctx["profile_dir"],
               "--peer", ctx["peer"], "--trusted-entry", ctx["target_hop"],
               "--cover-ms", "0", "--open-wait-ms", "1000"]
        for hop in ctx["hops"]:
            cmd.extend(["--hop", hop])
        cmd.extend(op_args)
        env = os.environ.copy()
        env["JUNQ_PASS"] = ctx["passphrase"]
        pause_worker = bool(ctx.get("same_peer"))
        with self.storage_lock:
            if pause_worker:
                self.stop_inbox_worker()
            try:
                if pause_worker:
                    time.sleep(0.5)
                proc = subprocess.run(
                    cmd, capture_output=True, text=True, encoding="utf-8",
                    errors="replace", env=env, timeout=timeout,
                )
                return proc.returncode, proc.stdout or "", proc.stderr or ""
            except subprocess.TimeoutExpired as exc:
                out = exc.stdout if isinstance(exc.stdout, str) else ""
                err = exc.stderr if isinstance(exc.stderr, str) else ""
                return 124, out, (err + "\ntimeout").strip()
            finally:
                if pause_worker:
                    self._schedule_worker_restart(1.5)

    def storage_put(self, params: dict) -> dict:
        ctx = self._storage_cli_context(params)
        message = str(params.get("message", ""))
        if not message or len(message.encode("utf-8")) > 8192:
            raise ValueError("bad_message")
        to_pub = str(params.get("to_pub") or ctx["own_pub"]).strip()
        if not Path(to_pub).is_file():
            raise ValueError("bad_recipient")
        salt = str(params.get("salt", "")).strip()
        column_val = params.get("column")
        op_args = ["--bs-put", "--bs", ctx["mode"], "--bs-columns",
                   str(ctx["columns"]), "--to", to_pub, "--message", message]
        if column_val is not None and str(column_val).strip() != "":
            try:
                col = int(column_val)
            except (TypeError, ValueError):
                raise ValueError("bad_column")
            if col < 0 or col >= ctx["columns"]:
                raise ValueError("bad_column")
            op_args.extend(["--column", str(col)])
        else:
            if not salt:
                salt = "junq"
            if len(salt.encode("utf-8")) > 64:
                raise ValueError("bad_salt")
            op_args.extend(["--salt", salt])
        op_args.extend(["--wait-ms", "20000"])
        rc, out, err = self._run_storage_cli(ctx, op_args)
        column = None
        result = None
        m = re.search(r"put op=\d+ request_id=\d+ column=(\d+) "
                      r"result=(-?\d+)", out)
        if m:
            column = int(m.group(1))
            result = int(m.group(2))
        ok = rc == 0 and result == 0
        self.audit("storage_put",
                   f"{ctx['mode']} col={column} ok={int(ok)}")
        return {
            "ok": ok,
            "rc": rc,
            "mode": ctx["mode"],
            "column": column,
            "result": result,
            "output": out.strip(),
            "error": err.strip(),
        }

    def storage_get(self, params: dict) -> dict:
        ctx = self._storage_cli_context(params)
        salt = str(params.get("salt", "")).strip()
        column_val = params.get("column")
        hours_val = params.get("hours")
        hours = 1
        if hours_val is not None and str(hours_val).strip() != "":
            try:
                hours = int(hours_val)
            except (TypeError, ValueError):
                raise ValueError("bad_hours")
            if hours < 1 or hours > OFFLINE_MAILBOX_MAX_HOURS:
                raise ValueError("bad_hours")
        op_args = ["--bs-get", "--bs", ctx["mode"], "--bs-columns",
                   str(ctx["columns"])]
        if column_val is not None and str(column_val).strip() != "":
            if hours > 1:
                raise ValueError("bad_hours")
            try:
                col = int(column_val)
            except (TypeError, ValueError):
                raise ValueError("bad_column")
            if col < 0 or col >= ctx["columns"]:
                raise ValueError("bad_column")
            op_args.extend(["--column", str(col)])
        else:
            if not salt:
                salt = "junq"
            if len(salt.encode("utf-8")) > 64:
                raise ValueError("bad_salt")
            op_args.extend(["--salt", salt])
            if hours > 1:
                op_args.extend(["--bs-hours", str(hours)])
        op_args.extend(["--wait-ms", "15000"])
        rc, out, err = self._run_storage_cli(ctx, op_args)
        columns = []
        byte_count = 0
        record_count = 0
        for line in out.splitlines():
            cm = re.match(r"column column=(\d+) bytes=(\d+) records=(\d+)",
                          line)
            if cm:
                col_bytes = int(cm.group(2))
                col_records = int(cm.group(3))
                columns.append({"column": int(cm.group(1)),
                                "bytes": col_bytes,
                                "records": col_records})
                byte_count += col_bytes
                record_count += col_records
        column = columns[0]["column"] if columns else None
        messages = []
        for line in out.splitlines():
            rm = re.match(r"record (\d+): (.*)", line)
            if rm:
                messages.append({"index": int(rm.group(1)),
                                 "text": rm.group(2)})
        ok = rc == 0
        self.audit(
            "storage_get",
            f"{ctx['mode']} cols={[c['column'] for c in columns]} "
            f"records={len(messages)} ok={int(ok)}")
        return {
            "ok": ok,
            "rc": rc,
            "mode": ctx["mode"],
            "column": column,
            "columns": columns,
            "bytes": byte_count,
            "records": record_count,
            "messages": messages,
            "output": out.strip(),
            "error": err.strip(),
        }

    def storage_first_contact_put(self, params: dict) -> dict:
        ctx = self._storage_cli_context(params)
        message = str(params.get("message", ""))
        if not message or len(message.encode("utf-8")) > 4096:
            raise ValueError("bad_message")
        to_pub = str(params.get("to_pub", "")).strip()
        if not to_pub or not Path(to_pub).is_file():
            raise ValueError("bad_recipient")
        salt = str(params.get("salt", "")).strip()
        if salt and len(salt.encode("utf-8")) > 64:
            raise ValueError("bad_salt")
        op_args = ["--first-contact", "--bs", ctx["mode"], "--bs-columns",
                   str(ctx["columns"]), "--to", to_pub, "--message", message,
                   "--wait-ms", "20000"]
        if salt:
            op_args.extend(["--salt", salt])
        rc, out, err = self._run_storage_cli(ctx, op_args)
        m = re.search(r"first_contact service_result=(-?\d+) "
                      r"content_result=(-?\d+) service_column=(\d+) "
                      r"content_column=(\d+) salt=([0-9a-fA-F]+)", out)
        service_result = None
        content_result = None
        service_column = None
        content_column = None
        salt_hex = ""
        if m:
            service_result = int(m.group(1))
            content_result = int(m.group(2))
            service_column = int(m.group(3))
            content_column = int(m.group(4))
            salt_hex = m.group(5)
        ok = rc == 0 and service_result == 0 and content_result == 0
        self.audit("first_contact_sent",
                   f"{ctx['mode']} service={service_result} content={content_result}")
        return {
            "ok": ok,
            "rc": rc,
            "mode": ctx["mode"],
            "service_result": service_result,
            "content_result": content_result,
            "service_column": service_column,
            "content_column": content_column,
            "salt": salt_hex,
            "output": out.strip(),
            "error": err.strip(),
        }

    def storage_first_contact_get(self, params: dict) -> dict:
        ctx = self._storage_cli_context(params)
        hours_val = params.get("hours",
                               ctx.get("hours", OFFLINE_MAILBOX_HOURS))
        try:
            hours = int(hours_val)
        except (TypeError, ValueError):
            raise ValueError("bad_hours")
        if hours < 1 or hours > OFFLINE_MAILBOX_MAX_HOURS:
            raise ValueError("bad_hours")
        op_args = ["--first-contact-get", "--bs", ctx["mode"], "--bs-columns",
                   str(ctx["columns"]), "--wait-ms", "15000"]
        if hours > 1:
            op_args.extend(["--bs-hours", str(hours)])
        rc, out, err = self._run_storage_cli(ctx, op_args)
        service_column = None
        content_column = None
        salt_hex = ""
        m = re.search(r"first_contact salt=([0-9a-fA-F]+) "
                      r"service_column=(\d+) content_column=(\d+)", out)
        if m:
            salt_hex = m.group(1)
            service_column = int(m.group(2))
            content_column = int(m.group(3))
        messages = []
        for line in out.splitlines():
            rm = re.match(r"record (\d+): (.*)", line)
            if rm:
                messages.append({"index": int(rm.group(1)),
                                 "text": rm.group(2)})
        ok = rc == 0
        self.audit("first_contact_checked",
                   f"{ctx['mode']} messages={len(messages)} ok={int(ok)}")
        return {
            "ok": ok,
            "rc": rc,
            "mode": ctx["mode"],
            "salt": salt_hex,
            "service_column": service_column,
            "content_column": content_column,
            "messages": messages,
            "output": out.strip(),
            "error": err.strip(),
        }

    def storage_history(self, params: dict) -> dict:
        ctx = self._storage_cli_context(params)
        op_args = ["--history", "--wait-ms", "15000"]
        from_epoch = params.get("from_epoch")
        if from_epoch is not None and str(from_epoch).strip() != "":
            try:
                epoch = int(from_epoch)
            except (TypeError, ValueError):
                raise ValueError("bad_from_epoch")
            if epoch < 0:
                raise ValueError("bad_from_epoch")
            op_args.extend(["--from-epoch", str(epoch)])
        rc, out, err = self._run_storage_cli(ctx, op_args)
        entries = []
        head_epoch = None
        head_hash = ""
        verified = 0
        m = re.search(r"history entries=(\d+) head_epoch=(\d+) "
                      r"head_hash=([0-9a-f]+) verified=(\d+)", out)
        if m:
            head_epoch = int(m.group(2))
            head_hash = m.group(3)
            verified = int(m.group(4))
        for line in out.splitlines():
            em = re.match(r"entry epoch=(\d+) seed=[0-9a-f]+ "
                          r"hash=([0-9a-f]+)", line)
            if em:
                entries.append({"epoch": int(em.group(1)),
                                "hash": em.group(2)})
        ok = rc == 0
        self.audit("history_checked",
                   f"entries={len(entries)} verified={verified} ok={int(ok)}")
        return {
            "ok": ok,
            "rc": rc,
            "entries_count": len(entries),
            "head_epoch": head_epoch,
            "head_hash": head_hash,
            "verified": verified,
            "entries": entries[:32],
            "output": out.strip(),
            "error": err.strip(),
        }

    def create_junq_profile(self, name: str) -> dict:
        with self.lock:
            if self.vault_key is None:
                raise ValueError("vault_locked")
            if isinstance((self.state.get("profile") or {}).get("junq"), dict):
                raise ValueError("profile_exists")
        binary = self.find_junq_client()
        if binary is None:
            raise FileNotFoundError("junq_client_not_found")
        profile_dir = self.path.parent / "profile"
        if profile_dir.exists() and any(profile_dir.iterdir()):
            raise ValueError("profile_dir_not_empty")
        profile_dir.mkdir(parents=True, exist_ok=True)
        passphrase = secrets.token_urlsafe(24)
        env = os.environ.copy()
        env["JUNQ_PASS"] = passphrase
        try:
            proc = subprocess.run(
                [binary, "--init", "--dir", str(profile_dir), "--name", name],
                capture_output=True, text=True, encoding="utf-8",
                errors="replace", env=env, timeout=45,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise RuntimeError(f"junq_client_failed: {exc}") from exc
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout or "").strip()
            raise RuntimeError(f"junq_client_failed: {detail[:400]}")
        try:
            os.chmod(profile_dir, 0o700)
            for entry in profile_dir.iterdir():
                if entry.is_file():
                    os.chmod(entry, 0o600)
        except OSError:
            pass
        node_id = ""
        sign_pk = ""
        for line in (proc.stdout or "").splitlines():
            if line.startswith("node_id="):
                node_id = line.split("=", 1)[1].strip()
            elif line.startswith("sign_pk="):
                sign_pk = line.split("=", 1)[1].strip()
        pub_file = profile_dir / "junq.pub"
        if not node_id or not pub_file.is_file():
            raise RuntimeError("junq_client_bad_output")
        with self.lock:
            if self.vault_key is None:
                raise ValueError("vault_locked")
            record = {
                "name": name,
                "node_id": node_id,
                "sign_pk": sign_pk,
                "dir": "profile",
                "pub_file": "profile/junq.pub",
                "created_at": now_ms(),
                "passphrase_enc": encrypt_vault_secret(passphrase,
                                                       self.vault_key),
            }
            self.state.setdefault("profile", {})["junq"] = record
            self.active_passphrase = passphrase
            self._save_locked()
        self.audit("profile_created", name)
        self.sync_inbox_worker()
        self._schedule_offline_check()
        return self.junq_profile_public()

    def backup_junq_profile(self) -> dict:
        with self.lock:
            junq = (self.state.get("profile") or {}).get("junq")
            if not isinstance(junq, dict):
                raise ValueError("profile_missing")
            profile_dir = (self.path.parent /
                           junq.get("dir", "profile")).resolve()
            if (not (profile_dir / "junq.id").is_file() or
                    not (profile_dir / "junq.pub").is_file()):
                raise ValueError("profile_missing")
            backups_dir = self.path.parent / "backups"
            backups_dir.mkdir(parents=True, exist_ok=True)
            try:
                os.chmod(backups_dir, 0o700)
            except OSError:
                pass
            stamp = (time.strftime("%Y%m%d-%H%M%S", time.gmtime()) +
                     f"-{now_ms() % 1000:03d}")
            base = backups_dir / f"junq-profile-{stamp}"
            archive_path = Path(shutil.make_archive(
                str(base), "zip", root_dir=str(profile_dir.parent),
                base_dir=profile_dir.name))
            try:
                os.chmod(archive_path, 0o600)
            except OSError:
                pass
            size = archive_path.stat().st_size
            created_at = now_ms()
        self.audit("profile_backup",
                   f"{archive_path.name} bytes={size}")
        return {
            "ok": True,
            "path": str(archive_path),
            "name": archive_path.name,
            "bytes": size,
            "created_at": created_at,
        }

    # ---- API tokens ----
    @staticmethod
    def _token_hash(token: str) -> str:
        return hashlib.sha256(token.encode("utf-8")).hexdigest()

    @staticmethod
    def _token_methods(record: dict) -> list[str]:
        methods = record.get("methods")
        if not isinstance(methods, list) or not methods:
            return ["GET", "POST"]
        clean = []
        for method in methods:
            text = str(method).upper()
            if text in ("GET", "POST") and text not in clean:
                clean.append(text)
        return clean or ["GET", "POST"]

    @classmethod
    def _token_public(cls, record: dict) -> dict:
        expires_at = int(record.get("expires_at", 0) or 0)
        chats = record.get("chats")
        return {
            "id": record.get("id"),
            "label": record.get("label", ""),
            "prefix": record.get("prefix", ""),
            "scope": record.get("scope", "full"),
            "created_at": int(record.get("created_at", 0)),
            "expires_at": expires_at,
            "expired": bool(expires_at and now_ms() >= expires_at),
            "chats": list(chats) if isinstance(chats, list) else [],
            "methods": cls._token_methods(record),
        }

    def create_api_token(self, label: str, scope: str = "full",
                         ttl_days: int = 0,
                         chats: list[str] | None = None,
                         methods: list[str] | None = None) -> tuple[str, dict]:
        if scope not in ("full", "read"):
            raise ValueError("bad_scope")
        if isinstance(ttl_days, bool):
            raise ValueError("bad_ttl")
        try:
            ttl_days = int(ttl_days or 0)
        except (TypeError, ValueError):
            raise ValueError("bad_ttl")
        if ttl_days < 0 or ttl_days > TOKEN_TTL_MAX_DAYS:
            raise ValueError("bad_ttl")
        if chats is None:
            clean_chats: list[str] = []
        else:
            if not isinstance(chats, (list, tuple)) or len(chats) > 100:
                raise ValueError("bad_chat_scope")
            with self.lock:
                existing = {
                    str(c.get("id", "")) for c in self.state.get("chats", [])
                }
            clean_chats = []
            for chat_id in chats:
                text = str(chat_id or "").strip()
                if (not re.fullmatch(r"[A-Za-z0-9_\-]{1,64}", text) or
                        text not in existing):
                    raise ValueError("bad_chat_scope")
                if text not in clean_chats:
                    clean_chats.append(text)
        if methods is None:
            clean_methods = ["GET", "POST"]
        else:
            if not isinstance(methods, (list, tuple)):
                raise ValueError("bad_methods")
            clean_methods = []
            for method in methods:
                text = str(method or "").upper()
                if text not in ("GET", "POST"):
                    raise ValueError("bad_methods")
                if text not in clean_methods:
                    clean_methods.append(text)
            if not clean_methods:
                raise ValueError("bad_methods")
        created_at = now_ms()
        expires_at = (created_at + ttl_days * 86400 * 1000
                      if ttl_days > 0 else 0)
        token = "jqt_" + secrets.token_urlsafe(24)
        record = {
            "id": new_id("tok"),
            "label": label,
            "prefix": token[:12],
            "scope": scope,
            "token_hash": self._token_hash(token),
            "created_at": created_at,
            "expires_at": expires_at,
            "chats": clean_chats,
            "methods": clean_methods,
        }
        with self.lock:
            self.state.setdefault("api_tokens", []).append(record)
            self._save_locked()
        self.audit("token_created",
                   f"{label} · {scope} · methods={','.join(clean_methods)} "
                   f"· chats={len(clean_chats) or 'all'} · ttl={ttl_days}d")
        return token, self._token_public(record)

    def list_api_tokens(self) -> list[dict]:
        with self.lock:
            return [self._token_public(r)
                    for r in self.state.get("api_tokens", [])]

    def revoke_api_token(self, token_id: str) -> bool:
        with self.lock:
            tokens = self.state.get("api_tokens", [])
            for i, record in enumerate(tokens):
                if record.get("id") == token_id:
                    tokens.pop(i)
                    self._save_locked()
                    self.audit("token_revoked", token_id)
                    return True
        return False

    def verify_api_token_record(self, token: str | None) -> dict | None:
        if not token:
            return None
        digest = self._token_hash(token)
        with self.lock:
            tokens = list(self.state.get("api_tokens", []))
        now = now_ms()
        for record in tokens:
            if not hmac.compare_digest(record.get("token_hash", ""), digest):
                continue
            expires_at = int(record.get("expires_at", 0) or 0)
            if expires_at and now >= expires_at:
                return None
            chats = record.get("chats")
            return {
                "id": record.get("id"),
                "scope": str(record.get("scope", "full")),
                "expires_at": expires_at,
                "chats": list(chats) if isinstance(chats, list) else [],
                "methods": self._token_methods(record),
            }
        return None

    def verify_api_token(self, token: str | None) -> str | None:
        record = self.verify_api_token_record(token)
        return record["scope"] if record is not None else None

    def check_api_rate(self, key: str, cost: float = 1.0) -> tuple[bool, int]:
        now = now_ms()
        with self.lock:
            bucket = self._api_rate.get(key)
            if bucket is None:
                tokens = API_RATE_BURST
                last = now
            else:
                tokens, last = bucket
                elapsed = max(0, now - last)
                tokens = min(API_RATE_BURST,
                             tokens + elapsed * API_RATE_REFILL_PER_MS)
            if tokens >= cost:
                self._api_rate[key] = (tokens - cost, now)
                if len(self._api_rate) > 1024:
                    cutoff = now - API_RATE_WINDOW_MS * 4
                    self._api_rate = {
                        k: v for k, v in self._api_rate.items()
                        if v[1] >= cutoff
                    }
                return True, 0
            self._api_rate[key] = (tokens, now)
            self.rate_limited_count += 1
            retry = int((cost - tokens) / API_RATE_REFILL_PER_MS) + 1
            return False, retry

    # ---- events (SSE) ----
    def subscribe(self) -> queue.Queue:
        q: queue.Queue = queue.Queue(maxsize=64)
        with self.lock:
            self.subscribers.append(q)
        return q

    def unsubscribe(self, q: queue.Queue) -> None:
        with self.lock:
            if q in self.subscribers:
                self.subscribers.remove(q)

    def publish(self, event: str, payload: dict) -> None:
        data = json.dumps(payload, ensure_ascii=False)
        with self.lock:
            subscribers = list(self.subscribers)
        for q in subscribers:
            try:
                q.put_nowait((event, data))
            except queue.Full:
                pass

    # ---- data ----
    def public_profile(self) -> dict:
        with self.lock:
            profile = self.state.get("profile") or {}
            return {"name": profile.get("name", "Вы"),
                    "username": profile.get("username", "@junq")}

    def settings(self) -> dict:
        with self.lock:
            return dict(self.state.get("settings") or {})

    def chat_summaries(self) -> list[dict]:
        with self.lock:
            chats = [make_summary(c) for c in self.state.get("chats", [])]
        chats.sort(key=lambda c: (not c["pinned"], -int(c["last_ts"])))
        return chats

    def find_chat(self, chat_id: str) -> dict | None:
        with self.lock:
            for chat in self.state.get("chats", []):
                if chat.get("id") == chat_id:
                    return chat
        return None

    def open_chat(self, chat_id: str, mark_read: bool = True
                  ) -> tuple[dict | None, list[dict]]:
        targets: list[tuple[str, str, bool]] = []
        contact = None
        network = None
        with self.lock:
            chat = self.find_chat(chat_id)
            if chat is None:
                return None, []
            if mark_read and int(chat.get("unread", 0)) != 0:
                chat["unread"] = 0
                self._save_locked()
            chat_contact = chat.get("contact")
            junq = (self.state.get("profile") or {}).get("junq")
            if (mark_read and isinstance(chat_contact, dict) and
                    isinstance(junq, dict)):
                net = junq.get("network")
                if isinstance(net, dict) and net.get("peer") and \
                        net.get("relay_hop"):
                    contact = dict(chat_contact)
                    network = dict(net)
                    for msg in chat.get("messages", []):
                        if msg.get("out") or msg.get("transport") != "junq":
                            continue
                        token = msg.get("remote_id")
                        if token and not msg.get("read_receipt_sent"):
                            targets.append((str(msg.get("id", "")),
                                            str(token),
                                            bool(msg.get("offline"))))
            summary = make_summary(chat)
            messages = list(chat.get("messages", []))
        if targets and contact is not None and network is not None:
            self._submit_read_receipts(chat_id, contact, network, targets)
        return summary, messages

    def _queue_control_payload(self, payload: bytes, chat_id: str,
                               contact: dict, network: dict,
                               pending_meta: dict | None = None) -> bool:
        self.sync_inbox_worker()
        pub_file = str(contact.get("pub_file", ""))
        contact_id = str(contact.get("node_id", "")).strip()
        send_id = new_id("r")
        if contact_id:
            line = "\t".join([
                "SEND", send_id, "0", f"{contact_id}:{pub_file}",
                payload.hex(), "AUTO", "3", "0", "0",
            ]) + "\n"
            default_hops = 3
        else:
            relay_hop = str(network.get("relay_hop", "")).strip()
            contact_hop = f"{contact.get('node_id', '')}:{pub_file}"
            hops = [relay_hop, contact_hop] if relay_hop else [contact_hop]
            line = "\t".join([
                "SEND", send_id, "0", pub_file, payload.hex(),
            ] + hops) + "\n"
            default_hops = len(hops)
        with self.inbox_lock:
            proc = self.inbox_process
            if proc is None or proc.poll() is not None or proc.stdin is None:
                return False
            if pending_meta is not None:
                meta = dict(pending_meta)
                meta.setdefault("kind", "receipt")
                meta.setdefault("chat_id", chat_id)
                meta.setdefault("hops", default_hops)
                meta.setdefault("cover", False)
                meta.setdefault("payload_hex", payload.hex())
                meta.setdefault("attempt", 1)
                self.pending_sends[send_id] = meta
            try:
                proc.stdin.write(line)
                proc.stdin.flush()
            except (OSError, ValueError):
                if pending_meta is not None:
                    self.pending_sends.pop(send_id, None)
                return False
        return True

    def _schedule_control_retry(self, chat_id: str, meta: dict,
                                delay: float) -> None:
        def retry() -> None:
            self._retry_control_payload(chat_id, meta)

        timer = threading.Timer(delay, retry)
        timer.daemon = True
        timer.start()

    def _retry_control_payload(self, chat_id: str, meta: dict) -> None:
        with self.lock:
            if self.active_passphrase is None:
                return
            chat = self.find_chat(chat_id)
            if chat is None:
                return
            contact = chat.get("contact") \
                if isinstance(chat.get("contact"), dict) else None
            junq = (self.state.get("profile") or {}).get("junq")
            network = junq.get("network") \
                if isinstance(junq, dict) and isinstance(
                    junq.get("network"), dict) else None
            if contact is None or not isinstance(network, dict):
                return
            payload_hex = str(meta.get("payload_hex", ""))
        try:
            payload = bytes.fromhex(payload_hex)
        except ValueError:
            return
        next_meta = dict(meta)
        next_meta["attempt"] = int(meta.get("attempt", 1)) + 1
        if not self._queue_control_payload(payload, chat_id, dict(contact),
                                           dict(network), next_meta):
            if next_meta["attempt"] < 3:
                self._schedule_control_retry(chat_id, next_meta, 1.5)

    def _store_receipt_offline(self, chat_id: str,
                               payload_text: str) -> bool:
        with self.lock:
            if self.active_passphrase is None:
                return False
            chat = self.find_chat(chat_id)
            if chat is None:
                return False
            contact = chat.get("contact") \
                if isinstance(chat.get("contact"), dict) else None
            junq = (self.state.get("profile") or {}).get("junq")
            if contact is None or not isinstance(junq, dict):
                return False
            cfg = junq.get("storage") \
                if isinstance(junq.get("storage"), dict) else {}
            self_id = str(junq.get("node_id", ""))
            contact_id = str(contact.get("node_id", ""))
            to_pub = str(contact.get("pub_file", ""))
        if not cfg.get("configured") or not self_id or not contact_id:
            return False
        salt = offline_mailbox_salt(self_id, contact_id)
        params = {
            "mode": "global",
            "salt": salt,
            "to_pub": to_pub,
            "message": payload_text,
            "columns": cfg.get("columns", 8),
            "target_hop": cfg.get("target_hop", ""),
            "peer": cfg.get("peer", ""),
        }
        try:
            res = self.storage_put(params)
        except Exception:  # noqa: BLE001 - best-effort offline receipt
            return False
        return bool(res.get("ok"))

    def _schedule_offline_receipt(self, chat_id: str,
                                  payload_text: str) -> None:
        def worker() -> None:
            self._store_receipt_offline(chat_id, payload_text)

        threading.Thread(target=worker, daemon=True).start()

    def _submit_read_receipts(self, chat_id: str, contact: dict,
                              network: dict,
                              targets: list[tuple[str, str, bool]]) -> None:
        queued: list[str] = []
        for message_id, token, was_offline in targets:
            if self._queue_control_payload(
                    f"JQR1\t{token}".encode("utf-8"), chat_id, contact,
                    network, {"message_id": message_id,
                              "control": "read"}):
                queued.append(message_id)
                if was_offline:
                    self._schedule_offline_receipt(chat_id,
                                                   f"JQR1\t{token}")
            else:
                break
        if not queued:
            return
        with self.lock:
            chat = self.find_chat(chat_id)
            if chat is None:
                return
            for msg in chat.get("messages", []):
                if msg.get("id") in queued:
                    msg["read_receipt_sent"] = True
            self._save_locked()

    def _maybe_queue_offline(self, chat_id: str, message_id: str,
                             text: str, contact: dict,
                             network: dict) -> None:
        cfg = {}
        self_id = ""
        key = (chat_id, message_id)
        with self.lock:
            chat = self.find_chat(chat_id)
            if chat is None:
                return
            target = None
            for msg in chat.get("messages", []):
                if msg.get("id") == message_id:
                    target = msg
                    break
            if (target is None or target.get("transport") != "junq" or
                    target.get("status") != "sent"):
                return
            if key in self.offline_inflight:
                return
            self.offline_inflight.add(key)
            junq = (self.state.get("profile") or {}).get("junq")
            if isinstance(junq, dict):
                self_id = str(junq.get("node_id", ""))
                if (isinstance(junq.get("storage"), dict) and
                        junq["storage"].get("configured")):
                    cfg = dict(junq["storage"])
        contact_id = str(contact.get("node_id", ""))
        if not self_id or not contact_id or not cfg.get("configured"):
            with self.lock:
                self.offline_inflight.discard(key)
            return
        salt = offline_mailbox_salt(self_id, contact_id)
        payload = f"JQ1\t{message_id}\t{text}"
        params = {
            "mode": "global",
            "salt": salt,
            "to_pub": str(contact.get("pub_file", "")),
            "message": payload,
            "columns": cfg.get("columns", 8),
            "target_hop": cfg.get("target_hop", ""),
            "peer": cfg.get("peer", ""),
        }
        result = None
        try:
            result = self.storage_put(params)
        except Exception as exc:  # noqa: BLE001 - offline fallback must not die
            result = {"ok": False, "error": str(exc), "column": None}
        update = None
        chat_summary = None
        with self.lock:
            self.offline_inflight.discard(key)
            chat = self.find_chat(chat_id)
            if chat is None:
                return
            for msg in chat.get("messages", []):
                if msg.get("id") != message_id:
                    continue
                if msg.get("status") != "sent":
                    return
                if result and result.get("ok"):
                    msg["status"] = "queued_bs"
                    msg.setdefault("stages", []).append({
                        "key": "offline_queued",
                        "label": "В офлайн-хранилище",
                        "detail": (
                            f"Blind Storage (BS-global) · столбец "
                            f"{result.get('column')} · получатель заберёт "
                            "при подключении"
                        ),
                        "ts": now_ms(),
                    })
                else:
                    msg["status"] = "failed"
                    detail = str(
                        (result or {}).get("error") or
                        "офлайн-хранилище недоступно"
                    )[:300]
                    msg.setdefault("stages", []).append({
                        "key": "failed",
                        "label": "Ошибка офлайн-очереди",
                        "detail": detail,
                        "ts": now_ms(),
                    })
                update = dict(msg)
                chat_summary = make_summary(chat)
                self._save_locked()
                break
        if update is not None:
            self.publish("message_update", {"chat_id": chat_id,
                                            "message": update,
                                            "chat": chat_summary})

    def _queue_offline_fallback(self, chat_id: str, message_id: str) -> None:
        with self.lock:
            chat = self.find_chat(chat_id)
            if chat is None:
                return
            contact = chat.get("contact") \
                if isinstance(chat.get("contact"), dict) else None
            junq = (self.state.get("profile") or {}).get("junq")
            network = junq.get("network") \
                if isinstance(junq, dict) and isinstance(
                    junq.get("network"), dict) else None
            text = None
            for msg in chat.get("messages", []):
                if msg.get("id") == message_id:
                    if msg.get("status") != "sent":
                        return
                    text = str(msg.get("text", ""))
                    break
            if contact is None or not isinstance(network, dict) or text is None:
                return
        self._maybe_queue_offline(chat_id, message_id, text, dict(contact),
                                  dict(network))

    def check_offline_messages(self) -> dict:
        with self._offline_check_lock:
            return self._check_offline_messages_locked()

    def _check_offline_messages_locked(self) -> dict:
        with self.lock:
            junq = (self.state.get("profile") or {}).get("junq")
            if not isinstance(junq, dict):
                raise ValueError("profile_missing")
            network = junq.get("network") \
                if isinstance(junq.get("network"), dict) else {}
            if not network.get("peer") or not network.get("relay_hop"):
                raise ValueError("network_not_configured")
            if self.active_passphrase is None:
                raise ValueError("vault_locked")
            self_id = str(junq.get("node_id", ""))
            cfg = junq.get("storage") \
                if isinstance(junq.get("storage"), dict) else {}
            contacts = []
            for chat in self.state.get("chats", []):
                contact = chat.get("contact")
                if not isinstance(contact, dict):
                    continue
                node_id = str(contact.get("node_id", ""))
                pub_file = str(contact.get("pub_file", ""))
                if node_id and pub_file and Path(pub_file).is_file():
                    contacts.append({
                        "chat_id": str(chat.get("id", "")),
                        "name": str(chat.get("name", "")),
                        "node_id": node_id,
                        "pub_file": pub_file,
                    })
        results = []
        delivered_total = 0
        acks = 0
        receipts_total = 0
        token_re = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
        for item in contacts:
            if not self_id or not item["node_id"]:
                continue
            salt = offline_mailbox_salt(self_id, item["node_id"])
            try:
                mailbox_hours = int(cfg.get("hours", OFFLINE_MAILBOX_HOURS))
            except (TypeError, ValueError):
                mailbox_hours = OFFLINE_MAILBOX_HOURS
            if mailbox_hours < 1 or mailbox_hours > OFFLINE_MAILBOX_MAX_HOURS:
                mailbox_hours = OFFLINE_MAILBOX_HOURS
            params = {
                "mode": "global",
                "salt": salt,
                "hours": mailbox_hours,
                "columns": cfg.get("columns", 8),
                "target_hop": cfg.get("target_hop", ""),
                "peer": cfg.get("peer", ""),
            }
            try:
                res = self.storage_get(params)
            except (ValueError, FileNotFoundError, OSError) as exc:
                results.append({"chat_id": item["chat_id"],
                                "name": item["name"], "ok": False,
                                "error": str(exc)})
                continue
            delivered = 0
            receipts = 0
            for entry in res.get("messages", []):
                raw = str(entry.get("text", ""))
                if raw.startswith("JQA1\t") or raw.startswith("JQR1\t"):
                    token = raw.split("\t", 1)[1].strip()
                    if not token_re.fullmatch(token):
                        continue
                    if raw.startswith("JQA1\t"):
                        self._handle_ack_line(f"JUNQ_ACK id={token}")
                    else:
                        self._handle_read_line(f"JUNQ_READ id={token}")
                    receipts += 1
                    receipts_total += 1
                    continue
                if not raw.startswith("JQ1\t"):
                    continue
                parts = raw.split("\t", 2)
                if len(parts) != 3 or not parts[1]:
                    continue
                token = parts[1]
                body = parts[2]
                if self._deliver_inbox(item["chat_id"], body, token,
                                       offline=True):
                    delivered += 1
                    delivered_total += 1
                    contact = {
                        "node_id": item["node_id"],
                        "pub_file": item["pub_file"],
                    }
                    if self._queue_control_payload(
                            f"JQA1\t{token}".encode("utf-8"),
                            item["chat_id"], contact, dict(network),
                            {"message_id": token, "control": "ack"}):
                        acks += 1
                    self._schedule_offline_receipt(item["chat_id"],
                                                   f"JQA1\t{token}")
            results.append({
                "chat_id": item["chat_id"],
                "name": item["name"],
                "ok": bool(res.get("ok")),
                "column": res.get("column"),
                "columns": res.get("columns", []),
                "records": res.get("records"),
                "delivered": delivered,
                "receipts": receipts,
                "error": res.get("error", ""),
            })
        if delivered_total > 0 or receipts_total > 0:
            self.audit("offline_messages_received",
                       f"delivered={delivered_total} acks={acks} "
                       f"receipts={receipts_total}")
        return {"ok": True, "delivered": delivered_total,
                "acks": acks, "receipts": receipts_total,
                "chats": results}

    def _schedule_offline_check(self, delay: float = 2.0) -> None:
        with self.lock:
            if self._offline_check_pending:
                return
            junq = (self.state.get("profile") or {}).get("junq")
            if not isinstance(junq, dict) or self.active_passphrase is None:
                return
            network = junq.get("network") \
                if isinstance(junq.get("network"), dict) else {}
            if not network.get("peer") or not network.get("relay_hop"):
                return
            storage_cfg = junq.get("storage") \
                if isinstance(junq.get("storage"), dict) else {}
            if not storage_cfg.get("configured"):
                return
            if not any(isinstance(c.get("contact"), dict)
                       for c in self.state.get("chats", [])):
                return
            self._offline_check_pending = True

        def runner() -> None:
            try:
                time.sleep(delay)
                self.check_offline_messages()
            except Exception:
                pass
            finally:
                with self.lock:
                    self._offline_check_pending = False

        threading.Thread(target=runner, daemon=True).start()

    def send_message(
        self,
        chat_id: str,
        text: str,
        pow_bits: int = 0,
        hops: int = 3,
        cover: bool = False,
        instant: bool = False,
    ) -> tuple[list[dict], dict] | tuple[None, None]:
        submit_args = None
        with self.lock:
            chat = self.find_chat(chat_id)
            if chat is None:
                return None, None
            contact = chat.get("contact") if isinstance(chat.get("contact"), dict) else None
            junq = (self.state.get("profile") or {}).get("junq")
            network = junq.get("network") if isinstance(junq, dict) else None
            passphrase = self.active_passphrase
            binary = self.find_junq_node() if contact is not None else None
            if contact is not None:
                if not isinstance(network, dict) or not network.get("peer") or \
                        not network.get("relay_hop"):
                    raise ValueError("network_not_configured")
                if not passphrase:
                    raise ValueError("vault_locked")
                if binary is None:
                    raise FileNotFoundError("junq_node_not_found")
            ts = now_ms()
            p = pow_meta(pow_bits)
            if contact is not None:
                actual_hops = 2
                r = route_meta(actual_hops, cover)
                relay_id = relay_node_id(network.get("relay_hop", ""))
                contact_id = str(contact.get("node_id", ""))
                r["path"] = [
                    {"node_id": relay_id, "role": "relay"},
                    {"node_id": contact_id, "role": "exit"},
                ]
                if network.get("peer"):
                    r["peer"] = str(network.get("peer"))
                message = {
                    "id": new_id("m"),
                    "text": text,
                    "out": True,
                    "ts": ts,
                    "status": "sent",
                    "transport": "junq",
                    "pow": p,
                    "route": r,
                    "cover": cover,
                    "instant": bool(instant),
                    "stages": make_stages(True, "sent", ts, pow_bits,
                                          actual_hops, cover),
                }
                message["stages"][2]["detail"] = (
                    f"{network.get('peer', '')} · авто-маршрут "
                    f"(service map, цель {max(1, min(3, int(hops)))} хоп(а)) · relay "
                    f"{short_node(relay_id)} → exit {short_node(contact_id)}"
                )
                if instant:
                    message["stages"][2]["detail"] += " · мгновенно (без задержек)"
                added = [message]
                chat.setdefault("messages", []).append(message)
                self._save_locked()
                summary = make_summary(chat)
                submit_args = (chat_id, message["id"], text, contact,
                               dict(network), cover, hops, bool(instant),
                               pow_bits)
            else:
                r = route_meta(hops, cover)
                message = {
                    "id": new_id("m"),
                    "text": text,
                    "out": True,
                    "ts": ts,
                    "status": "sent",
                    "transport": "demo",
                    "pow": p,
                    "route": r,
                    "cover": r["cover"],
                    "instant": False,
                    "stages": make_stages(True, "sent", ts, pow_bits, hops,
                                          cover),
                }
                added = [message]
                chat.setdefault("messages", []).append(message)
                self._save_locked()
                summary = make_summary(chat)
        self.publish("chat_message", {"chat_id": chat_id,
                                      "messages": added,
                                      "chat": summary})
        self.audit("message_sent",
                   f"{chat_id} · {'junq' if submit_args is not None else 'demo'}")
        if submit_args is not None:
            self._submit_real_send(*submit_args)
            return added, summary
        threading.Thread(
            target=self._simulate_delivery,
            args=(chat_id, message["id"], chat_id == "junq", hops, cover),
            daemon=True,
        ).start()
        return added, summary

    def _submit_real_send(self, chat_id: str, message_id: str, text: str,
                          contact: dict, network: dict, cover: bool,
                          desired_hops: int = 2,
                          instant: bool = False,
                          pow_bits: int = 0) -> None:
        self.sync_inbox_worker()
        desired_hops = max(1, min(3, int(desired_hops)))
        pow_bits = max(0, min(4, int(pow_bits)))
        contact_id = str(contact.get("node_id", "")).strip()
        pub_file = str(contact.get("pub_file", ""))
        to_spec = f"{contact_id}:{pub_file}" if contact_id else pub_file
        send_id = new_id("s")
        message_hex = f"JQ1\t{message_id}\t{text}".encode("utf-8").hex()
        line = "\t".join([
            "SEND", send_id, "1" if cover else "0",
            to_spec, message_hex, "AUTO", str(desired_hops),
            "1" if instant else "0", str(pow_bits),
        ]) + "\n"
        failure = None
        with self.inbox_lock:
            proc = self.inbox_process
            if proc is None or proc.poll() is not None or proc.stdin is None:
                failure = "worker_unavailable"
            else:
                try:
                    self.pending_sends[send_id] = {
                        "chat_id": chat_id,
                        "message_id": message_id,
                        "hops": desired_hops,
                        "cover": cover,
                        "instant": bool(instant),
                        "pow_bits": pow_bits,
                    }
                    proc.stdin.write(line)
                    proc.stdin.flush()
                except (OSError, ValueError):
                    self.pending_sends.pop(send_id, None)
                    failure = "worker_write_failed"
        if failure is not None:
            self._apply_send_result(chat_id, message_id, False, failure,
                                    desired_hops, cover)
            return
        timer = threading.Timer(
            OFFLINE_FALLBACK_MS / 1000.0,
            self._maybe_queue_offline,
            args=(chat_id, message_id, text, dict(contact), dict(network)),
        )
        timer.daemon = True
        timer.start()

    def _apply_send_result(self, chat_id: str, message_id: str, ok: bool,
                           code: str, hops: int, cover: bool,
                           route_ids: list[str] | None = None) -> None:
        update = None
        chat_summary = None
        fallback_needed = False
        with self.lock:
            chat = self.find_chat(chat_id)
            if chat is not None:
                for msg in chat.get("messages", []):
                    if msg.get("id") != message_id:
                        continue
                    if ok:
                        actual_hops = len(route_ids) if route_ids else hops
                        chain = ""
                        stages = msg.setdefault("stages", [])
                        if route_ids:
                            route = msg.get("route") \
                                if isinstance(msg.get("route"), dict) else {}
                            route["hops"] = actual_hops
                            route["delay_budget_ms"] = actual_hops * 1000
                            route["path"] = [
                                {
                                    "node_id": node_id,
                                    "role": ("exit" if idx == actual_hops - 1
                                             else "relay"),
                                }
                                for idx, node_id in enumerate(route_ids)
                            ]
                            msg["route"] = route
                            chain = " → ".join(
                                ("exit " if idx == actual_hops - 1
                                 else "relay ") + short_node(node_id)
                                for idx, node_id in enumerate(route_ids)
                            )
                            for stage in stages:
                                if stage.get("key") == "routed":
                                    detail_route = (
                                        f"{route.get('peer', '')} · {chain}"
                                    ).strip(" ·")
                                    if msg.get("instant"):
                                        detail_route += " · мгновенно (без задержек)"
                                    stage["detail"] = detail_route
                        detail = f"junq-node control · {actual_hops} хопа (onion)"
                        if chain:
                            detail += f" · {chain}"
                        if cover:
                            detail += " · Cover"
                        if msg.get("instant"):
                            detail += " · мгновенно (без задержек)"
                        if not any(s.get("key") == "sent_network"
                                   for s in stages):
                            stages.append({
                                "key": "sent_network",
                                "label": "Отправлено в сеть",
                                "detail": detail,
                                "ts": now_ms(),
                            })
                        if msg.get("status") not in ("delivered", "read",
                                                     "queued_bs"):
                            msg["status"] = "sent"
                        update = dict(msg)
                        chat_summary = make_summary(chat)
                        self._save_locked()
                    else:
                        if msg.get("status") in ("delivered", "read",
                                                 "queued_bs"):
                            break
                        profile_junq = (self.state.get("profile") or {}).get("junq")
                        storage_cfg = profile_junq.get("storage") \
                            if isinstance(profile_junq, dict) and isinstance(
                                profile_junq.get("storage"), dict) else {}
                        if (msg.get("transport") == "junq" and
                                storage_cfg.get("configured")):
                            fallback_needed = True
                        else:
                            msg["status"] = "failed"
                            msg.setdefault("stages", []).append({
                                "key": "failed",
                                "label": "Ошибка доставки",
                                "detail": f"код: {code}"[:300],
                                "ts": now_ms(),
                            })
                            update = dict(msg)
                            chat_summary = make_summary(chat)
                            self._save_locked()
                    break
        if update is not None:
            self.publish("message_update", {"chat_id": chat_id,
                                            "message": update,
                                            "chat": chat_summary})
        if fallback_needed:
            threading.Thread(
                target=self._queue_offline_fallback,
                args=(chat_id, message_id), daemon=True,
            ).start()

    def _simulate_delivery(self, chat_id: str, message_id: str, bot_reply: bool,
                           hops: int, cover: bool) -> None:
        time.sleep(0.45)
        update = None
        chat_summary = None
        with self.lock:
            chat = self.find_chat(chat_id)
            if chat is not None:
                for msg in chat.get("messages", []):
                    if msg.get("id") == message_id and msg.get("status") == "sent":
                        msg["status"] = "delivered"
                        msg.setdefault("stages", []).append({
                            "key": "delivered",
                            "label": "Доставлено",
                            "detail": "BS-local / федерация (прототип)",
                            "ts": now_ms(),
                        })
                        update = dict(msg)
                        chat_summary = make_summary(chat)
                        self._save_locked()
                        break
        if update is not None:
            self.publish("message_update", {"chat_id": chat_id,
                                            "message": update,
                                            "chat": chat_summary})
        if not bot_reply:
            return
        time.sleep(0.35)
        reply = None
        with self.lock:
            chat = self.find_chat(chat_id)
            if chat is None:
                return
            reply_ts = now_ms()
            rp = pow_meta(0)
            rr = route_meta(hops, cover)
            reply = {
                "id": new_id("m"),
                "text": "Сообщение сохранено локально. "
                        "Доставка через сеть появится после подключения "
                        "демона junq.",
                "out": False,
                "sender": "junq",
                "ts": reply_ts,
                "status": "received",
                "pow": rp,
                "route": rr,
                "cover": rr["cover"],
                "stages": make_stages(False, "received", reply_ts, 0, hops,
                                      cover),
            }
            chat.setdefault("messages", []).append(reply)
            self._save_locked()
            chat_summary = make_summary(chat)
        if reply is not None:
            self.publish("chat_message", {"chat_id": chat_id,
                                          "messages": [reply],
                                          "chat": chat_summary})

    def create_chat(self, name: str, contact: dict | None = None) -> dict:
        palette = ["#e17076", "#7bc862", "#65aadd", "#a695e7",
                   "#ee7aae", "#6ec9cb", "#faa774"]
        with self.lock:
            chat = {
                "id": new_id("chat"),
                "name": name,
                "type": "user",
                "status": "сеть junq" if contact else "новый контакт",
                "online": False,
                "avatar_color": palette[len(self.state.get("chats", [])) % len(palette)],
                "unread": 0,
                "pinned": False,
                "messages": [],
            }
            if contact:
                chat["contact"] = contact
            self.state.setdefault("chats", []).append(chat)
            self._save_locked()
            summary = make_summary(chat)
        self.audit("chat_created",
                   f"{name} · {'junq' if contact else 'demo'}")
        if contact:
            self.sync_inbox_worker()
            self._schedule_offline_check()
        return summary

    def prometheus_metrics(self) -> str:
        by_transport: dict[str, int] = {}
        by_status: dict[str, int] = {}
        chat_count = 0
        network_chats = 0
        message_total = 0
        with self.lock:
            now = now_ms()
            sessions_active = sum(
                1 for expires in self.sessions.values() if expires >= now
            )
            for chat in self.state.get("chats", []):
                chat_count += 1
                if isinstance(chat.get("contact"), dict):
                    network_chats += 1
                for msg in chat.get("messages", []) or []:
                    message_total += 1
                    transport = str(msg.get("transport", "demo"))
                    by_transport[transport] = by_transport.get(transport, 0) + 1
                    status = str(msg.get("status", "unknown"))
                    by_status[status] = by_status.get(status, 0) + 1
            token_count = len(self.state.get("api_tokens", []))
            rate_limited = self.rate_limited_count
            audit_count = len(self.state.get("audit_log", []))
            pin_set = 1 if self.state.get("pin") is not None else 0
            unlocked = 1 if self.vault_key is not None else 0
        storage = self.storage_public()
        worker_running = 1 if storage.get("worker_running") else 0
        lines = [
            "# HELP junq_web_up Whether the junq web server is up.",
            "# TYPE junq_web_up gauge",
            "junq_web_up 1",
            "# HELP junq_web_info Build info.",
            "# TYPE junq_web_info gauge",
            f'junq_web_info{{version="{JUNQ_WEB_VERSION}"}} 1',
            "# TYPE junq_web_pin_set gauge",
            f"junq_web_pin_set {pin_set}",
            "# TYPE junq_web_sessions_active gauge",
            f"junq_web_sessions_active {sessions_active}",
            "# TYPE junq_web_chats_total gauge",
            f"junq_web_chats_total {chat_count}",
            "# TYPE junq_web_network_chats gauge",
            f"junq_web_network_chats {network_chats}",
            "# TYPE junq_web_messages_total gauge",
            f"junq_web_messages_total {message_total}",
            "# TYPE junq_web_api_tokens_total gauge",
            f"junq_web_api_tokens_total {token_count}",
            "# TYPE junq_web_api_rate_limited_total counter",
            f"junq_web_api_rate_limited_total {rate_limited}",
            "# TYPE junq_web_audit_entries_total gauge",
            f"junq_web_audit_entries_total {audit_count}",
            "# TYPE junq_web_vault_unlocked gauge",
            f"junq_web_vault_unlocked {unlocked}",
            "# TYPE junq_web_worker_running gauge",
            f"junq_web_worker_running {worker_running}",
            "# TYPE junq_web_offline_queued gauge",
            f"junq_web_offline_queued {by_status.get('queued_bs', 0)}",
            "# HELP junq_web_messages_by_transport_total Messages by transport.",
            "# TYPE junq_web_messages_by_transport_total gauge",
        ]
        for transport in sorted(by_transport):
            safe = transport.replace('"', "")
            lines.append(
                f'junq_web_messages_by_transport_total{{transport="{safe}"}} '
                f'{by_transport[transport]}'
            )
        lines.extend([
            "# HELP junq_web_messages_by_status_total Messages by status.",
            "# TYPE junq_web_messages_by_status_total gauge",
        ])
        for status in sorted(by_status):
            safe = status.replace('"', "")
            lines.append(
                f'junq_web_messages_by_status_total{{status="{safe}"}} '
                f'{by_status[status]}'
            )
        return "\n".join(lines) + "\n"

    def doctor_report(self, web_dir: Path, runtime: bool = True) -> dict:
        checks: list[dict] = []

        def add(check_id: str, status: str, title: str, detail: str) -> None:
            checks.append({
                "id": check_id,
                "status": status,
                "title": title,
                "detail": detail,
            })

        version = ".".join(str(part) for part in sys.version_info[:3])
        if sys.version_info >= (3, 9):
            add("python", "ok", "Python", version)
        else:
            add("python", "error", "Python", f"{version} (нужен 3.9+)")

        missing_assets = [
            name for name in ("index.html", "app.js", "styles.css")
            if not (web_dir / name).is_file()
        ]
        if missing_assets:
            add("web", "error", "Web-ассеты",
                f"нет файлов: {', '.join(missing_assets)} ({web_dir})")
        else:
            add("web", "ok", "Web-ассеты", str(web_dir))

        parent_ok = self.path.parent.is_dir() and \
            os.access(self.path.parent, os.W_OK)
        if not parent_ok:
            add("state", "error", "Файл состояния",
                f"каталог недоступен для записи: {self.path.parent}")
        elif self.path.exists() and not os.access(self.path, os.R_OK):
            add("state", "error", "Файл состояния",
                f"нет доступа на чтение: {self.path}")
        else:
            add("state", "ok", "Файл состояния", str(self.path))

        pin_set = self.has_pin()
        add("pin", "ok" if pin_set else "warn", "PIN",
            "PIN задан" if pin_set else "PIN ещё не задан")

        with self.lock:
            junq = (self.state.get("profile") or {}).get("junq")
            junq = dict(junq) if isinstance(junq, dict) else None
            unlocked = self.vault_key is not None
            passphrase_ready = self.active_passphrase is not None
            token_count = len(self.state.get("api_tokens", []))
            audit_count = len(self.state.get("audit_log", []))
        if junq is None:
            add("profile", "warn", "Профиль junq",
                "не создан (нужен для сетевых чатов и BS)")
        else:
            profile_dir = self.path.parent / junq.get("dir", "profile")
            pub_path = self.path.parent / junq.get(
                "pub_file", "profile/junq.pub")
            if not (profile_dir / "junq.id").is_file() or \
                    not pub_path.is_file():
                add("profile", "error", "Профиль junq",
                    f"нет файлов identity в {profile_dir}")
            elif runtime and not unlocked:
                add("profile", "warn", "Профиль junq",
                    "vault заблокирован (войдите по PIN)")
            else:
                add("profile", "ok", "Профиль junq",
                    f"{junq.get('node_id', '')[:16]}… · "
                    f"passphrase={'ready' if passphrase_ready else 'locked'}")

        client_bin = self.find_junq_client()
        node_bin = self.find_junq_node()
        snap_bin = self._find_junq_binary("junq-seed-snapshot")
        if client_bin and node_bin:
            add("binaries", "ok", "Бинарники junq",
                f"client={client_bin}; node={node_bin}; "
                f"seed-snapshot={'yes' if snap_bin else 'no'}")
        else:
            add("binaries", "error", "Бинарники junq",
                f"client={client_bin or 'не найден'}; "
                f"node={node_bin or 'не найден'}")

        network = junq.get("network") \
            if isinstance(junq, dict) and isinstance(
                junq.get("network"), dict) else {}
        peer = str(network.get("peer", "")).strip()
        relay_hop = str(network.get("relay_hop", "")).strip()
        if not peer or not relay_hop:
            add("network", "warn", "Сеть junq",
                "peer/relay_hop не настроены")
        elif not valid_hop_spec(relay_hop):
            add("network", "error", "Сеть junq",
                f"relay_hop не найден/некорректен: {relay_hop}")
        else:
            reachable, tcp_note = self._tcp_probe(peer)
            add("network", "ok" if reachable else "warn", "Сеть junq",
                f"peer={peer} ({'доступен' if reachable else tcp_note})")

        storage = junq.get("storage") \
            if isinstance(junq, dict) and isinstance(
                junq.get("storage"), dict) else {}
        if not storage.get("configured"):
            add("storage", "warn", "Blind Storage",
                "не настроен (офлайн-доставка отключена)")
        else:
            s_peer = str(storage.get("peer") or peer).strip()
            s_target = str(storage.get("target_hop") or relay_hop).strip()
            s_columns = storage.get("columns", 8)
            if not valid_hop_spec(s_target):
                add("storage", "error", "Blind Storage",
                    f"hop хранилища не найден: {s_target}")
            else:
                reachable, tcp_note = self._tcp_probe(s_peer)
                add("storage", "ok" if reachable else "warn",
                    "Blind Storage",
                    f"peer={s_peer} "
                    f"({'доступен' if reachable else tcp_note}) · "
                    f"columns={s_columns}")

        storage_public = self.storage_public()
        worker_running = bool(storage_public.get("worker_running"))
        expected_worker = bool(
            junq and network.get("peer") and network.get("relay_hop") and
            any(isinstance(c.get("contact"), dict)
                for c in self.state.get("chats", []))
        )
        if worker_running:
            add("worker", "ok", "Worker", "запущен")
        elif expected_worker and runtime and passphrase_ready:
            add("worker", "warn", "Worker",
                "не запущен (проверьте relay/бинарник)")
        else:
            add("worker", "ok", "Worker", "остановлен")

        add("tokens", "ok", "API-токены", str(token_count))
        add("audit", "ok", "Журнал действий", f"записей: {audit_count}")
        total = {"ok": 0, "warn": 0, "error": 0}
        for check in checks:
            total[check["status"]] = total.get(check["status"], 0) + 1
        return {
            "ok": total["error"] == 0,
            "summary": total,
            "checks": checks,
            "generated_at": now_ms(),
        }

    @staticmethod
    def _tcp_probe(peer: str) -> tuple[bool, str]:
        if not peer or ":" not in peer:
            return False, "некорректный адрес"
        host, _, port_text = peer.rpartition(":")
        try:
            port = int(port_text)
            if not host or port < 1 or port > 65535:
                return False, "некорректный адрес"
            sock = socket.create_connection((host, port), timeout=0.4)
            sock.close()
            return True, ""
        except (OSError, ValueError) as exc:
            return False, f"недоступен: {exc}"

    def update_profile(self, name: str | None, theme: str | None,
                       autolock_minutes: int | None = None) -> None:
        changes = []
        with self.lock:
            if name is not None:
                self.state.setdefault("profile", {})["name"] = name
                changes.append("name")
            if theme is not None:
                self.state.setdefault("settings", {})["theme"] = theme
                changes.append(f"theme={theme}")
            if autolock_minutes is not None:
                self.state.setdefault("settings", {})["autolock_minutes"] = \
                    int(autolock_minutes)
                changes.append(f"autolock={autolock_minutes}m")
            self._save_locked()
        self.audit("settings_updated", ", ".join(changes))


class Handler(http_server.BaseHTTPRequestHandler):
    server_version = "junq-web/0.1"

    def log_message(self, fmt: str, *args) -> None:  # quieter logs
        print("[web] " + (fmt % args))

    def end_headers(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Permissions-Policy",
                         "camera=(), microphone=(), geolocation=()")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; img-src 'self' data:; "
            "style-src 'self' 'unsafe-inline'; script-src 'self'; "
            "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'",
        )
        super().end_headers()

    @property
    def app(self) -> AppState:
        return self.server.app  # type: ignore[attr-defined]

    def _send_json(self, status: int, payload: dict,
                   headers: dict[str, str] | None = None) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if headers:
            for key, value in headers.items():
                self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self) -> dict | None:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return None
        if length < 0 or length > MAX_BODY:
            return None
        raw = self.rfile.read(length) if length else b"{}"
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            return None
        return data if isinstance(data, dict) else None

    def _session_token(self) -> str | None:
        raw = self.headers.get("Cookie")
        if not raw:
            return None
        jar = cookies.SimpleCookie()
        try:
            jar.load(raw)
        except cookies.CookieError:
            return None
        morsel = jar.get("junq_session")
        return morsel.value if morsel is not None else None

    def _bearer_token(self) -> str | None:
        header = self.headers.get("Authorization", "")
        if header.startswith("Bearer "):
            return header[7:].strip() or None
        return None

    def _auth_token_record(self) -> dict | None:
        if self.app.check_session(self._session_token()):
            return None
        return self.app.verify_api_token_record(self._bearer_token())

    def _auth_scope(self) -> str | None:
        if self.app.check_session(self._session_token()):
            return "session"
        record = self._auth_token_record()
        return record["scope"] if record is not None else None

    def _token_chat_scope(self) -> set[str] | None:
        record = self._auth_token_record()
        if record is None:
            return None
        chats = record.get("chats") or []
        return set(chats) if chats else None

    def _rate_limit_key(self) -> str:
        bearer = self._bearer_token()
        if bearer:
            return "b:" + hashlib.sha256(bearer.encode("utf-8")).hexdigest()[:16]
        session = self._session_token()
        if session:
            return "s:" + hashlib.sha256(session.encode("utf-8")).hexdigest()[:16]
        host = self.client_address[0] if self.client_address else "unknown"
        return "ip:" + str(host)

    def _check_api_request(self, method: str) -> bool:
        key = self._rate_limit_key()
        allowed, retry_ms = self.app.check_api_rate(key)
        if not allowed:
            retry_s = max(1, (retry_ms + 999) // 1000)
            self._send_json(
                429,
                {"error": "rate_limited", "retry_after_ms": retry_ms},
                {"Retry-After": str(retry_s)},
            )
            return False
        if method != "GET":
            site = self.headers.get("Sec-Fetch-Site", "")
            origin = self.headers.get("Origin")
            host = self.headers.get("Host", "")
            if (site and site not in ("same-origin", "none")) or (
                    origin and host and
                    urlparse(origin).netloc.lower() != host.lower()):
                self._send_json(403, {"error": "csrf_origin"})
                return False
        record = self._auth_token_record()
        if record is not None and method not in record.get("methods", []):
            self._send_json(403, {"error": "method_forbidden"})
            return False
        return True

    def _chat_mark_read(self, query: dict) -> bool:
        if self._is_session_authed():
            return True
        record = self._auth_token_record()
        if record is None or record.get("scope") != "full":
            return False
        values = query.get("mark_read", [])
        return bool(values and str(values[-1]).lower() in ("1", "true", "yes"))

    def _is_authed(self) -> bool:
        return self._auth_scope() is not None

    def _is_session_authed(self) -> bool:
        return self.app.check_session(self._session_token())

    def _set_session_cookie(self, token: str) -> None:
        self.send_header(
            "Set-Cookie",
            f"junq_session={token}; HttpOnly; SameSite=Strict; Path=/",
        )

    def _send_json_cookie(self, status: int, payload: dict,
                          token: str) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self._set_session_cookie(token)
        self.end_headers()
        self.wfile.write(body)

    def _require_auth(self, need: str = "read") -> bool:
        scope = self._auth_scope()
        if scope is None:
            self._send_json(401, {"error": "unauthorized"})
            return False
        if scope == "session" or scope == "full":
            return True
        if scope == "read" and need == "read":
            return True
        self._send_json(403, {"error": "forbidden"})
        return False

    def _require_session(self) -> bool:
        if not self._is_session_authed():
            self._send_json(401, {"error": "unauthorized"})
            return False
        return True

    def _storage_error(self, exc: Exception) -> None:
        code = str(exc)
        if isinstance(exc, FileNotFoundError):
            self._send_json(500, {"error": code})
            return
        client_errors = (
            "network_not_configured", "bad_message", "bad_recipient",
            "bad_salt", "bad_column", "bad_mode", "bad_columns",
            "bad_target_hop", "bad_from_epoch", "bad_peer", "bad_hours",
            "bad_ttl", "bad_chat_scope", "bad_methods", "bad_scope",
        )
        if code in client_errors:
            self._send_json(400, {"error": code})
            return
        if code in ("profile_missing", "vault_locked"):
            self._send_json(409, {"error": code})
            return
        self._send_json(500, {"error": code or "storage_error"})

    def _serve_events(self) -> None:
        if not self._is_authed():
            self._send_json(401, {"error": "unauthorized"})
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "keep-alive")
        self.send_header("X-Accel-Buffering", "no")
        self.end_headers()
        q = self.app.subscribe()
        allowed_chats = self._token_chat_scope()
        try:
            self.wfile.write(b"retry: 2000\n\n")
            self.wfile.flush()
            while True:
                try:
                    event, data = q.get(timeout=10)
                except queue.Empty:
                    self.wfile.write(b": ping\n\n")
                    self.wfile.flush()
                    continue
                if allowed_chats is not None and event in (
                        "chat_message", "message_update"):
                    try:
                        payload = json.loads(data)
                    except ValueError:
                        payload = None
                    if (isinstance(payload, dict) and
                            payload.get("chat_id") not in allowed_chats):
                        continue
                chunk = f"event: {event}\ndata: {data}\n\n".encode("utf-8")
                self.wfile.write(chunk)
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass
        finally:
            self.app.unsubscribe(q)

    def do_GET(self) -> None:
        parsed_request = urlparse(self.path)
        path = parsed_request.path
        query = parse_qs(parsed_request.query)
        if path.startswith("/api/") and not self._check_api_request("GET"):
            return
        if path == "/api/events":
            self._serve_events()
            return
        if path == "/api/tokens":
            if not self._require_session():
                return
            self._send_json(200, {"tokens": self.app.list_api_tokens()})
            return
        if path == "/api/audit":
            if not self._require_session():
                return
            self._send_json(200, {"entries": self.app.list_audit(50)})
            return
        if path == "/api/doctor":
            if not self._require_session():
                return
            report = self.app.doctor_report(self.server.web_dir)
            self._send_json(200, report)
            return
        if path == "/api/metrics":
            if not self._require_auth("read"):
                return
            body = self.app.prometheus_metrics().encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type",
                             "text/plain; version=0.0.4; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)
            return
        if path == "/api/status":
            authed = self._is_authed()
            payload = {
                "pin_set": self.app.has_pin(),
                "authenticated": authed,
                "login_lock_ms": self.app.login_lock_remaining(),
            }
            if authed:
                payload["profile"] = self.app.public_profile()
                payload["settings"] = self.app.settings()
            self._send_json(200, payload)
            return
        if path == "/api/state":
            if not self._require_auth():
                return
            chats = self.app.chat_summaries()
            allowed_chats = self._token_chat_scope()
            if allowed_chats is not None:
                chats = [c for c in chats if c.get("id") in allowed_chats]
            self._send_json(200, {
                "profile": self.app.public_profile(),
                "settings": self.app.settings(),
                "chats": chats,
                "junq": self.app.junq_profile_public(),
            })
            return
        if path == "/api/junq/profile":
            if not self._require_auth():
                return
            self._send_json(200, {"junq": self.app.junq_profile_public()})
            return
        if path == "/api/junq/network":
            if not self._require_auth():
                return
            self._send_json(200, {"network": self.app.junq_network_public()})
            return
        if path == "/api/junq/storage":
            if not self._require_auth():
                return
            self._send_json(200, {"storage": self.app.storage_public()})
            return
        m = re.fullmatch(r"/api/chats/([A-Za-z0-9_\-]+)/messages", path)
        if m:
            if not self._require_auth():
                return
            allowed_chats = self._token_chat_scope()
            if allowed_chats is not None and m.group(1) not in allowed_chats:
                self._send_json(403, {"error": "chat_forbidden"})
                return
            chat, messages = self.app.open_chat(
                m.group(1), mark_read=self._chat_mark_read(query))
            if chat is None:
                self._send_json(404, {"error": "not_found"})
                return
            self._send_json(200, {"chat": chat, "messages": messages})
            return
        self._serve_static(path)

    def _serve_static(self, path: str) -> None:
        web_dir: Path = self.server.web_dir  # type: ignore[attr-defined]
        rel = "index.html" if path in ("", "/") else path.lstrip("/")
        target = (web_dir / rel).resolve()
        try:
            target.relative_to(web_dir.resolve())
        except ValueError:
            self.send_error(403)
            return
        if not target.is_file():
            # SPA fallback for unknown non-api paths
            if path.startswith("/api/"):
                self._send_json(404, {"error": "not_found"})
                return
            target = (web_dir / "index.html").resolve()
        try:
            data = target.read_bytes()
        except OSError:
            self.send_error(404)
            return
        ctype = mimetypes.guess_type(str(target))[0] or "application/octet-stream"
        if ctype.startswith("text/") or ctype in ("application/javascript",
                                                    "application/json"):
            ctype += "; charset=utf-8"
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self) -> None:
        path = urlparse(self.path).path
        if path.startswith("/api/") and not self._check_api_request("POST"):
            return
        data = self._read_json()
        if data is None:
            self._send_json(400, {"error": "bad_json"})
            return
        if path == "/api/pin/setup":
            if self.app.has_pin():
                self._send_json(409, {"error": "pin_already_set"})
                return
            pin = str(data.get("pin", ""))
            if not PIN_RE.fullmatch(pin):
                self._send_json(400, {"error": "bad_pin"})
                return
            self.app.set_pin(pin)
            if not self.app.unlock_vault(pin):
                self._send_json(500, {"error": "vault_error"})
                return
            self.app.audit("pin_setup", "")
            token = self.app.create_session()
            self._send_json_cookie(200, {
                "ok": True,
                "profile": self.app.public_profile(),
            }, token)
            return
        if path == "/api/login":
            if not self.app.has_pin():
                self._send_json(409, {"error": "pin_not_set"})
                return
            remaining = self.app.login_lock_remaining()
            if remaining > 0:
                self._send_json(429, {
                    "error": "login_locked",
                    "retry_after_ms": remaining,
                })
                return
            pin = str(data.get("pin", ""))
            if not PIN_RE.fullmatch(pin) or not self.app.verify_pin(pin):
                locked = self.app.record_login_failure()
                self.app.audit("login_fail", "wrong PIN")
                if locked > 0:
                    self._send_json(429, {
                        "error": "login_locked",
                        "retry_after_ms": locked,
                    })
                else:
                    self._send_json(401, {
                        "error": "bad_pin",
                        "attempts_left": self.app.login_attempts_left(),
                    })
                return
            self.app.clear_login_failures()
            if not self.app.unlock_vault(pin):
                self._send_json(500, {"error": "vault_error"})
                return
            self.app.audit("login_ok", "")
            token = self.app.create_session()
            self._send_json_cookie(200, {
                "ok": True,
                "profile": self.app.public_profile(),
            }, token)
            return
        if path == "/api/logout":
            self.app.drop_session(self._session_token())
            self.app.audit("logout", "")
            self.send_response(200)
            body = b'{"ok":true}'
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Set-Cookie",
                             "junq_session=; HttpOnly; SameSite=Strict; "
                             "Path=/; Max-Age=0")
            self.end_headers()
            self.wfile.write(body)
            return
        if path == "/api/pin/change":
            if not self._require_session():
                return
            old_pin = str(data.get("old_pin", ""))
            new_pin = str(data.get("new_pin", ""))
            if not PIN_RE.fullmatch(new_pin):
                self._send_json(400, {"error": "bad_new_pin"})
                return
            if old_pin == new_pin:
                self._send_json(400, {"error": "pin_same"})
                return
            try:
                self.app.change_pin(old_pin, new_pin)
            except ValueError as exc:
                code = str(exc)
                remaining = self.app.login_lock_remaining()
                if code == "login_locked" or remaining > 0:
                    self._send_json(429, {
                        "error": "login_locked",
                        "retry_after_ms": remaining,
                    })
                elif code == "bad_old_pin":
                    self._send_json(401, {
                        "error": "bad_old_pin",
                        "attempts_left": self.app.login_attempts_left(),
                    })
                elif code == "vault_locked":
                    self._send_json(409, {"error": "vault_locked"})
                else:
                    self._send_json(500, {"error": "pin_change_failed"})
                return
            token = self.app.create_session()
            self._send_json_cookie(200, {"ok": True}, token)
            return

        if path == "/api/chats":
            if not self._require_auth("write"):
                return
            if self._token_chat_scope() is not None:
                self._send_json(403, {"error": "chat_forbidden"})
                return
            name = str(data.get("name", "")).strip()
            if not name or len(name) > 64:
                self._send_json(400, {"error": "bad_name"})
                return
            contact = data.get("contact")
            contact_rec = None
            if isinstance(contact, dict):
                node_id = str(contact.get("node_id", "")).strip().lower()
                pub_file = str(contact.get("pub_file", "")).strip()
                if node_id or pub_file:
                    if not re.fullmatch(r"[0-9a-f]{64}", node_id) or not pub_file:
                        self._send_json(400, {"error": "bad_contact"})
                        return
                    pub_path = Path(pub_file).expanduser()
                    try:
                        sign_pk, kem_pk = read_public_identity(str(pub_path))
                    except ValueError:
                        self._send_json(400, {"error": "bad_pub_file"})
                        return
                    contact_rec = {
                        "node_id": node_id,
                        "pub_file": str(pub_path.resolve()),
                        "sign_pk": sign_pk,
                        "fingerprint": contact_fingerprint(node_id, sign_pk),
                    }
            self._send_json(200, {"chat": self.app.create_chat(name, contact_rec)})
            return
        if path == "/api/junq/network":
            if not self._require_session():
                return
            peer = str(data.get("peer", "")).strip()
            relay_hop = str(data.get("relay_hop", "")).strip()
            if peer:
                if ":" not in peer:
                    self._send_json(400, {"error": "bad_peer"})
                    return
                host, _, port_text = peer.rpartition(":")
                try:
                    port = int(port_text)
                except ValueError:
                    port = 0
                if not host or port < 1 or port > 65535:
                    self._send_json(400, {"error": "bad_peer"})
                    return
            if relay_hop and ":" not in relay_hop:
                self._send_json(400, {"error": "bad_relay_hop"})
                return
            try:
                network = self.app.update_junq_network(peer, relay_hop)
            except ValueError as exc:
                self._send_json(409, {"error": str(exc)})
                return
            self._send_json(200, {"network": network})
            return
        if path == "/api/junq/storage/config":
            if not self._require_session():
                return
            mode = str(data.get("mode", "global"))
            target_hop = str(data.get("target_hop", "")).strip()
            peer = str(data.get("peer", "")).strip()
            columns = data.get("columns", 8)
            hours = data.get("hours", OFFLINE_MAILBOX_HOURS)
            try:
                storage = self.app.update_junq_storage(mode, target_hop,
                                                       columns, peer, hours)
            except ValueError as exc:
                status = 409 if str(exc) == "profile_missing" else 400
                self._send_json(status, {"error": str(exc)})
                return
            self._send_json(200, {"storage": storage})
            return
        if path == "/api/junq/storage/put":
            if not self._require_auth("write"):
                return
            try:
                result = self.app.storage_put(data)
            except (ValueError, FileNotFoundError, OSError) as exc:
                self._storage_error(exc)
                return
            self._send_json(200, result)
            return
        if path == "/api/junq/storage/get":
            if not self._require_auth("write"):
                return
            try:
                result = self.app.storage_get(data)
            except (ValueError, FileNotFoundError, OSError) as exc:
                self._storage_error(exc)
                return
            self._send_json(200, result)
            return
        if path == "/api/junq/storage/first-contact":
            if not self._require_auth("write"):
                return
            try:
                result = self.app.storage_first_contact_put(data)
            except (ValueError, FileNotFoundError, OSError) as exc:
                self._storage_error(exc)
                return
            self._send_json(200, result)
            return
        if path == "/api/junq/storage/first-contact/get":
            if not self._require_auth("write"):
                return
            try:
                result = self.app.storage_first_contact_get(data)
            except (ValueError, FileNotFoundError, OSError) as exc:
                self._storage_error(exc)
                return
            self._send_json(200, result)
            return
        if path == "/api/junq/storage/history":
            if not self._require_auth("write"):
                return
            try:
                result = self.app.storage_history(data)
            except (ValueError, FileNotFoundError, OSError) as exc:
                self._storage_error(exc)
                return
            self._send_json(200, result)
            return
        if path == "/api/junq/storage/offline-check":
            if not self._require_auth("write"):
                return
            try:
                result = self.app.check_offline_messages()
            except (ValueError, FileNotFoundError, OSError) as exc:
                self._storage_error(exc)
                return
            self._send_json(200, result)
            return
        if path == "/api/junq/profile/backup":
            if not self._require_session():
                return
            try:
                result = self.app.backup_junq_profile()
            except ValueError as exc:
                status = 409 if str(exc) == "profile_missing" else 400
                self._send_json(status, {"error": str(exc)})
                return
            except OSError as exc:
                self._send_json(500, {"error": str(exc) or "backup_failed"})
                return
            self._send_json(200, result)
            return
        if path == "/api/junq/profile/create":
            if not self._require_session():
                return
            name = str(data.get("name", "")).strip()
            if not name or len(name) > 64:
                name = self.app.public_profile().get("name") or "Вы"
            try:
                profile = self.app.create_junq_profile(name)
            except ValueError as exc:
                self._send_json(409, {"error": str(exc)})
                return
            except (FileNotFoundError, RuntimeError) as exc:
                self._send_json(500, {"error": str(exc)})
                return
            self._send_json(200, {"junq": profile})
            return
        if path == "/api/tokens":
            if not self._require_session():
                return
            label = str(data.get("label", "")).strip()
            if not label or len(label) > 64:
                self._send_json(400, {"error": "bad_label"})
                return
            scope = str(data.get("scope", "full"))
            if scope not in ("full", "read"):
                self._send_json(400, {"error": "bad_scope"})
                return
            try:
                token, meta = self.app.create_api_token(
                    label, scope, data.get("ttl_days", 0),
                    data.get("chats"), data.get("methods"))
            except ValueError as exc:
                self._send_json(400, {"error": str(exc)})
                return
            self._send_json(200, {"token": token, "token_meta": meta})
            return
        m = re.fullmatch(r"/api/tokens/([A-Za-z0-9_\-]+)/revoke", path)
        if m:
            if not self._require_session():
                return
            if not self.app.revoke_api_token(m.group(1)):
                self._send_json(404, {"error": "not_found"})
                return
            self._send_json(200, {"ok": True})
            return
        if path == "/api/settings":
            if not self._require_session():
                return
            name = data.get("name")
            theme = data.get("theme")
            if name is not None:
                name = str(name).strip()
                if not name or len(name) > 64:
                    self._send_json(400, {"error": "bad_name"})
                    return
            if theme is not None and theme not in ("light", "dark"):
                self._send_json(400, {"error": "bad_theme"})
                return
            autolock = data.get("autolock_minutes")
            if autolock is not None:
                try:
                    autolock = int(autolock)
                except (TypeError, ValueError):
                    self._send_json(400, {"error": "bad_autolock"})
                    return
                if autolock not in AUTOLOCK_OPTIONS:
                    self._send_json(400, {"error": "bad_autolock"})
                    return
            self.app.update_profile(name, theme, autolock)
            self._send_json(200, {
                "profile": self.app.public_profile(),
                "settings": self.app.settings(),
            })
            return
        m = re.fullmatch(r"/api/chats/([A-Za-z0-9_\-]+)/messages", path)
        if m:
            if not self._require_auth("write"):
                return
            allowed_chats = self._token_chat_scope()
            if allowed_chats is not None and m.group(1) not in allowed_chats:
                self._send_json(403, {"error": "chat_forbidden"})
                return
            text = str(data.get("text", "")).strip()
            if not text or len(text) > 4096:
                self._send_json(400, {"error": "bad_text"})
                return
            options = data.get("options")
            if not isinstance(options, dict):
                options = {}
            try:
                pow_bits = int(options.get("pow_bits", 0))
                hops = int(options.get("hops", 3))
            except (TypeError, ValueError):
                self._send_json(400, {"error": "bad_options"})
                return
            if pow_bits < 0 or pow_bits > 4 or hops < 1 or hops > 3:
                self._send_json(400, {"error": "bad_options"})
                return
            cover = bool(options.get("cover", False))
            instant = bool(options.get("instant", False))
            try:
                messages_added, chat = self.app.send_message(
                    m.group(1), text, pow_bits, hops, cover, instant)
            except ValueError as exc:
                self._send_json(400, {"error": str(exc)})
                return
            except FileNotFoundError as exc:
                self._send_json(500, {"error": str(exc)})
                return
            if chat is None or messages_added is None:
                self._send_json(404, {"error": "not_found"})
                return
            self._send_json(200, {"messages": messages_added, "chat": chat})
            return
        self._send_json(404, {"error": "not_found"})


def main() -> int:
    parser = argparse.ArgumentParser(description="junq local web UI")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--data", default="web-state.json",
                        help="path to persistent state file")
    parser.add_argument("--web-dir", default=None,
                        help="path to web assets (default: ../web)")
    parser.add_argument("--junq-client", default=None,
                        help="path to junq-client binary")
    parser.add_argument("--allow-remote", action="store_true",
                        help="allow binding to a non-loopback address")
    parser.add_argument("--doctor", action="store_true",
                        help="print diagnostics and exit")
    args = parser.parse_args()

    host_is_loopback = args.host in ("localhost", "")
    if not host_is_loopback:
        try:
            host_is_loopback = ipaddress.ip_address(args.host).is_loopback
        except ValueError:
            host_is_loopback = False
    if not args.doctor and not host_is_loopback and not args.allow_remote:
        print("refusing to bind non-loopback host "
              f"{args.host!r}; pass --allow-remote to override",
              file=sys.stderr)
        return 2
    if not args.doctor and not host_is_loopback and args.allow_remote:
        print("warning: binding non-loopback host; local API is not a "
              "network gateway, use a TLS reverse proxy/firewall",
              file=sys.stderr)

    root = Path(__file__).resolve().parent.parent
    web_dir = Path(args.web_dir).resolve() if args.web_dir else root / "web"
    if not args.doctor and not (web_dir / "index.html").is_file():
        print(f"web assets not found in {web_dir}")
        return 1

    app = AppState(Path(args.data).resolve(), reconcile=not args.doctor)
    app.junq_client_override = args.junq_client
    if args.doctor:
        report = app.doctor_report(web_dir, runtime=False)
        for check in report["checks"]:
            mark = {"ok": "[OK]", "warn": "[WARN]",
                    "error": "[ERR]"}.get(check["status"], "[?]")
            print(f"{mark} {check['title']}: {check['detail']}")
        summary = report["summary"]
        print(f"summary: ok={summary.get('ok', 0)} "
              f"warn={summary.get('warn', 0)} "
              f"error={summary.get('error', 0)}")
        app.stop_inbox_worker()
        return 0 if report["ok"] else 1
    atexit.register(app.stop_inbox_worker)
    http_server.ThreadingHTTPServer.allow_reuse_address = True
    httpd = http_server.ThreadingHTTPServer((args.host, args.port), Handler)
    httpd.daemon_threads = True
    httpd.app = app  # type: ignore[attr-defined]
    httpd.web_dir = web_dir  # type: ignore[attr-defined]
    print(f"junq web UI: http://{args.host}:{args.port}/")
    print(f"state file: {app.path}")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nstopping")
    finally:
        app.stop_inbox_worker()
        httpd.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
