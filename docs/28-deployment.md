# 28. Упаковка, systemd и эксплуатация

Статус: базовые лаунчеры, `doctor`, метрики, systemd-шаблоны и скрипт
сборки tar.gz готовы. Веб-UI — локальный (`127.0.0.1`), без внешних
Python-зависимостей.

## 1. Сборка пакета

Требуются собранные бинарники (`junq-node`, `junq-client`,
`junq-seed-snapshot`) в `build-check/` или `JUNQ_BIN_DIR`:

```bash
bash scripts/package.sh [OUT_DIR]   # OUT_DIR по умолчанию dist/
```

Скрипт создаёт `dist/junq-<version>-linux-<arch>/` и `.tar.gz`:

- `bin/` — `junq-node`, `junq-client`, `junq-seed-snapshot`, `junqctl`;
- `tools/junq_web.py`, `web/` — веб-UI;
- `scripts/` — `junq-web.sh/.cmd/.ps1`, `junq-storage-node.sh`,
  `junq-api.sh`, `systemd/*`;
- `docs/27-web-ui.md`, `docs/28-deployment.md`, `docs/29-rest-api.md`,
  `README.md`, `QUICKSTART.txt`.

Библиотека поиска бинарников в `junq_web.py` ищет `bin/` рядом с
репозиторием/пакетом, поэтому распакованный tar.gz самодостаточен для
Linux/WSL (нужен только `python3`; бинарники динамически линкуются с
системной libc, а при сборке с TLS-транспортом — ещё с `libssl`/`libcrypto`
OpenSSL 3).

### TLS-транспорт jnet-линков

По умолчанию jnet-линки идут по TCP. Для маскировки под обычный TLS 1.3
можно включить встроенный outer transport:

```bash
export JUNQ_TRANSPORT=tls
export JNET_TLS_SNI=www.cloudflare.com      # необязательно
export JNET_TLS_ALPN=h2,http/1.1             # необязательно
# export JNET_TLS_CERT=/etc/junq/site.pem    # иначе эфемерный self-signed
# export JNET_TLS_KEY=/etc/junq/site.key
```

`JUNQ_TRANSPORT` читается `junq_jnet_options_init()` и действует на
`junq-node`/`junq-client` (в том числе на worker'ы веб-UI). Все узлы,
которые должны соединяться напрямую, должны использовать одинаковый
транспорт. Это не меняет onion/PQ-протокол `junq`: TLS защищает только
jnet-линки между узлами.

### Параметры PoW

Веб-чип «PoW» выбирает сложность route ticket `0..4` бита (Argon2id
V0×2^bits, params id 1/4/5/6/7). Для узла-клиента можно задать значение по
умолчанию `junq-node ... --pow-bits N`, для CLI — `junq-client ... --pow-bits
N`. Чтобы relay проверял оплату route ticket, запустите его с
`--require-pow 1 --pow-min-bits N` (минимум N бит; `N=0` — минимум V0);
`JUNQ_POW_PARAMS_TEST` (id 0) при этом не принимается.

Relay с `--require-pow 1` проверяет route ticket и у relay-роль leaf-узлов:
web-worker получает последний финализированный seed от своего
`trusted-entry` relay по подписанному control-ответу `JGS2`. Одиночному
relay для финализации эпох нужен `--beacon-threshold 1` (в федерации порог
задаётся по числу участников beacon); без готового seed relay отклоняет
PoW-тикеты.

Для relay с повышенными требованиями к тайминг-защите можно запретить
клиентский мгновенный режим: `--allow-instant 0` (по умолчанию `1`).
Веб-сервер откажется слушать не-loopback адрес без `--allow-remote`;
`web-state.json` и файлы профиля сохраняются с правами `0600` (каталог
профиля `0700`).

## 2. systemd-установка (Linux)

Пример для `/opt/junq` и пользователя `junq`:

```bash
sudo useradd --system --home-dir /var/lib/junq --shell /usr/sbin/nologin junq
sudo mkdir -p /opt/junq /var/lib/junq /etc/junq
sudo tar -xzf junq-*-linux-*.tar.gz -C /tmp
sudo cp -a /tmp/junq-*-linux-*/. /opt/junq/
sudo cp /opt/junq/scripts/systemd/*.service /opt/junq/scripts/systemd/*.timer \
  /etc/systemd/system/
sudo chown -R root:root /opt/junq
sudo chown -R junq:junq /var/lib/junq
```

`/etc/junq/web.env` (необязательно; можно задать `JUNQ_WEB_DATA`,
`PYTHON` и параметры транспорта):

```ini
# JUNQ_WEB_DATA=/var/lib/junq/web-state.json
# JUNQ_TRANSPORT=tls
# JNET_TLS_SNI=www.cloudflare.com
# JNET_TLS_ALPN=h2,http/1.1
# JNET_TLS_CERT=/etc/junq/site.pem
# JNET_TLS_KEY=/etc/junq/site.key
```

`/etc/junq/storage.env` (обязательно для storage-сервиса):

```ini
JUNQ_PASS=замените-на-длинную-passphrase
```

Права: `sudo chmod 600 /etc/junq/storage.env`.

Запуск:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now junq-web.service
sudo systemctl enable --now junq-storage.service
sudo systemctl enable --now junq-storage-refresh.timer
```

- `junq-web.service` запускает `scripts/junq-web.sh` на `127.0.0.1:8080`
  с состоянием `/var/lib/junq/web-state.json` (профиль и `bs/` — рядом);
- `junq-storage.service` запускает `scripts/junq-storage-node.sh` на порту
  49731, `columns=8`, `rows=4`, генерирует hour-start snapshot при
  старте;
- `junq-storage-refresh.timer` каждый час перезапускает storage-сервис,
  чтобы обновить hour-start snapshot (нужен для новых BS-записей и
  mailbox-столбцов; `--sync-peer` при необходимости добавьте в
  `junq-storage-node.sh`/unit).

Проверка:

```bash
systemctl status junq-web junq-storage
journalctl -u junq-web -n 100 --no-pager
journalctl -u junq-storage -n 100 --no-pager
curl -s http://127.0.0.1:8080/api/status
```

## 3. Метрики и логи

- Метрики: `GET /api/metrics` в формате Prometheus text (`0.0.4`),
  доступ по session-cookie или Bearer-токену со scope `read` (или `full`):
  ```bash
  curl -H "Authorization: Bearer jqt_..." \
    http://127.0.0.1:8080/api/metrics
  ```
  Отдаются: `junq_web_up`, `junq_web_info{version}`,
  `junq_web_pin_set`, `junq_web_sessions_active`,
  `junq_web_chats_total`, `junq_web_network_chats`,
  `junq_web_messages_total`, `junq_web_messages_by_transport_total`,
  `junq_web_messages_by_status_total`, `junq_web_offline_queued`,
  `junq_web_api_tokens_total`, `junq_web_api_rate_limited_total`,
  `junq_web_audit_entries_total`, `junq_web_vault_unlocked`,
  `junq_web_worker_running`.
- Логи: веб-сервер пишет в stdout/stderr (под systemd — в journald),
  `junq-node` worker/storage — туда же (`journalctl -u ...`); worker
  stdout разбирается веб-сервером (`JUNQ_SEND`/`JUNQ_INBOX`/...).
- Диагностика: `python3 tools/junq_web.py --doctor --data ...` или
  `GET /api/doctor` из UI (`Настройки → Диагностика`).
- В UI есть журнал действий (`GET /api/audit`, последние 20 событий в
  настройках).

## 4. Windows / WSL

- Windows-лаунчеры: `scripts\junq-web.cmd`, `powershell -File
  scripts\junq-web.ps1` (нужен Python 3 на Windows). Если бинарники
  собраны в WSL/Linux, запускайте веб-UI внутри WSL через
  `bash scripts/junq-web.sh`; браузер на Windows откроет
  `http://localhost:8080/`.
- Переменные: `JUNQ_WEB_DATA` — файл состояния, `PYTHON` — интерпретатор,
  `JUNQ_BIN_DIR` — каталог бинарников.

## 5. Обновление

1. Собрать проект (`cmake --build build-check -j4`), при необходимости
   прогнать `ctest`.
2. Пересобрать пакет `bash scripts/package.sh`.
3. Остановить сервисы, заменить `/opt/junq` (сохраняя `/var/lib/junq` и
   `/etc/junq`), запустить снова. Формат `web-state.json` и `JQST`
   обратно совместим в рамках текущей версии.

## Ограничения

- Пакет собирается под Linux-архитектуру текущей машины (`uname -m`);
  кросс-сборка под Windows/Orange Pi выполняется отдельно (CMake +
  тулчейн), упаковка Windows-бинарников пока не автоматизирована.
- `junq-storage-refresh.timer` перезапускает storage-узел каждый час;
  активные onion-circuit'ы и синхронизация на несколько секунд
  прерываются.
- `BS-global` sync пока настраивается только через `--sync-peer` при
  запуске узла (ручной anti-entropy pull, см. `docs/19-blind-storage-spec.md`);
  UI-настройка sync не добавлялась по решению «оставить как есть».
