# 29. REST API и SSE (локальный веб-сервер)

Статус: API локального веб-сервера `tools/junq_web.py` (localhost,
`127.0.0.1:8080` по умолчанию). Наружу выставлять не рекомендуется: PIN,
сессии и Bearer-токены защищают локальный процесс, но не заменяют
полноценный сетевой шлюз.

## 1. Аутентификация

Два способа:

1. **Сессия браузера** — cookie `junq_session`, HttpOnly, SameSite=Strict.
   Создаётся после `POST /api/pin/setup` или `POST /api/login`; действует
   24 часа и продлевается при активности, но сбрасывается по
   `autolock_minutes` бездействия. Сессии доступны все методы API, включая
   управление токенами, настройки и `/api/audit`.
2. **Bearer-токен** — заголовок:

   ```http
   Authorization: Bearer jqt_...
   ```

   Токен показывается один раз при создании; в `web-state.json` хранится
   только SHA-256-хеш и префикс. Токены создаются и отзываются только из
   браузерной сессии (`GET/POST /api/tokens`,
   `POST /api/tokens/<id>/revoke`).

### Параметры токена (`POST /api/tokens`)

| Поле | Тип | По умолчанию | Описание |
|---|---|---|---|
| `label` | string 1..64 | — | Название токена |
| `scope` | `"full"` / `"read"` | `"full"` | `read` разрешает только чтение (`GET`, SSE); запись даёт `403 forbidden` |
| `ttl_days` | int 0..365 | `0` | Срок жизни; `0` — бессрочный; истёкший токен даёт `401 unauthorized` |
| `chats` | string[] | `[]` | Список ID чатов; пусто — все чаты. Для ограниченного токена `/api/state` показывает только эти чаты, чужие `/api/chats/<id>/messages` возвращают `403 chat_forbidden`, создание чатов запрещено, SSE фильтрует события других чатов |
| `methods` | `"GET"`/`"POST"`[] | `["GET","POST"]` | Разрешённые HTTP-методы; неподходящий метод даёт `403 method_forbidden` |

Ответ создания:

```json
{
  "token": "jqt_...",
  "token_meta": {
    "id": "tok_...",
    "label": "bot",
    "prefix": "jqt_...",
    "scope": "read",
    "created_at": 1797784800000,
    "expires_at": 0,
    "expired": false,
    "chats": ["alexey"],
    "methods": ["GET"]
  }
}
```

`GET /api/tokens` возвращает `{"tokens": [...]}` с теми же публичными
полями (без секрета). `POST /api/tokens/<id>/revoke` удаляет токен; после
отзыва запросы с ним получают `401`.

## 2. Лимиты запросов и ошибки

- Все `/api/*` запросы проходят token-bucket лимит: всплеск **240**
  запросов на субъект (`Bearer`-токен, сессия или IP для
  неаутентифицированных), пополнение **24 запроса/с** (окно 10 с).
- При превышении возвращается:

  ```http
  HTTP/1.1 429 Too Many Requests
  Retry-After: 1
  Content-Type: application/json; charset=utf-8
  ```

  ```json
  {"error": "rate_limited", "retry_after_ms": 42}
  ```

- Ошибки API имеют вид `{"error": "<code>"}`; типовые коды: `400` —
  `bad_json`, `bad_pin`, `bad_scope`, `bad_ttl`, `bad_chat_scope`,
  `bad_methods`, `bad_options`, `bad_salt`, `bad_column`, `bad_hours`,
  `bad_mode`, `bad_columns`, `bad_target_hop`, `bad_from_epoch`,
  `bad_peer`; `401` — `unauthorized`, `bad_pin`, `bad_old_pin`;
  `403` — `forbidden`, `method_forbidden`, `chat_forbidden`; `404` —
  `not_found`; `409` — `pin_already_set`, `profile_exists`,
  `profile_dir_not_empty`, `vault_locked`, `profile_missing`,
  `network_not_configured`; `429` — `login_locked`, `rate_limited`.
- Лимит входа в PIN отдельный: 5 неверных попыток за 5 минут → блокировка
  на 60 секунд (`429 login_locked`, `retry_after_ms`).
- Тело JSON-запроса ограничено 1 MiB (`MAX_BODY`); `Content-Type:
  application/json`.
- POST-запросы с чужим `Origin` или `Sec-Fetch-Site: cross-site`
  отклоняются (`403 csrf_origin`). Ответы содержат `X-Content-Type-Options:
  nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer` и CSP.
- Сервер по умолчанию слушает только loopback; привязка к не-loopback
  адресу требует явного `--allow-remote` и предупреждает, что локальный
  API не является сетевым шлюзом. `web-state.json` и файлы профиля
  сохраняются с правами `0600`/каталог `0700` (POSIX).

## 3. Эндпоинты

### Статус, сессии, настройки

| Метод и путь | Доступ | Тело / параметры | Ответ |
|---|---|---|---|
| `POST /api/pin/setup` | без PIN | `{pin}` (4–8 цифр) | `{ok, profile}` + cookie; `409 pin_already_set` |
| `POST /api/login` | без сессии | `{pin}` | `{ok, profile}` + cookie; `401 bad_pin` / `429 login_locked` |
| `POST /api/logout` | сессия | `{}` | `{ok:true}`, cookie очищается |
| `POST /api/pin/change` | сессия | `{old_pin, new_pin}` | `{ok:true}` + новая cookie, остальные сессии инвалидируются |
| `GET /api/status` | публично | — | `{pin_set, authenticated, login_lock_ms, profile?, settings?}` |
| `GET /api/state` | auth | — | `{profile, settings, chats, junq}`; для chat-scoped токена `chats` отфильтрован |
| `POST /api/settings` | сессия | `{name?, theme?: "light"/"dark", autolock_minutes?: 0\|1\|5\|15\|30}` | `{profile, settings}` |
| `GET /api/audit` | сессия | — | `{entries: [{ts, action, detail}]}`, новые сначала |
| `GET /api/doctor` | сессия | — | отчёт диагностики `{ok, summary, checks}` |
| `GET /api/metrics` | auth (`read`/`full`) | — | Prometheus text `0.0.4` |

### Чаты и сообщения

| Метод и путь | Доступ | Тело / параметры | Ответ |
|---|---|---|---|
| `GET /api/chats/<id>/messages` | auth; chat-scope | `?mark_read=1` (только `full`-токен) | `{chat, messages}`; браузерная сессия сбрасывает unread и отправляет read-квитанцию `JQR1`; Bearer-токен `read` никогда не меняет состояние/квитанции, `full`-токен делает это только с `mark_read=1` |
| `POST /api/chats/<id>/messages` | `full` (write); chat-scope | `{text, options?: {pow_bits: 0..4, hops: 1..3, cover?: bool, instant?: bool}}` | `{messages, chat}` |
| `POST /api/chats` | `full` (write), без chat-scope | `{name, contact?: {node_id: 64 hex, pub_file: путь}}` | `{chat}`; `contact` проверяется (`JQPUB1`), в чат сохраняются `sign_pk` и `fingerprint`, отпечаток виден в `contact_fingerprint` списка чатов |

`options.cover` включает cover-кадры; `options.instant=true` просит relay
не применять mix-задержку к circuit. Для демо-чатов ответ создаётся
локально; для сетевых чатов отправка идёт через постоянный worker
`junq-node`, статусы обновляются событиями SSE.

### API-токены

| Метод и путь | Доступ | Тело | Ответ |
|---|---|---|---|
| `GET /api/tokens` | сессия | — | `{tokens: [...]}` |
| `POST /api/tokens` | сессия | `{label, scope?, ttl_days?, chats?, methods?}` | `{token, token_meta}` |
| `POST /api/tokens/<id>/revoke` | сессия | `{}` | `{ok:true}` / `404 not_found` |

### Профиль junq, сеть и Blind Storage

| Метод и путь | Доступ | Тело / параметры | Ответ |
|---|---|---|---|
| `GET /api/junq/profile` | auth | — | `{junq}` — профиль/`node_id`/пути/статус vault |
| `POST /api/junq/profile/create` | сессия | `{name?}` | `{junq}`; `409 profile_exists` |
| `POST /api/junq/profile/backup` | сессия | `{}` | `{ok, path, name, bytes, created_at}` — zip профиля в `<data>/backups/` с правами `0600`; `409 profile_missing` |
| `GET /api/junq/network` | auth | — | `{network}` — `peer`, `relay_hop`, статус worker |
| `POST /api/junq/network` | сессия | `{peer?, relay_hop?}` | `{network}` |
| `GET /api/junq/storage` | auth | — | `{storage}` — конфиг BS, worker, получатели |
| `POST /api/junq/storage/config` | сессия | `{mode: "global"/"local", peer?, target_hop?, columns?, hours?: 1..6}` | `{storage}` |
| `POST /api/junq/storage/put` | `full` (write) | `{message, salt?, column?, to_pub?, mode?, peer?, target_hop?, columns?}` | `{ok, column, result, error, ...}` |
| `POST /api/junq/storage/get` | `full` (write) | `{salt?, column?, hours?: 1..6, mode?, ...}` | `{ok, column, columns, bytes, records, messages, error, ...}` |
| `POST /api/junq/storage/first-contact` | `full` (write) | `{to_pub, message, salt?, ...}` | `{ok, service_column, content_column, salt, ...}` |
| `POST /api/junq/storage/first-contact/get` | `full` (write) | `{hours?: 1..6, ...}` | `{ok, salt, service_column, content_column, messages, ...}` |
| `POST /api/junq/storage/history` | `full` (write) | `{from_epoch?, ...}` | `{ok, entries_count, head_epoch, verified, ...}` |
| `POST /api/junq/storage/offline-check` | `full` (write) | `{}` | `{ok, delivered, acks, receipts, chats}` |

`hours: 1..6` в `storage/get` читает текущий и до 5 предыдущих hour-start
столбцов mailbox'а; `offline-check` использует окно `hours` из настроек BS
(по умолчанию 6). Параметр `columns` в ответе — список
`{column, bytes, records}`.

## 4. SSE `/api/events`

- Доступ: сессия или Bearer с любым scope; для chat-scoped токена события
  `chat_message`/`message_update` чужих чатов отфильтровываются.
- `Content-Type: text/event-stream; charset=utf-8`, `Cache-Control:
  no-cache`; сервер шлёт `retry: 2000` и keepalive-комментарий `: ping`
  каждые 10 секунд.
- События:

  ```text
  event: chat_message
  data: {"chat_id":"alexey","message":{...},"chat":{...}}

  event: message_update
  data: {"chat_id":"alexey","message":{...},"chat":{...}}
  ```

  `message.status` проходит `sent → delivered → read` (для офлайна —
  `queued_bs`), `message.stages` содержит таймлайн доставки.

## 5. Примеры curl и скрипт

Создание чат-токена только на чтение чата `alexey`:

```bash
# из браузерной сессии (cookie) или через UI
curl -s -X POST -H "Content-Type: application/json" \
  -b "junq_session=<session>" \
  -d '{"label":"bot","scope":"read","ttl_days":30,"chats":["alexey"],"methods":["GET"]}' \
  http://127.0.0.1:8080/api/tokens
```

Чтение состояния и отправка сообщения:

```bash
export JUNQ_API_URL=http://127.0.0.1:8080
export JUNQ_API_TOKEN=jqt_...

curl -fsS -H "Authorization: Bearer $JUNQ_API_TOKEN" \
  "$JUNQ_API_URL/api/state"

curl -fsS -X POST -H "Authorization: Bearer $JUNQ_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"text":"напоминание","options":{"pow_bits":0,"hops":3,"cover":false,"instant":true}}' \
  "$JUNQ_API_URL/api/chats/alexey/messages"
```

SSE-поток:

```bash
curl -fsSN -H "Authorization: Bearer $JUNQ_API_TOKEN" \
  "$JUNQ_API_URL/api/events"
```

Готовый helper `scripts/junq-api.sh`:

```bash
JUNQ_API_TOKEN=jqt_... bash scripts/junq-api.sh state
JUNQ_API_TOKEN=jqt_... bash scripts/junq-api.sh send alexey "привет" 1
JUNQ_API_TOKEN=jqt_... bash scripts/junq-api.sh events
JUNQ_API_TOKEN=jqt_... bash scripts/junq-api.sh metrics
```

Переменные: `JUNQ_API_URL` (по умолчанию `http://127.0.0.1:8080`),
`JUNQ_API_TOKEN` (обязателен); для `send` третий аргумент `1` включает
`instant`.

CLI `junqctl` (C, локальный HTTP без внешних зависимостей):

```bash
junqctl --url http://127.0.0.1:8080 --token "$JUNQ_API_TOKEN" status
junqctl --token "$JUNQ_API_TOKEN" send alexey "привет" --instant --pow-bits 1
junqctl --token "$JUNQ_API_TOKEN" events
junqctl --token "$JUNQ_API_TOKEN" metrics
junqctl --cookie "junq_session=..." doctor
```

`status` без токена/cookie обращается к публичному `/api/status`; с ними —
к `/api/state`. `--token`/`--url`/`--cookie` также читаются из
`JUNQ_API_TOKEN`/`JUNQ_API_URL`/`JUNQ_SESSION_COOKIE`.

## 6. Проверка

- `test_security.py`: смена PIN, инвалидация сессий, lockout, scope
  токенов, автоблокировка;
- `test_api_security.py`: TTL/истечение, `chats`/`methods` ограничения,
  фильтрация `/api/state` и событий, `403 chat_forbidden` /
  `method_forbidden`, `429 rate_limited` с `Retry-After`,
  `junq_web_api_rate_limited_total`, истёкший токен в unit-проверке.
