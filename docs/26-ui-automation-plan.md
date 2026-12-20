# 26. UI и автоматизация — черновик плана

Статус: идёт этап **A2 (UI MVP)**. Реализованы Telegram-style веб-UI в
браузере, вход по PIN (PBKDF2), светлая/тёмная темы, чаты/сообщения,
детали доставки, чипы PoW/маршрут/Cover, API-токены Bearer и SSE
`/api/events` с живыми статусами (`sent → delivered`). Подробности —
`docs/27-web-ui.md`.

Принятые решения:
- UI: локальный веб-интерфейс в браузере (`web/`), стиль Telegram;
- backend MVP: Python stdlib (`tools/junq_web.py`), REST JSON + SSE;
- авторизация UI: PIN 4–8 цифр, PBKDF2-хеш в локальном состоянии;
- автоматизация: API-токены `Authorization: Bearer` (хранится SHA-256-хеш);
- демо-чаты и сервис `junq` — локальная симуляция; сетевые чаты с
  контактом работают через постоянный worker `junq-node` (реальные
  onion-сообщения, приём и отправка), профиль и passphrase под PIN
  реализованы; следующий шаг — расширенный контракт демона, ACK,
  blind storage и автоматизация сети.

Прогресс A0/A1: добавлено создание локального профиля junq из UI
(`GET/POST /api/junq/profile*`, запуск `junq-client --init`, шифрование
passphrase ключом от PIN), реальные сетевые контакты и постоянный worker
`junq-node --control-stdin` с отправкой/приёмом. Осталось: формальный
контракт демона, ACK/статусы, blind storage, автоматизация сети.

## Цель

Превратить лабораторный набор `junq-node` / `junq-client` / `junqctl` в
управляемый продукт: локальный демон с API, автоматическая настройка
маршрутов/синхронизации/seed-истории и UI, который не трогает криптографию
напрямую.

## Принципы

- Крипто и сетевой протокол остаются в ядре (`junq_core`) и демоне.
- UI общается только с локальным API демона; ключи и passphrase не
  покидают локальный процесс/защищённое хранилище.
- Все действия CLI-автоматизации доступны через тот же API (headless-режим).
- Явные состояния ошибок/прогресса: любой сетевой вызов может быть
  отложен/повторён (retry, timeout, offline queue).

## Этапы

### A0. Локальный демон и API-контракт (следующий приоритет)
- `junq-daemon` / bridge-процесс поверх существующих
  `junq_client`/`junq_service`/`junq_transport`, с жизненным циклом и
  graceful shutdown; веб-сервер общается с ним локальным IPC/JSON.
- IPC: localhost HTTP/JSON-RPC или JSON-lines через pipe/Unix-socket;
  наружу не выставлять, доступ только с локального хоста.
- Первый контракт (минимальный профиль):
  - `identity`: создать/загрузить junq identity, `node_id`, pub-файлы,
    проверка passphrase;
  - `node`: профиль узла, listen/peers, trusted entries, beacon threshold;
  - `network`: статус, service map, выбор маршрута/hops, health;
  - `messages`: контакты, отправка, inbox, реальные статусы доставки;
  - `events`: входящие сообщения, статусы circuit/доставки, ошибки.
- Базовые группы методов:
  - `identity`: создать/загрузить/статус, смена passphrase;
  - `node`: профили узла, listen/peers, trusted entries, beacon threshold;
  - `network`: peers, service map, circuit open/close, выбор маршрута;
  - `messages`: контакты, отправка, inbox, статус доставки;
  - `storage`: `BS-local`/`BS-global`, `put/get`, first-contact, sync peers,
    история seed-chain/snapshot;
  - `settings`: cover profile, forward-delay profile/budget, логи/метрики;
  - `events`: подписка на входящие сообщения, изменение статуса circuit,
    прогресс sync, ошибки.
- Идемпотентные операции и понятная модель ошибок.

### A1. Автоматизация без UI
- Профили конфигурации (TOML/JSON): identity, node, peers, routes,
  sync-peers, storage.
- Автоподбор маршрута (1–3 хопа) по service map/descriptor'ам с fallback
  на ручные `--hop`; автоматический выбор relay-кандидатов.
- Автозагрузка seed-истории: запрос у доверенной федерации с проверкой
  checkpoint/allowlist, локальное сохранение и ротация снапшотов.
- Автоматическая синхронизация `BS-global` по расписанию с backoff и
  метриками.
- Headless-команды/скрипты для всех операций (замена ручных флагов).

### A2. UI MVP (в работе, базовый UI уже есть)
- ✅ Сделано: Telegram-style layout, PIN-вход/создание PIN, сессии,
  светлая/тёмная тема (быстрый переключатель + настройки), список чатов,
  поиск, создание чата, переписка, детали доставки (таймлайн, PoW, хопы,
  Cover), чипы PoW/маршрут/Cover, API-токены, SSE live-события.
- Осталось в UI MVP:
  1. Онбординг: создать/импортировать реальную identity, passphrase,
     профиль.
  2. Сеть: статус узла, peers, выбранный маршрут/хопы, health.
  3. Контакты: импорт `junq.pub`, привязка чатов к контактам, first-contact.
  4. Хранилище: `BS-local`/`BS-global`, sync-статус, чтение/запись.
  5. Настройки: cover-профиль, delay budget, sync interval, логи.
  6. ✅ Смена PIN (перешифровка passphrase), авто-блокировка по
     бездействию, лимит попыток входа (5 → 60 с), журнал действий, scope
     API-токенов (`full`/`read`).

### A3. Упаковка и релиз
- Пакеты для Linux x86_64, riscv64 (Orange Pi), Windows; инструкции
  установки/обновления.
- Конфиги по умолчанию, диагностика (`doctor`), сбор логов.

## Следующие шаги (приоритетный список)

1. **Локальный демон/мост и профиль junq** — частично готово
   - ✅ создание реальной identity через `junq-client --init`, `node_id`,
     `junq.pub`, отображение в UI;
   - ✅ passphrase шифруется под PIN и расшифровывается при логине,
     переживает рестарт;
   - ✅ единый worker-процесс `junq-node --run --inbox-protocol
     --control-stdin` с построчным stdin-протоколом `SEND`/`JUNQ_SEND` и
     `JUNQ_INBOX`; веб-сервер держит его постоянно и не перезапускает на
     каждую отправку;
   - ⏳ полноценный отдельный демон с формальным JSON-RPC/API-контрактом
     (сейчас — stdin/stdout-протокол worker'а);
   - ⏳ настройка relay peer / trusted entry / passphrase-операций через
     расширенный контракт демона.
   - Критерий: веб-UI показывает реальный профиль и переживает рестарт
     (выполнено), работает через живой worker без симуляции для сетевых
     чатов.

2. **Реальные контакты и доставка сообщений** — частично готово
   - ✅ настройки сети `peer`/`relay_hop` и сетевой контакт в новом чате;
   - ✅ реальная отправка через worker `junq-node --control-stdin`
     (passphrase из PIN-vault), статус `delivered`/`failed` и код ошибки в
     деталях; Cover-чип реально добавляет 2 cover-ячейки;
   - ✅ приём входящих тем же worker'ом: несколько `--contact`, разбор
     `JUNQ_INBOX`, добавление в чат и SSE-событие;
   - ✅ одновременная двусторонняя работа: два веб-профиля A и B в WSL
     обменялись сообщениями через relay, исходящие `delivered`, входящие
     `received`, без перезапуска worker'а;
   - ✅ подтверждение доставки/прочтения: автоматический ACK `JQA1` от
     получателя (`delivered`), read-квитанция `JQR1` при открытии чата
     (`read`), статусы `Отправлено в сеть → Доставлено → Прочитано` и
     реальные этапы в деталях; live WSL: оба направления дошли до `read`;
   - ✅ реальные hop-id/peer в деталях доставки: `route.path` с ролями
     `relay`/`exit`, сокращённые id и полный id в tooltip, `from` для
     входящих;
   - ✅ PoW-сложность из чипов: `pow_bits 0..4` из UI → `SEND ... AUTO
     hops instant pow_bits` → `junq_pow_params_id_for_bits()` → route
     ticket с `Argon2id V0×2^bits` (params id 1/4/5/6/7); relay-политика
     `--require-pow 1 --pow-min-bits N` принимает уровень ≥ N; CLI
     `junq-client --pow-bits`, метаданные/этапы показывают `V0×2^bits`;
     unit `test_pow` (mapping/satisfy, 47 ctest), live: relay с
     `--require-pow` принимает сообщения, время отправки растёт с битами;
   - ✅ мгновенный режим по запросу клиента: чип «Мгновенно» → флаг
     circuit setup / onion cell → relay форвардит setup/data/reverse/return
     без mix-задержки; обычный режим оставляет задержку на политику relay;
     live: normal ~10 с vs instant ~1.3 с на relay с дефолтом 1–3 с/хоп;
     unit: `test_forward_delay` (560 проверок);
   - ⏳ offline-приём и очередь ACK через blind storage, когда worker не
     запущен.
   - Критерий: два локальных профиля в WSL обмениваются сообщением через
     веб-UI — выполнено (одновременная двусторонняя отправка/приём через
     relay).

3. **Blind storage и федеративная автоматизация** — частично готово
   - ✅ UI/API `BS-global`/`BS-local` put/get, `first-contact` (отправка и
     получение), чтение seed-history (`history`, `verified`), настройки
     `peer`/`target_hop`/`columns` в профиле;
   - ✅ офлайн-доставка: онлайн-сообщения идут через c2c onion; при
     отсутствии ACK за 8 с (или ошибке circuit) сообщение сохраняется в
     `BS-global` mailbox-столбец (`sha256("junq-offline-mailbox-v1:"+sorted
     node ids)[:32]`), статус `queued_bs`; получатель при входе/по кнопке
     забирает mailbox, дубликаты отсекаются по `remote_id`, шлёт ACK по
     onion; live WSL: B офлайн → A `queued_bs` → B включается и получает
     сообщение «Из офлайн-хранилища» → A `Доставлено`;
   - ✅ `junq-client` proxy-режим отправляет `JCA2` admission (работа
     CLI-операций от профиля с relay-descriptor);
   - ✅ авто-подбор маршрута для сетевых сообщений: `SEND ... AUTO <hops>`,
     выбор relay по service map с приоритетом основного relay и fallback
     на 2 хопа, повтор через основной relay при ошибке, фактический
     `route=` обновляет `route.path`/таймлайн в UI; live: desired 1/3
     сходятся к рабочему `relay → exit` (в т.ч. при наличии второго relay);
   - ✅ 3-хоповый auto-маршрут с control-пробой `JRC1`/`JRA1`
     (проверка прямого descriptor relay→exit): live `R → R2 → X` доставка
     с фактическим `route` из 3 хопов; при неподтверждённой достижимости
     быстрый откат на 2 хопа;
   - ⏳ sync-peer/интервал BS-global из UI — по решению пока оставляем
     ручной `--sync-peer` (anti-entropy pull, без gossip-рассылки записей);
   - ⏳ автозагрузка seed-истории у доверенной федерации, автосинк
     `BS-global` по расписанию, настройка sync-peer из UI;
   - ✅ доставка ACK/read для офлайн-сообщений через BS-mailbox, если
     отправитель офлайн (`JQA1`/`JQR1` в его столбце; live: A офлайн →
     B из BS → квитанции в BS → A вернулся → `Прочитано`);
   - ✅ кросс-часовое чтение mailbox'а: `junq-client --bs-get --bs-hours 1..6`
     (и `hours` в `/api/junq/storage/get`/настройках BS) сканирует текущий
     и до 5 предыдущих hour-start столбцов по seed-истории (cap 1500
     записей, история до ~196 КБ); offline-check по умолчанию `hours=6`;
     live WSL: запись в столбце предыдущего часа доставлена в чат
     (`offline=true`), `CROSS_HOUR_OK`; полная 6-часовая история (1201
     запись, ответ ~130 КБ) — `HOURS6_OK`;
   - ⏳ авто-синхронизация `BS-global` и seed-history по расписанию из UI.
   - Критерий: live-сценарий cross-federation из UI/API (частично —
     офлайн-обмен через BS-global между двумя веб-профилями проверен).

4. **Безопасность и автоматизация API** — частично готово
   - ✅ смена PIN с перешифровкой passphrase под новый PIN и инвалидацией
     других сессий;
   - ✅ авто-lock по бездействию (`autolock_minutes`, сервер + UI),
     лимит попыток входа (5 ошибок → 60 с), TTL сессий 24 ч;
   - ✅ scope API-токенов (`full`/`read`) и журнал действий (`/api/audit`
     + список в настройках);
   - ✅ TTL/лимиты запросов и расширенные права токенов: `ttl_days`
     (истечение даёт 401), `chats` (фильтрация `/api/state`, чатов и SSE,
     `403 chat_forbidden`), `methods` (`403 method_forbidden`), rate-limit
     240 burst / 24 req/s с `429 rate_limited` + `Retry-After`, метрика
     `junq_web_api_rate_limited_total`; UI-поля срока/метода/чата и
     отображение ограничений в списке токенов; live-тест
     `test_api_security.py` — `API_SECURITY_OK`;
   - ✅ полная документация REST/SSE в `docs/29-rest-api.md` и пример
     скрипта `scripts/junq-api.sh` (curl: state/send/events/metrics),
     включён в `scripts/package.sh`;

5. **Упаковка и диагностика** — частично готово
   - ✅ лаунчеры веб-UI: `scripts/junq-web.sh`, `scripts/junq-web.cmd`,
     `scripts/junq-web.ps1`; helper узла-хранилища
     `scripts/junq-storage-node.sh` (init + hour-start snapshot + запуск);
   - ✅ `doctor`: `GET /api/doctor`, кнопка «Проверить систему» в
     настройках и `python3 tools/junq_web.py --doctor` (Python/ассеты/
     состояние/PIN/профиль/бинарники/сеть/BS/worker/токены/аудит);
   - ✅ systemd-шаблоны `scripts/systemd/junq-web.service`,
     `junq-storage.service`, `junq-storage-refresh.timer`;
     Prometheus-метрики `GET /api/metrics`; сборка tar.gz
     `scripts/package.sh`; инструкции — `docs/28-deployment.md`;
   - ⏳ кросс-упаковка Windows/Orange Pi и CI-сборка пакетов.

## Открытые вопросы

1. Многопрофильность в одном UI (несколько identity/узлов одновременно)
   — нужна ли в первой версии?
2. Формат passphrase-хранилища: спрашивать passphrase при разблокировке
   или хранить в защищённом виде под PIN?
3. Приоритет после профиля: сначала реальные сообщения (A0/A1) или сначала
   экраны хранилища/sync?
