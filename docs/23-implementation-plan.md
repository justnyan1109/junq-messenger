# 23 — План реализации junq (по опорным принципам и архитектуре)

Статус: рабочий план. Опирается на `docs/21-core-principles.md` (опорные
принципы) и `docs/22-architecture-foundation.md` (архитектура и база сети).
По открытым вопросам ниже зафиксированы решения, принятые как рабочая
инициатива; их можно менять по мере тестов, но не ломая опорные принципы.
Ничего не коммитится и не пушится без отдельного решения.

## 0. Принцип работы

- Сначала спецификация/контракт и тесты, затем код.
- jnet app API заморожен на v0.3.4; изменения в jnet — только реальные
  блокеры; существующий Ironwood не ломаем.
- Каждый этап заканчивается зелёными тестами (локально; для сетевых этапов
  также Orange Pi/VPS) и обновлением документации.
- Никаких предсказуемых fallback для seed и никаких classic-only ослаблений
  PQ-криптографии.

## 1. Принятые решения по открытым вопросам

### D1. Федерация и сеть (MVP)

- 1 сервер = 1 нода = 1 федерация. Все роли (relay/entry, `BS-local`,
  `BS-global`, beacon-член, federation/directory) может совмещать одна нода.
- Кластеры внутри федерации — только вручную (синхронизация нод + увеличение
  размера федеративного BS), не автоматически.
- Underlay: общий jnet overlay сервисных нод на Ironwood/`ironwood_mesh`;
  федерации — логические домены; клиенты — leaf-пиры entry-нод.
- Клетки 3/4/5 и перестройка по RTT не являются требованием.

### D2. Seed-цепочка (MVP-механизм, развиваемый дальше)

- Глобальная подписанная хеш-цепочка сидов. Эпоха 15 с, привязана к
  Unix time: `epoch = floor(unix_ms / 15000)`, границы на 15/30/45/60 с
  минуты; 240 эпох в часе.
- Запись цепочки: `{epoch, seed, prev_hash, ...}`; хеш записи связывает все
  предыдущие. Подписывается не каждая эпоха отдельно, а чекпоинт/голова
  цепочки кворумом гибридных подписей.
- MVP-комитет: allowlist beacon-ключей федераций в bootstrap/committee
  конфиге (один ключ на федерацию) + настраиваемый порог `t`. Допущенные
  участники публикуют commit/reveal; при необходимости позже добавляется
  детерминированный выбор комитета/сортиция и admission-PoW без смены
  формата цепочки.
- Расписание внутри эпохи сохраняем близким к текущему JBS2: commit в начале
  эпохи, reveal в середине (7.5 с), финализация на границе эпохи. Сид
  эпохи становится доступен после финализации; для PoW-тикетов принимаются
  последняя финализированная эпоха и предыдущая (окно 30 с). Нет порога —
  эпоха не финализируется, fallback запрещён.
- История сидов: сервис федерации отдаёт её как c2f-сервис поверх
  универсального proxy; по умолчанию клиент запрашивает полную историю
  (анонимность запроса), получает цепочку записей + один подписанный
  чекпоинт/голову и проверяет цепочку от bootstrap-чекпоинта/TOFU; после
  первой загрузки — дельта.
- `seed_hour` по умолчанию — seed эпохи на границе часа; это историческое
  публичное значение, хранимое в цепочке/истории; PoW-окно 30 с к нему не
  применяется.

### D3. Универсальный proxy-транспорт (MVP)

- Потоковый proxy поверх circuit-ячеек: единый API «открыть сессию до
  логической цели → передавать непрозрачные байты → закрыть»; датаграммный
  режим можно добавить позже, не меняя контракт целей.
- Внутренние кадры proxy: `OPEN / DATA / ACK / WINDOW / CLOSE / RESET`
  (плюс padding), multiplexing нескольких потоков на circuit, flow control,
  фрагментация/пересборка, переоткрытие circuit/маршрута.
- Цель — расширяемая структура `(type, federation_id, target_id,
  capability/route hint)`: `client`, `bs_local`, `bs_global`,
  `federation_service`, `directory`; новые типы добавляются без изменения
  onion-транспорта.
- Никаких команд BS/мессенджера в onion-API: BS-протокол, история сидов,
  messenger E2E, команды ротации/миграции — прикладные payload'ы поверх
  proxy.

### D4. Blind storage: таблица, запись, PoW

- Запись фиксированного/паддированного размера; рабочий предел 16 KiB
  (размер записи/слота — параметр поколения/версии, для тестов можно
  уменьшать). Шифрование — гибридный PQ KEM на получателя.
- `BS-local`: один на федерацию, не синхронизируется; `BS-global`: одна
  логическая таблица для всех федераций, реплика у каждой федерации;
  одинаковое число столбцов `C` в рамках версии/поколения таблицы, разная
  ёмкость строк `S_fed`; реплика хранит top-`S_fed` по ценности.
- Столбец: основной режим `KDF(seed_hour, salt, ...) mod C`; fallback
  первого контакта — `KDF(seed_hour, recipient_pk, ...) mod C`.
- **Первый контакт без salt**: отправитель генерирует salt, отправляет в
  unsalted-столбец служебную запись с salt (PQ KEM на ключ получателя) и
  одновременно сам текст — в столбец, вычисленный с этим salt. Получатель
  опрашивает unsalted-столбец, извлекает salt и забирает содержимое из
  salted-столбца.
- Хранение в BS (`BS-local` и `BS-global`): ориентиры — PoW ~1.5 с
  (минимальный для приёма) → ~1 сутки; PoW до ~20 с (максимальный
  учитываемый) → ~1–2 месяца. Это статистические ориентиры, не жёсткая
  гарантия; для реплик с разной `S_fed` — ориентир сети/типовой реплики.
- Storage-PoW привязываем к `seed_hour` и временному окну записи: запись
  содержит `pow_seed_epoch` (эпоха начала часа) и каноническое время
  создания; реплика проверяет PoW по историческому `seed_hour` из цепочки
  и отклоняет слишком старые/будущие времена (допуск по clock skew —
  параметр). Это позволяет проверять запись на любой реплике `BS-global`
  при поздней синхронизации без хранения всех 15-секундных сидов.
- Ценность записи детерминированна: `priority = f(pow_work, age)` с
  насыщением учитываемого PoW на ~20 с и убыванием от возраста; точная
  формула v1 будет задана в спецификации BS и откалибрована симуляцией под
  ориентиры 1 сутки / 1–2 месяца; tie-break — хеш записи.
- Механизм баланса: минимальный PoW-порог приёма и/или параметры шкалы
  ценности пересчитываются при изменении потока/ёмкости и публикуются как
  версионированные `bs_params`; старые записи проверяются по версии
  параметров, с которой были приняты.

### D5. Адаптивное число столбцов и поколения таблицы

- `C` — адаптивный параметр: меньше клиентов → меньше `C` (столбцы крупнее,
  выше анонимность/смешивание, больше трафик выборки); больше клиентов →
  больше `C` (меньше строк на столбец, меньше трафик клиента).
- Для `BS-global` `C` и `bs_params` общие для всех реплик в рамках
  поколения/версии; смена `C` оформляется новым поколением/версией
  адресации `(C_version/epoch, column)` (или эквивалентом), чтобы старые
  записи читались до истечения TTL. Для `BS-local` `C` — локальный параметр.
- Первичный `C`, `S_fed`, пороги PoW и формула пересчёта — параметры
  конфигурации; конкретные значения подберём симуляцией на M5.

### D6. Синхронизация `BS-global` и чтение

- Реплики `BS-global` обмениваются дайджестами/записями (anti-entropy),
  проверяют запись (формат, PoW по `seed_hour`, время, подпись/метаданные
  при наличии), применяют одинаковое детерминированное правило ценности и
  хранят top-`S_fed`; дедупликация по хешу записи; TTL/вытеснение.
- Высокоценные записи должны доходить до всех реплик; низкоценные могут
  отсутствовать на маленьких репликах и оставаться на больших.
- Запись/чтение `BS-local` и `BS-global` из любой федерации — через onion
  proxy; чтение `BS-global` возможно с любой реплики (не только из своей
  entry-федерации); при разной ёмкости клиент может опросить несколько
  реплик и объединить.

### D7. Salt и служебные команды

- Обмен salt через внешние источники поддерживается; если его нет — работает
  протокол первого контакта из D4 (служебная запись с salt в unsalted-
  столбце + содержимое в salted-столбце одновременно).
- Служебные команды (ротация ключей, миграция федерации и т.п.) — такие же
  PQ KEM-записи в BS (или payload в proxy-потоке к сервису); формат команд
  и семантика перехода ключей/федерации — отдельная спецификация поверх
  этой архитектуры.

### D8. Директория и задержки

- MVP: federation/service descriptors + ограниченный gossip сервисных
  дескрипторов для малого N; выборка relay-кандидатов; позже — compact
  index + on-demand / DHT / directory-реплики.
- Per-hop задержка остаётся конфигурируемой; для 3–5 хопов в рамках
  половины 15-секундного раунда вводим опцию общего бюджета задержки на
  маршрут (например, 1.5–4 с, распределяемого по хопам) при сохранении
  возможности старого режима 1000–3000 мс/хоп; выбор — по замерам M6.

## 2. Этапы

### M0. Зафиксировать опору и решения (выполнено)

- `docs/21-core-principles.md` — опорные принципы.
- `docs/22-architecture-foundation.md` — архитектура и база сети.
- `docs/23-implementation-plan.md` — этот план и решения D1–D8.

### M1. Wall-clock эпохи + seed-цепочка + история сидов

Статус: **ядро выполнено** (`docs/24-seed-chain.md`, `seedchain.[ch]`,
интеграция в `junq_beacon`, `tests/test_seedchain.c`; 26/26 ctest). Осталось:
сетевая выдача истории c2f-сервисом поверх proxy — перенесена в M2, т.к.
зависит от proxy-контракта.

Задачи:
1. ✅ `junq_beacon` работает с эпохами `floor(unix_ms / 15000)`; добавлен
   `junq_beacon_epoch_at`; проверены границы эпох и отсутствие fallback.
2. ✅ Формат записи цепочки (`epoch, seed, prev_hash, hash`), хеш-цепочка,
   полная история в beacon (не только кольцо 8), доступ к старым эпохам.
3. ✅ Формат checkpoint: `{version, epoch, head_hash, signer_count,
   signers[]}`, подпись digest гибридными ключами, allowlist + threshold
   (`junq_seedchain_checkpoint_verify`), один чекпоинт на всю историю.
4. ⏳ Сетевой запрос/ответ истории (c2f через proxy) — в M2; проверка
   цепочки от bootstrap-чекпоинта/TOFU и дельта уже обеспечены API
   `junq_seedchain_verify_history` / историей beacon.
5. ✅ Тесты `test_seedchain` (145 checks): выравнивание, цепочка, проверка
   истории одним чекпоинтом, подмена/разрыв/чужой ключ/порог.

Критерий готовности: unit-тесты зелёные; существующие beacon/PoW/service
тесты не сломаны; формат зафиксирован в `docs/24-seed-chain.md`.

### M2. Универсальный onion proxy (framing + targets)

Статус: **M2 core завершён** (`docs/25-onion-proxy.md`, `proxy.[ch]`,
`proxy_stream.[ch]`, `seed_history.[ch]`, `test_proxy` 101 checks,
`test_proxy_transport` 94 checks, `test_proxy_stream` 82 checks,
`test_seed_history` 85 checks, полный ctest 30/30): framing/target/origin/
cover, loopback через circuit, потоковый C API, seed-history c2f,
COVER-планировщик и обратный путь exit→client. Осталась интеграционная
проводка origin'ов/stream/cover в `junq-client`/`junq-node` и CLI (M4/M6).

Задачи:
1. ✅ Контракт proxy-кадра: `OPEN/DATA/ACK/WINDOW/CLOSE/RESET` + `COVER`
   (мусорный padded-кадр), фиксированный padding, stream_id/seq/ack/window.
2. ✅ Прокинуть proxy-кадры через `junq_circuit`/`junq_service`
   (`junq_circuit_send_proxy`, `on_proxy_frame`, COVER-drop на exit),
   локальный потоковый C API `connect/send/recv/close/reset` с
   фрагментацией/окном/ACK/retry и обратный путь exit→client
   (`junq_service_circuit_send_reverse` + `JCR1`-слои +
   `junq_circuit_reverse_open`).
3. ✅ Расширяемая адресация цели `(type, federation_id, target_id,
   capability)` и реестр origin-сервисов (dispatch, COVER-drop).
4. ✅ Seed-history c2f-протокол/сервер как origin `federation_service`
   (`JHS1`/`JHR1`, полная история/дельта, чекпоинт, chunking; осталось
   проводка в node и сетевой return path).
5. ✅ Планировщик `junq_proxy_cover` (interval+jitter, COVER-кадры).

Критерий готовности: c2c/c2f payload'ы ходят через один proxy-транспорт;
BS/seed/messenger-команды не встроены в API транспорта; cover/junk-кадры
смешиваются с реальным трафиком.

### M3. Blind storage core (in-memory + API)

Статус: **ядро выполнено** (`docs/19-blind-storage-spec.md`,
`storage.[ch]`, `test_storage` 126 checks, полный ctest 31/31). Осталось:
калибровочная симуляция сроков жизни под 1.5с/20с и сетевая/дисковая
интеграция (M4/M5).

Задачи:
1. ✅ `include/junq/storage.h` + `src/storage/storage.c`:
   - параметры/поколение `junq_storage_params` (`version`, `C`, `S`,
     `record_size`, min/max difficulty, TTL, skew, value decay/scale);
   - фиксированная запись `JBS1`: PQ KEM-конверт (X25519+ML-KEM-768),
     AEAD (ChaCha20-Poly1305), padded payload, метаданные PoW/времени;
   - вывод столбца: `KDF(seed_hour, salt)` и fallback `KDF(seed_hour, pk)`;
   - таблица столбцов/слотов с детерминированным top-`S` вытеснением по
     priority `f(difficulty_bits, age)` и tie-break по хешу записи;
   - `put`, `get_column`, `column_count`, `cleanup`, `stats`, несколько
     поколений с чтением старых столбцов.
2. ✅ Storage-PoW: новый scope `JUNQ_POW_SCOPE_STORAGE`, привязка к
   `seed_hour` и часу `created_at` (`pow_seed_epoch`), проверка по
   переданному seed_hour, TTL/future-skew; калибровка 1.5с/20с вынесена в
   отдельную симуляцию.
3. ✅ Версионирование `C`/поколений: до 8 поколений, `put` в latest,
   `get_column(generation_version)` для старых.
4. ✅ `tests/test_storage.c`: KDF salt/pk, seal/open/padding/tamper, PoW
   accept/reject, priority/eviction/tie-break, duplicate, TTL/cleanup,
   смена поколения C, статистика.

Критерий готовности: offline unit-тесты BS core зелёные; формат
зафиксирован в `docs/19-blind-storage-spec.md`.

### M4. BS как сервис поверх proxy (local/global, first-contact)

Статус: **BS-протокол, first-contact core, origin bridge и loopback put/get
через onion готовы** (`blind.[ch]`, `proxy_bridge.[ch]`, `test_blind_service`
96 checks, `test_proxy_bridge` 39 checks, `test_blind_transport` 96 checks,
полный ctest 34/34). Проводка `BS-local`/`BS-global` и seed-history в
`junq-node`/`junq-client`/CLI выполнена на M6 (`--bs-dir`, `--bs local|global`,
`--history`/`--bs-put`/`--bs-get`, `test_m6_integration`); остаются
cross-federation live и замеры задержек.

Задачи:
1. ✅ Прикладной протокол `JBS1` в proxy DATA-кадрах: `PUT`/`GET_COLUMN`/
   `PUT_ACK`/`COLUMN_DATA`/`ERROR`, chunking до 4064 байт, reassembly,
   проверка `seed_hour` из истории beacon и PoW/формата/политики.
2. ✅ `junq_blind_service` — единый origin для `BS-local` и `BS-global`
   (внешний `junq_storage`/policy); проброшен в `junq-node` (`--bs-dir`,
   `proxy_bridge`, origin-регистрация BS-local/BS-global/seed-history) и в
   `junq-client` (`--bs-put`/`--bs-get`/`--history`).
3. ✅ First-contact flow: `junq_blind_first_contact_seal` (служебная
   запись `JFS1+salt` в unsalted-столбец + содержимое в salted-столбец),
   `decode` salt на получателе; проверено тестом.
4. ✅ Loopback put/get через реальный 3-хоповый circuit + reverse-путь
   (`test_blind_transport`, 96 проверок) и сквозной сценарий M6
   (`test_m6_integration`, 103 проверки: 2-хоповый circuit, seed-history
   через `FEDERATION_SERVICE`, проверка checkpoint, `PUT`/`GET_COLUMN` в
   `BS-local`/`BS-global`); остался cross-federation live.

### M5. Синхронизация `BS-global`, адаптивные параметры и метрики

Статус: **M5 core завершён** (`bs_sync.[ch]`, `bs_sync_net.[ch]`,
`bs_adaptive.[ch]`, `bs_params_net.[ch]`, `storage_file.[ch]`,
`test_bs_sync` 55 checks, `test_bs_sync_net` 68 checks,
`test_bs_params_net` 61 checks, `test_bs_adaptive` 78 checks,
`test_bs_calibration` 31 checks, `test_storage_persist` 52 checks,
`test_storage_file` 42 checks, полный ctest 41/41): in-process anti-entropy,
сетевой digest/lease-протокол, адаптивный `bs_params`/`C`, публикация
`JBP1`, `JQST` + файловый слой с fsync/atomic replace, калибровка
ценности/сроков. Следующий этап — M6: интеграция `junq-node`/`junq-client`/
CLI и live-тесты.

Задачи:
1. ✅ In-process sync core (`junq_bs_sync_pull`) и сетевой digest/lease
   протокол (`bs_sync_net`, клиент/responder, chunking, lease, ERROR);
   реплики с разной `S_fed` сходятся к top-срезам объединения.
2. ✅ Версионированные `bs_params`/поколения, чтение старых столбцов,
   адаптивный контроллер `C`/`min_pow_difficulty` и сетевая публикация
   `JBP1` репликам (`bs_adaptive`, `bs_params_net`).
3. ✅ Базовая логика баланса min PoW/выбора `C` и калибровка v1
   (`value` вес 1→64 для 1.5с→24с, дефолты storage/adaptive, `test_bs_calibration`).
4. ✅ Serialization `JQST` (`export/import`), файловый слой
   `save_file/load_file` (tmp + fsync/_commit + atomic replace) и
   `test_storage_persist` (52) + `test_storage_file` (42); GC =
   `cleanup` + перезапись файла.

### M6. Live-интеграция, задержки, hardening

Статус (частично): **проводка node/client/CLI и первый сквозной тест
готовы** — `test_m6_integration` 103 проверки, полный ctest 42/42.
`junq-node`: `--bs-dir DIR` (atomic save `bs-local.jqst`/`bs-global.jqst`
при завершении и periodically вместе со stats), `--beacon-threshold N`
(для локальной федерации с одним beacon-участником), origin-регистрация
`BS_LOCAL`/`BS_GLOBAL`/`FEDERATION_SERVICE` в `proxy_bridge`,
`on_proxy_frame` + reverse send. `junq-client`: `--history`,
`--bs-put`/`--bs-get` (`--bs local|global`, `--salt`/`--column`,
`--to`, `--message`, `--trusted-entry` для verify_history,
`--from-epoch`, `--wait-ms`, `--cover-ms`). В proxy-режиме клиента встроен
`junq_proxy_cover`: COVER-кадры уходят в тот же circuit, что и DATA, с
интервалом `--cover-ms` (по умолчанию 5000 мс, 0 — выключено); `junq-node`
показывает `proxy_cover=N` в stats (сброшенные proxy COVER-кадры).
Live-проверка в WSL jnet:
`junq-node --beacon-threshold 1` + `junq-client --history` → `verified=1`
после финализации эпохи; `--bs-get --column 0` по onion proxy к узлу → пустой
столбец (`bytes=0`); с `--cover-ms 100` клиент отправил `cover_sent=19`,
узел принял/сбросил `proxy_cover=19`. Известное ограничение: свежий узел,
запущенный посередине часа, не имеет seed часовой эпохи в истории до
синхронизации с репликами/следующей границы часа, поэтому live `--bs-put`
требует истории с hour-start эпохой (в интеграционном тесте она есть).
ASan/UBSan + leak detection: полный `ctest` 42/42 без замечаний; добавлены
fuzz-цели `fuzz_seedchain` (checkpoint/seed-history), `fuzz_proxy`
(proxy frame/target/open, blind msg/first-contact, bs_sync/bs_params) и
`fuzz_storage` (record inspect/hash, `JQST` import) — smoke-прогон под
sanitizers чистый. Сборка и тесты на удалённых хостах:
`jnet-vps` (x86_64, `/opt/openssl`, `build-openssl`) и `jnet-opi`
(orangepirv2, riscv64, `build`) — обе собраны после синхронизации дерева,
`ctest` **42/42 passed** на каждой. Live 3-хоповый сценарий
laptop → Orange Pi → VPS (`jnet-vps` финальный узел с
`--beacon-threshold 1`): `junq-client --history --hop local --hop opi --hop vps
--trusted-entry` → `history entries=2 ... verified=1`, полный цикл
**25.6 с** (включая circuit setup с per-hop random delay 1–3 с и
seed-history ответом; замер зафиксирован как ориентир для M6 п.3).
Для multi-hop выдачи клиент собирает chunk'и seed-history по `seq` proxy-кадра
и `COLUMN_DATA` по `chunk_index` (переупорядочивание из-за независимых
per-hop задержек).
Cross-federation core: добавлен `bs_sync_proxy.[ch]` — proxy origin адаптер
для `JSY1` (декодирует DATA-кадр, вызывает `junq_bs_sync_responder`,
оборачивает ответ в padded DATA-кадр через reply callback); в `junq-node`
зарегистрирован sync-origin для `BS-global` на target `CUSTOM`
(federation_id=target_id=id узла). Тест `test_m6_cross_federation`
(**144 проверки**, стабилен на 30 прогонах) поднимает 3 федерации с общим
beacon-сеть (threshold 3, общая seed-история), relay + client и проверяет:
`PUT` в `BS-local` A (изоляция от B), `PUT` в `BS-global` A, `JSY1` sync
через onion proxy в реплики B и C, чтение `BS-global` из B и C с
расшифровкой, first-contact (`JFS1`+salt в unsalted столбце и контент в
salted) через `BS-global` B с декодированием salt и проверкой столбца.
`ctest` локально и на VPS/Orange Pi: **43/43 passed**; под ASan/UBSan новый
тест чистый.
Node-initiated sync worker: добавлен `bs_sync_worker.[ch]` — воркер для
`junq-node` открывает 1-хоповый onion circuit к каждому sync-peer, открывает
proxy-сессию к его `CUSTOM` sync-origin и прогоняет `JSY1` по всем столбцам
`BS-global` (очередь reverse-кадров обрабатывается из `tick()` вне
транспортного callback, circuit переоткрывается через interval). В node
добавлены `--sync-peer NODE_HEX:PUB_FILE` (до 4), `--sync-interval-ms N`
(default 30000), stats `sync_cols`/`sync_ins`, callbacks
`on_envelope`/`on_circuit_ready`/`on_reverse_circuit`. Тест
`test_m6_sync_worker` (**59 проверок**, ASan/UBSan чистый) поднимает две
федерации с общей seed-историей: A хранит запись в `BS-global`, воркер B
автоматически забирает её по onion proxy через `JSY1`, запись
расшифровывается; проверены `circuits_opened`, `columns_done`,
`records_inserted`. `ctest` локально и на VPS/Orange Pi: **44/44 passed**.
Federation-peer admission: добавлен `junq_circuit_open_with_id` (клиент
может заранее задать `circuit_id`); воркер перед setup подписывает и шлёт
peer'у `JCA2` admission-токен через control-канал транспорта, затем
открывает circuit с тем же id. Live-проверка в WSL: два `junq-node` в jnet,
B с `--sync-peer A` — A `circuit_setups=1`, B `sync_cols=9` (пустая
`BS-global`, воркер успешно идёт по столбцам через onion proxy).
Bootstrap/history sync: добавлен `junq_beacon_import_history` (проверяет
цепочку от genesis + checkpoint по allowlist/threshold, заполняет историю,
`chain_head`, `seed_prev`; ring не трогает), экспорт `--history-out FILE`
в `junq-client --history` (JHR1-байты) и импорт в `junq-node` через
`--seed-history FILE --seed-signer NODE_HEX:PUB_FILE`; `junq-node` с
`--bs-dir` автоматически сохраняет `seed-history.jhr` (чекпоинт подписан
своим identity) и восстанавливает его при рестарте. `test_m6_seed_bootstrap`
(48 проверок, ASan/UBSan чистый) проверяет импорт, отказ при чужом
allowlist/tamper/непустой истории, `seed_for_epoch` для импортированной
hour-start эпохи и продолжение цепочки новыми эпохами. Live WSL: A с
`--bs-dir` сохранил `seed-history.jhr`, рестарт A восстановил
`entries=1`, `--history --history-out` записал 5665 байт, новый узел B с
`--seed-history --seed-signer A` импортировал `entries=2` и сохранил свой
снапшот. `ctest` локально/VPS/Orange Pi: **45/45 passed**.
Задержки маршрута (M6 п.3): в `junq-node` добавлены
`--forward-delay-min-ms`/`--forward-delay-max-ms` (0/0 => дефолт
1000–3000 мс/хоп); в `junq-client` — `--open-wait-ms` (default 1200 мс)
перед DATA после proxy OPEN, чтобы на многохоповом маршруте OPEN не
обгонялся DATA при независимых per-hop задержках. Замеры live
laptop→Orange Pi→VPS (`--history`, 3 хопа):
- дефолт 1000–3000 мс/хоп: **25.6 с**;
- профиль 300–900 мс/хоп: **9.7 с** (с `--open-wait-ms 1200`).
Дефолт оставлен консервативным (1000–3000 мс/хоп), быстрый профиль
доступен флагами.
Live cross-federation (3 федерации в WSL/jnet): добавлен bootstrap-утилита
`junq-seed-snapshot` (генерирует JHR1-снапшот hour-start эпохи с эфемерным
signer key), `junq-node --bs-columns/--bs-rows` и
`junq-client --bs-columns` для тестовых таблиц. Для конкурентных сессий
`proxy_bridge` переведён на таблицу до 64 сессий (key
`circuit_id+stream_id`, LRU-вытеснение). В `bs_sync_net` клиент собирает
`DIGEST_RESP`/`RECORD_DATA` по `chunk_index` (устойчиво к переупорядочиванию
в jnet), sync-worker получил response-timeout (12 с). Live-прогон: узлы
A/B/C с импортированным hour-start снапшотом и `--bs-columns 2`, клиент
делает `PUT` в `BS-local` и `BS-global` A, воркеры B/C автоматически
синхронизируют запись (`sync_ins=1` у обоих), затем `--bs-get` с B и C
расшифровывает `cross-live-global-message` (по 16384 байт записи).
`ctest` локально/VPS/Orange Pi: **45/45 passed**; ASan/UBSan тесты
`test_bs_sync_net`, `test_m6_cross_federation`, `test_m6_sync_worker`
чистые. First-contact live: в `junq-client` добавлены `--first-contact`
(`JFS1`+salt в unsalted-столбец и контент в salted через proxy PUT) и
`--first-contact-get` (чтение unsalted по своему KEM pk, декодирование salt,
чтение salted и вывод сообщения). Live WSL: x→узел A с импортированным
hour-start снапшотом `--first-contact` → `service_result=0 content_result=0`
(столбцы 2 и 7), `--first-contact-get` от y → `record 0:
first-contact-live-message`.
E2E cover-метрики: `test_m6_integration` (114 проверок) теперь поднимает
`junq_proxy_cover` (frame_size=JUNQ_PROXY_FRAME_MAX, interval=100 мс) поверх
реального circuit с node bridge/BS origin, тикает 3 COVER-кадра и проверяет
service stats exit-узла: `proxy_cover_drops += 3`, `cover_drops >= 3`,
`proxy_frames_rx > 0` при неизменной обработке DATA/origin'ов; ASan/UBSan
чистый. Cover/real overhead и bandwidth видны в `junq-node` stats
(`mesh real/cover`, `proxy_cover`, `proxy_frames_rx`) — в live-прогонах
cover-клетки доминируют (например 400+ cover против ~10 real на 30 с), что
задаёт бюджет полосы.
Route-delay-budget: в `junq_service_config` добавлен
`forward_delay_budget_ms`; при ненулевом значении задержка хопа выводится из
оставшегося TTL геометрически (`budget >> (ttl-1)`, для reverse/control
`budget/4`), гарантируя сумму по маршруту <= бюджета для любого числа хопов
(3 хопа: 1/4+1/2, 5 хопов: 1/16+1/8+1/4+1/2). В `junq-node` —
`--forward-delay-budget-ms`; `test_m6_delay_budget` (534 проверки) проверяет
детерминированные 3000 мс на 3-хоповом маршруте при бюджете 4000 мс и
`delayed`/`delay_drops` stats. Полный `ctest` локально/VPS/Orange Pi:
**46/46 passed**, ASan/UBSan чистый. База M0–M6 в целом готова; остаётся
интеграция потокового `proxy_stream` в основной цикл CLI/сервиса (сам API
реализован и покрыт тестами `test_proxy_stream`/`test_proxy_transport`).
Следующий этап — UI и автоматизация (`docs/26-ui-automation-plan.md`).

Задачи:
1. Сборка/тесты локально, Orange Pi (riscv64), VPS (OpenSSL 3.5.10).
2. Live-сценарии: 3 ноды-федерации, seed-цепочка/история, onion proxy
   3–5 хопов, cross-federation `put` в `BS-local`, чтение `BS-global` с
   любой реплики, sync, first-contact.
3. Замер задержек onion 3–5 хопов и выбор дефолта (per-hop vs бюджет на
   маршрут), cover-трафик, бюджеты полосы.
4. ASan/UBSan, fuzz парсеров (seed chain/checkpoint, BS record/table, proxy
   frames), метрики/логи.
5. Дальнейшее масштабирование: compact index/on-demand или DHT для
   директории, circuit pooling и т.п.

Критерий готовности: проходят unit + live-тесты; документация обновлена;
известные ограничения перечислены.

## 3. Порядок и ближайший шаг

Порядок: **M1 → M2 → M3 → M4 → M5 → M6** (M2 и M3 частично независимы:
BS core можно разрабатывать параллельно с proxy framing, но интеграция —
после M2).

Первый рабочий шаг после этого плана: **M1** — выравнивание эпох
`junq_beacon` по Unix time и добавление seed-цепочки/истории с unit-тестами.
После M1 — M2 (proxy framing) и параллельно подготовка формата записи BS
для M3.
