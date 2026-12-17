# 19 — Blind storage core: спецификация v0 (M3)

Статус: ядро M3 реализовано (`include/junq/storage.h`, `src/storage/storage.c`,
`tests/test_storage.c`, 126 проверок; полный ctest 31/31). Сетевая проводка
`BS-local`/`BS-global` поверх proxy — этап M4/M5.

## 1. Параметры поколения (`junq_storage_params`)

| Поле | Назначение |
|---|---|
| `version` | версия/поколение параметров и адресации столбцов (>=1) |
| `column_count` (`C`) | число столбцов, 1..65535 |
| `rows_per_column` (`S_fed`) | ёмкость строк реплики, 1..1024 |
| `record_size` | фиксированный размер записи, 2048..16384, default 16384 |
| `epoch_ms` | 15000 (делит 3600000; 240 эпох в часе) |
| `pow_params_id` | профиль Argon2id для storage-PoW |
| `min_pow_difficulty` / `max_pow_difficulty` | порог приёма и насыщение ценности (leading zero bits, <=32) |
| `max_age_ms` | TTL записи от `created_at_ms` (default ~60 дней) |
| `future_skew_ms` | допустимое будущее `created_at_ms` (default 5 мин) |
| `value_decay_ms` | масштаб старения для ценности (default 30 дней) |
| `value_scale` | целочисленный масштаб priority |

Таблица хранит до 8 поколений одновременно. `put()` пишет в последнее
(самое новое) поколение; `get_column()` принимает `generation_version`
(`0` = latest), поэтому старые столбцы при смене `C` остаются читаемыми до
истечения TTL.

## 2. Выбор столбца

```
column = SHA256(domain || seed_hour[32] || column_count_be32 || value)[0..3] % C
```

- основной режим: `domain = "junq-storage-col-salt-v1"`,
  `value = salt` (1..64 байта);
- fallback первого контакта без salt: `domain = "junq-storage-col-pk-v1"`,
  `value = recipient hybrid KEM public key` (X25519+ML-KEM-768).

`seed_hour` — seed эпохи на границе часа (эпоха = часы*240 при 15000 мс),
берётся из подписанной истории сидов (см. `docs/24-seed-chain.md`).

## 3. Запись (`record_size` фиксирован)

Заголовок 72 байта (big-endian):

| Смещение | Поле |
|---:|---|
| 0..3 | magic `JBS1` |
| 4 | version = 1 |
| 5 | `pow_params_id` |
| 6 | `pow_difficulty_bits` |
| 7 | flags (`UNSALTED=0x01`, пока не используется при шифровании) |
| 8..15 | `pow_seed_epoch` (эпоха часа, выведенная из `created_at_ms`) |
| 16..23 | `created_at_ms` |
| 24..39 | `pow_nonce` (16 байт) |
| 40..71 | `pow_ticket` (32 байта) |
| 72..72+1120 | гибридный KEM ciphertext (X25519+ML-KEM-768, 1120 байт) |
| далее | AEAD ciphertext+tag (ChaCha20-Poly1305) фиксированной длины |

- Открытый текст: `payload_len u16 || payload || zero padding` до
  `record_size - 72 - 1120 - 16`.
- KEM: `junq_hybrid_kem_encaps(recipient_kem_pk)`; ключ и nonce выводятся
  из `shared` и `kem_ct` (HKDF domain `junq-storage-record-v1`, nonce domain
  `junq-storage-nonce-v1`).
- AAD = первые 24 байта заголовка (до `pow_nonce`/`pow_ticket`), поэтому
  PoW-поля можно заполнять после шифрования.
- `junq_storage_record_open(recipient, ...)` декапсулирует и расшифровывает,
  возвращает payload и метаданные.

## 4. Storage-PoW

- Пространство: `JUNQ_POW_SCOPE_STORAGE = 3u` в Argon2id anti-Sybil PoW.
- `subject = SHA256(record)` с обнулёнными полями `pow_nonce` и
  `pow_ticket` (весь остальной заголовок + KEM ct + AEAD ct).
- `nonce` случаен на старте, `ticket = Argon2id(...)` с
  `pow_difficulty_bits` ведущими нулевыми битами.
- `seal()` привязывает `pow_seed_epoch` к часу `created_at_ms`
  (`floor(hour_ms/3600000)*240`), минтит PoW с переданным `seed_hour`.
- `put()` проверяет:
  - формат/размер/профиль PoW; `difficulty >= min_pow_difficulty`;
  - `pow_seed_epoch` совпадает с часом `created_at_ms`;
  - `created_at` не в будущем дальше `future_skew_ms` и не старше
    `max_age_ms` (`JUNQ_ERR_TTL`);
  - PoW пересчётом с `seed_hour` (`JUNQ_ERR_POW` при ошибке).
- В сервисе `BS-local`/`BS-global` `seed_hour` берётся из истории сидов по
  `pow_seed_epoch`; тест ядра проверяет как успешную проверку, так и отказ
  при чужом seed/подмене nonce/ciphertext.
- Для свежего узла исторические seed'ы (включая hour-start эпоху) можно
  загрузить через `junq_beacon_import_history` / `junq-node --seed-history`;
  `--bs-dir` автоматически сохраняет и восстанавливает `seed-history.jhr`.

## 5. Ценность и вытеснение

```
d        = min(difficulty_bits, max_pow_difficulty)
weight   = (d == 0) ? 1 : (1 << d) * d
age_ms   = max(0, now_ms - created_at_ms)
priority = (weight * value_scale) / (1 + age_ms / value_decay_ms)
```

- больше `priority` — ценнее; при равенстве лучше запись с
  лексикографически меньшим SHA-256 хешем всей записи;
- при заполнении столбца новая запись либо заменяет худшую (по
  priority/hash), либо отклоняется `JUNQ_ERR_LIMIT`;
- `priority` пересчитывается при вставке для уже лежащих записей, поэтому
  старение влияет на вытеснение;
- дубликат по хешу записи — no-op (`duplicates++`);
- `junq_storage_cleanup(now_ms)` удаляет записи старше `max_age_ms` во всех
  поколениях.

Ориентиры хранения (1.5 с → ~сутки, 20 с → ~1–2 месяца) калибруются
выбором `min_pow_difficulty`/`max_pow_difficulty` и параметров
`pow_params_id`/`value_decay_ms`. В v1 калибровки принято:
- production профиль `JUNQ_POW_PARAMS_V0`: один Argon2id-хеш ~1.5 с;
  `difficulty_bits=0` — ~1.5 с, `difficulty_bits=4` — ~24 с (класс 20 с);
- вес ценности `diff=0 → 1`, `diff=4 → (1<<4)*4 = 64`, то есть при
  одинаковом возрасте запись класса 20 с в 64 раза ценнее минимальной;
- дефолты `junq_storage_params`: `min_pow_difficulty=0`,
  `max_pow_difficulty=4`, `value_decay_ms=30 дней`;
- дефолты `junq_bs_adaptive_config`: `min_pow_floor=0`, `min_pow_ceil=4`,
  `max_pow_difficulty=4`.

`tests/test_bs_calibration.c` (31 проверка) фиксирует mapping V0 1.5с/24с,
веса 1→64, насыщение difficulty выше max, половинное падение priority за
`value_decay_ms`, clamp future timestamp и дефолты adaptive/storage.

## 6. Таблица и API

- `junq_storage_new(params)` / `free`;
- `junq_storage_add_generation(params)` — новое поколение с другим `C`/
  `S`/параметрами; версии уникальны;
- `put(column, record, record_len, seed_hour, now_ms)`;
- `get_column(generation_version, column, out, cap, &count, &record_size)` —
  копирует все записи столбца; при нехватке буфера `JUNQ_ERR_LIMIT`;
- `junq_storage_column_count`;
- `junq_storage_cleanup`;
- `junq_storage_stats_get` — `puts`, `put_rejected_pow`,
  `put_rejected_policy`, `put_rejected_full`, `duplicates`, `evicted`,
  `expired`, `live_records`.

## 7. BS как c2f-сервис поверх proxy (M4 core)

`include/junq/blind.h`, `src/storage/blind.c`:

- прикладные сообщения `JBS1` (заголовок 32 байта) едут в proxy `DATA`-кадрах
  и нарезаются на части до `JUNQ_BLIND_MAX_CHUNK = 4096 - 32 = 4064` байт:
  `op` (`PUT=1`, `GET_COLUMN=2`, `PUT_ACK=3`, `COLUMN_DATA=4`, `ERROR=5`),
  `flags (MORE)`, `request_id`, `column`, `generation_version`, `total_len`,
  `chunk_index/chunk_count`, `result`;
- `PUT`: запись (до 16384) собирается из чанков в pending-слоте сервиса
  (до 4 одновременных), после полного набора сервис проверяет
  `pow_seed_epoch` записи -> берёт `seed_hour` из истории `junq_beacon`
  (`junq_beacon_seed_for_epoch`) -> `junq_storage_put`; отвечает `PUT_ACK`
  с `result` (статус);
- `GET_COLUMN`: сервис читает столбец `junq_storage_get_column`,
  склеивает записи и отправляет `COLUMN_DATA`-чанками с `MORE` на
  промежуточных; пустой столбец — один чанк с `total_len=0`;
- ошибки (неизвестное поколение/столбец, неверный запрос) — `ERROR` с
  `result`;
- `junq_blind_service_on_frame` совместим с `junq_proxy_origin_fn`; отправка
  ответов идёт через callback `junq_blind_send_fn` (в интеграции с
  `junq-node` — через reverse-путь circuit'а);
- `junq_blind_service` может обслуживать как `BS-local`, так и `BS-global`
  (разница — какой `junq_storage` и какая политика/синхронизация
  подставляются снаружи).

### 7.1. First-contact salt flow

- `junq_blind_first_contact_seal(...)` формирует две записи одновременно:
  1. служебную запись с payload `JFS1 || salt_len u16 || reserved || salt`
     в unsalted-столбец `KDF(seed_hour, recipient_kem_pk)`;
  2. запись с самим сообщением в столбец `KDF(seed_hour, salt)`;
  обе шифруются PQ KEM на получателя и минтиют storage-PoW;
- получатель открывает служебную запись, извлекает salt
  (`junq_blind_first_contact_decode`) и читает содержимое из salted-столбца.

`tests/test_blind_service.c` (96 проверок): PUT из 2 чанков (4096 =
4064+32), PUT_ACK/result, GET_COLUMN из 2 чанков с reassembly, пустой
столбец, ERROR для неизвестного поколения/столбца, отказ PUT с чужим
seed_epoch, first-contact seal/open обеих записей и их столбцы, edge cases.

Для сетевой проводки добавлен `junq_proxy_bridge`
(`include/junq/proxy_bridge.h`, `src/proxy/proxy_bridge.c`): связывает
`on_proxy_frame` сервиса (forward circuit), `junq_proxy_registry` и
`junq_blind_send_fn` через reverse-путь (`circuit_id` текущего запроса
сохраняется на время dispatch). `test_proxy_bridge` — 39 проверок.

`tests/test_blind_transport.c` (96 проверок) — полный loopback-путь через
реальный 3-хоповый onion circuit (A → R1 → R2 → R3):
- OPEN proxy-сессии к цели `BS-local` на R3;
- PUT записи 4096 байт двумя `JBS1`-чанками по circuit;
- `PUT_ACK` возвращается через reverse-путь R3 → R2 → R1 → A
  (`JCR1`-слои + `junq_circuit_reverse_open`), PoW проверяется по
  `seed_hour` из истории отдельного storage-beacon;
- `GET_COLUMN` и два `COLUMN_DATA`-чанка через reverse-путь, reassembly и
  сравнение с исходной записью; получатель открывает payload через
  `junq_storage_record_open`;
- `ERROR` (неизвестное поколение) также приходит через onion reverse-путь.

Полный `ctest`: **34/34 passed**.

## 7.2. Синхронизация `BS-global` (M5 core)

`include/junq/bs_sync.h`, `src/storage/bs_sync.c`:

- `junq_bs_sync_pull(local, remote, beacon, now_ms, &stats)` — in-process
  anti-entropy ядро: для каждого столбца перебирает записи remote, считает
  SHA-256, пропускает уже присутствующие (duplicates), для отсутствующих
  берёт `seed_hour` из локальной истории beacon по `pow_seed_epoch` и
  вставляет через `junq_storage_put` (PoW/TTL/priority/top-`S_fed`
  проверяются как при обычном put);
- реплики должны иметь одинаковые `version`, `column_count`, `record_size`;
  `rows_per_column` (`S_fed`) может различаться — маленькая реплика хранит
  top-`S` срез, большая — больше; при двустороннем pull реплики сходятся к
  детерминированным top-`S` срезам объединения;
- `junq_bs_sync_stats`: `columns`, `remote_records`, `missing`, `inserted`,
  `rejected`, `duplicates`;
- для перебора записей добавлен `junq_storage_record_get(...)`.

`tests/test_bs_sync.c` (55 проверок): локальная реплика `S=2` с записями
difficulty 5,6 и удалённая `S=4` с 1..4; pull local←remote — все низкие
отклонены; pull remote←local — 5,6 вытесняют 1,2 (итог 3,4,5,6); повторный
pull — duplicates без изменений; отказ при разных generation/column_count/
version; запись из отсутствующей в истории beacon эпохи отклоняется.

## 7.3. Адаптивные `bs_params`/`C` (M5 core)

`include/junq/bs_adaptive.h`, `src/storage/bs_adaptive.c`:

- `junq_bs_adaptive_config`: `min/max/initial_columns`,
  `target_clients_per_column`, `total_rows` (бюджет строк федерации),
  `record_size`, `epoch_ms`, `pow_params_id`, `min_pow_floor/ceil`,
  `max_pow_difficulty`, TTL/skew/value параметры,
  `target_min_lifetime_ms` (default 24 ч);
- `column_count = clamp(ceil(active_clients / target_clients_per_column),
  min_columns, max_columns)`;
- `rows_per_column = max(1, total_rows / column_count)` — при малом числе
  клиентов столбцов меньше, столбцы крупнее (анонимность/смешивание выше,
  трафик выборки больше); при росте клиентов `C` растёт, столбцы меньше,
  трафик клиента ниже;
- `min_pow_difficulty`: при превышении часового inflow бюджета
  `total_rows * 3600000 / target_min_lifetime_ms` поднимается на
  `ceil(log2(inflow/budget))` бит (каждый бит удваивает работу), с
  ограничением `[min_pow_floor, min_pow_ceil]`; при снижении inflow
  возвращается к floor;
- любое изменение `C`/`min_pow` инкрементирует `params.version` — новая
  генерация для `junq_storage_add_generation`, старые столбцы остаются
  читаемыми.

`tests/test_bs_adaptive.c` (78 проверок): validate/default, рост/снижение `C`,
clamp, `rows_per_column`, стабильность без изменений версии, баланс PoW
(floor → +3 бита при inflow 16 → ceil 8 → обратно floor), интеграция с
`junq_storage` поколениями 1/2 и чтением старых/новых столбцов.

## 7.4. Disk/transfer serialization v0 (`JQST`, M5)

`junq_storage_export(storage, out, cap, &out_len)` и
`junq_storage_import(data, len)`:

- заголовок `JQST` + format version (1) + generation_count;
- для каждого поколения: 56 байт `junq_storage_params` + `record_count` +
  записи (`column u32` + `record[record_size]`), порядок детерминирован
  (поколения, столбцы, слоты);
- импорт валидирует формат/параметры/заголовки записей и восстанавливает все
  поколения; при ошибке возвращает NULL;
- слой хранения/файла (atomic write, fsync, path) добавляется в tools/интеграции
  поверх этого буфера; `test_storage_persist` (52 проверки) проверяет
  roundtrip 2 поколений, открытие payload после импорта, побайтовую
  детерминированность повторного экспорта, cleanup после импорта и отказ на
  битом/усечённом/чужом формате.

## 7.5. Сетевой digest/lease-протокол синхронизации (M5)

`include/junq/bs_sync_net.h`, `src/storage/bs_sync_net.c`:

- сообщение `JSY1` (32-байтный заголовок): `op`, `flags (MORE)`,
  `request_id`, `generation_version`, `column`, `total_len`,
  `chunk_index/chunk_count`, `result`;
- ops: `DIGEST_REQ(1)`, `DIGEST_RESP(2)`, `RECORD_REQ(3)`,
  `RECORD_DATA(4)`, `ERROR(5)`;
- `junq_bs_sync_responder` (stateless per message, привязан к
  `const junq_storage *`):
  - на `DIGEST_REQ` отдаёт SHA-256 хеши записей столбца чанками до 4064
    байт (`DIGEST_RESP`, `MORE` на промежуточных);
  - на `RECORD_REQ` (один кадр, до `lease_hashes` хешей, default 32)
    отдаёт найденные записи как поток байт чанками `RECORD_DATA`;
  - ошибки (неизвестное поколение/столбец, лишний payload, превышение
    lease) — `ERROR` с `result`;
- `junq_bs_sync_client` — state machine:
  `start_column(gen, column)` → `DIGEST_REQ` → `WAIT_DIGEST` (сборка
  чанков по `chunk_index` в буфер `total_len`, устойчиво к переупорядочиванию;
  выбор отсутствующих хешей в пределах lease) → `RECORD_REQ` →
  `WAIT_RECORDS` (сборка чанков по `chunk_index`, разбиение по
  `record_size`, `seed_hour` из локального beacon, `junq_storage_put`) →
  `DONE`/`FAILED`; лимит реассеблинга 4 MiB, до 256 чанков;
- статистика клиента — та же `junq_bs_sync_stats` (`remote_records`,
  `missing`, `inserted`, `rejected`, `duplicates`).

## 7.4a. Proxy-origin адаптер `JSY1` (`bs_sync_proxy`)

`include/junq/bs_sync_proxy.h`, `src/storage/bs_sync_proxy.c`:

- `junq_bs_sync_proxy_new({storage, send, ctx, lease_hashes})` создаёт
  `junq_bs_sync_responder` и принимает proxy origin-вызовы;
- `junq_bs_sync_proxy_on_frame` проверяет DATA-кадр (`COVER` — no-op),
  передаёт payload как одно `JSY1`-сообщение responder'у;
- callback responder'а упаковывает ответ в padded proxy DATA-кадр с
  `stream_id` текущей сессии (флаг `MORE` пробрасывается из `JSY1`) и
  отправляет через `send` (обычно `junq_proxy_bridge_send_reply`);
- в `junq-node` адаптер привязан к `BS-global` storage и зарегистрирован
  origin'ом на target `CUSTOM` (federation_id=target_id=id узла).
- `tests/test_m6_cross_federation.c` (144 проверки) прогоняет `PUT` в
  `BS-local`/`BS-global`, `JSY1` pull через onion proxy между репликами
  A→B и A→C, чтение `BS-global` из B/C и first-contact (`JFS1`+salt).

## 7.4b. Node-initiated sync worker (`bs_sync_worker`)

`include/junq/bs_sync_worker.h`, `src/storage/bs_sync_worker.c`:

- `junq_bs_sync_worker_new({identity, transport, beacon, storage, peers,
  interval_ms, column_count})` создаёт внутренний `junq_client` с
  `hop_count=1` и список peer-состояний;
- `junq_bs_sync_worker_tick(worker, now)`:
  - генерирует `circuit_id`, отправляет peer'у подписанный `JCA2`
    admission-токен по control-каналу транспорта и открывает circuit с этим
    id через `junq_circuit_open_with_id` (route 1 hop по
    `node_id`/`kem_pk`), ждёт `CIRCUIT_READY` через
    `on_envelope`/`on_circuit_ready`, шлёт proxy OPEN на `CUSTOM` target
    (`federation_id=target_id=peer id`);
  - запускает `junq_bs_sync_client_start_column` по столбцам
    `0..column_count-1`, ответы `JSY1` из reverse-пути складывает в
    ограниченную очередь и подаёт в sync-клиент из `tick()`;
  - после DONE переходит к следующему столбцу, после всех столбцов закрывает
    circuit и планирует следующий проход через `interval_ms`; если ответ не
    пришёл за `JUNQ_BS_SYNC_WORKER_RESPONSE_TIMEOUT_MS` (12 с), сбрасывает
    сессию и переоткрывает circuit/повторяет проход;
  - считает `ticks`, `circuits_opened`, `columns_done`,
    `records_inserted`, `failures`;
- `junq_bs_sync_worker_on_reverse_circuit` разворачивает `JCR1` ключами
  circuit'а и декодирует proxy DATA-кадр.
- В `junq-node`: `--sync-peer NODE_HEX:PUB_FILE`, `--sync-interval-ms N`,
  stats `sync_cols`/`sync_ins`.
- `tests/test_m6_sync_worker.c` (59 проверок): 2 федерации с общей
  seed-историей, запись в `BS-global` A, автоматический pull воркером B
  через onion proxy/JSY1, расшифровка и статистика воркера.

`tests/test_bs_sync_net.c` (68 проверок): обмен через in-memory очереди
сообщений: local(S=2, 5/6) ← remote(S=4, 1..4) — все низкие отклонены;
обратный pull remote ← local вытесняет 1,2 (итог 3,4,5,6); lease=1 тянет
не более одной записи за вызов; `ERROR` для неизвестного поколения/
столбца; ошибки codec/конфигов/аргументов.

## 7.6. Файловый слой `JQST` (M5)

`include/junq/storage_file.h`, `src/storage/storage_file.c`:

- `junq_storage_save_file(storage, path)`:
  - экспортирует `JQST` (`junq_storage_export_size/export`), пишет во
    временный sibling `path.tmp`, делает `fflush` + `fsync`/`_commit`;
  - атомарно заменяет `path` (`rename` на POSIX,
    `MoveFileExA(REPLACE_EXISTING|WRITE_THROUGH)` на Windows);
  - при ошибке удаляет `.tmp`; лимит файла `JUNQ_STORAGE_FILE_MAX_SIZE`
    (256 MiB);
- `junq_storage_load_file(path)` — читает файл, вызывает
  `junq_storage_import`, возвращает NULL при IO/формате/размере.
- `junq_storage_export_size(storage, &size)` теперь публичный helper;
- GC: `junq_storage_cleanup` + `save_file` (компактная перезапись).

`tests/test_storage_file.c` (42 проверки): save/load записи и открытие
payload, атомарная замена файла второй записью, `export_size`, отсутствующий/
битый/пустой путь, отсутствие `.tmp` после ошибок/успеха.

## 7.7. Публикация `bs_params` по сети (M5)

`include/junq/bs_params_net.h`, `src/storage/bs_params_net.c`:

- wire-формат `JBP1` (60 байт): magic + все поля `junq_storage_params`;
  `encode/decode` валидируют параметры/резервные байты;
- `junq_bs_params_replica` хранит текущую версию параметров для реплики:
  - `publish(replica, params, now)`: если версия новее — добавляет
    поколение в локальный `junq_storage` (`add_generation`), обновляет
    текущую версию и рассылает `JBP1` через send callback; равная версия с
    теми же параметрами — повторная рассылка; старая/конфликтующая версия —
    `JUNQ_ERR_STATE`;
  - `on_message`: новая валидная версия применяется через
    `add_generation` и становится текущей; старая/равная — stale-no-op;
    битые/невалидные параметры отклоняются;
  - статистика: `published`, `received`, `applied`, `stale`, `rejected`.

`tests/test_bs_params_net.c` (61 проверка): encode/decode/equality, публикация
v2 → применение на второй реплике с сохранением generation 1 и добавлением
generation 2, duplicate/stale/conflicting версии, публикация v3, отказ
невалидных параметров/битых сообщений.

Полный `ctest`: **40/40 passed**.
Калибровочная симуляция сроков жизни — следующий шаг M5; затем M6
(интеграция node/client/CLI и live-тесты).

## 8. Тесты (`tests/test_storage.c`, 126 проверок)

- default/validate параметров; KDF столбцов salt/pk детерминирован и
  валидирует аргументы; `hour_seed_epoch` на границе часа;
- seal/inspect/open: фиксированный размер, payload roundtrip, неверный
  получатель, малый буфер, усечение; tamper ciphertext ломает AEAD и PoW;
  tamper `pow_nonce` не ломает AEAD, но ломает PoW; чужой `seed_hour`;
- priority: рост с difficulty, падение с возрастом, zero age clamp;
- таблица: put/get/duplicate/неверный seed/TTL/future, capacity 2 и
  вытеснение по ценности, tie-break по хешу, смена поколения `C` (8→16) с
  чтением старого и нового, cleanup TTL, статистика.
