# 25 — Универсальный onion proxy (M2, ядро)

Статус: M2 core завершён — framing/target/origin-реестр, cover/junk-кадры,
loopback через 3-хоповый circuit, потоковый C API, seed-history c2f-сервис,
планировщик COVER-кадров и обратный proxy-путь exit→client реализованы и
покрыты тестами. Осталось: проводка origin'ов/stream API/cover в
`junq-client`/`junq-node` и CLI-команды (интеграционный этап).

## 1. Назначение

Proxy-слой — универсальный транспорт непрозрачных байт поверх onion/circuit:
один и тот же механизм для c2c и c2f. Прикладные протоколы (blind storage,
выдача истории сидов, messenger, команды ротации/миграции) передаются как
payload внутри `DATA`-кадров; proxy не знает их команд.

## 2. Формат кадра (`junq_proxy_frame`)

Заголовок 36 байт (big-endian):

| Смещение | Поле |
|---:|---|
| 0..3 | magic `JPX1` |
| 4 | version = 1 |
| 5 | type: OPEN=1, DATA=2, ACK=3, WINDOW=4, CLOSE=5, RESET=6, COVER=7 |
| 6 | flags (`ACK`, `MORE`, `CLOSE`) |
| 7 | reserved0 = 0 |
| 8..11 | stream_id u32 |
| 12..19 | seq u64 |
| 20..27 | ack u64 |
| 28..31 | window u32 |
| 32..33 | payload_len u16 (<= 4096) |
| 34..35 | reserved1 = 0 |
| 36.. | payload |

- `junq_proxy_frame_encode/decode` — переменный кадр; декодер принимает
  трейлинг-padding и возвращает потреблённую длину.
- `junq_proxy_frame_encode_padded` — фиксированный размер `total_size`:
  заголовок + payload + случайный padding (до `JUNQ_PROXY_FRAME_MAX = 4132`).
  Скрывает длину payload на proxy-уровне; onion/circuit-ячейки дополнительно
  фиксированного размера.
- `JUNQ_PROXY_FRAME_COVER` — **мусорный/cover-кадр**:
  `junq_proxy_cover_encode(out, total_size)` создаёт валидный кадр
  фиксированного размера со случайными stream/seq/ack/window/payload и
  типом COVER. На уровне framing он неотличим от padded DATA; origin/реестр
  его молча отбрасывают, прикладной обработчик не вызывается.

Cover/junk для маскировки пути использует три уровня:
1. `JUNQ_CELL_COVER` / `JUNQ_ENVELOPE_COVER` в onion-слоях — уже есть;
2. `junq_cover`/`junq_client_send_cover` и mesh cover-трафик — уже есть;
3. proxy `COVER`-кадры (этот модуль) — будут отправляться в тех же потоках/
   circuit'ах по расписанию вместе с реальными кадрами, чтобы наблюдатель не
   видел разрывы/всплески активности и не мог отделить реальный поток от
   шума.

## 3. Адресация цели (`junq_proxy_target`)

`OPEN` несёт payload — закодированную цель:

```
[type u8][reserved u8][capability_len u16]
[federation_id 32][target_id 32][capability<=64]
```

Типы: `CLIENT=1`, `BS_LOCAL=2`, `BS_GLOBAL=3`, `FEDERATION_SERVICE=4`,
`DIRECTORY=5`, `CUSTOM=255`; новые типы добавляются без изменения
транспорта. `junq_proxy_open_session(frame, &session)` проверяет `OPEN` и
декодирует цель (stream_id + target).

## 4. Реестр origin-сервисов

`junq_proxy_registry` (до 16 origin'ов) хранит `(target, handler, ctx)`:

- `junq_proxy_registry_add/remove`;
- `junq_proxy_registry_dispatch(registry, session, frame, now_ms)`:
  - `COVER` → `JUNQ_OK` без вызова handler (мусор отброшен);
  - иначе ищет точное совпадение `type/federation_id/target_id` и вызывает
    `handler(ctx, session, frame, now_ms)`;
  - неизвестная цель → `JUNQ_ERR_NOT_FOUND`.

На exit-ноде этот реестр будет обслуживать origin'ы `bs_local`, `bs_global`,
`federation_service`/seed-history, `directory` и доставку подключённому
клиенту (`client`).

## 5. Тесты

`tests/test_proxy.c` (80 проверок) добавлен в `ctest`:
- target encode/decode, ошибки типа/длины/capability;
- OPEN frame + `junq_proxy_open_session`;
- DATA frame c seq/ack/window/payload, padded frame 512 байт;
- отказ при малой/большой длине, битом magic/version/type/reserved,
  усечении;
- `junq_proxy_cover_encode`: валидный COVER-кадр фиксированного размера;
- реестр origin: dispatch, COVER не вызывает handler, неизвестная цель,
  лимит 16 origin, remove.

Результат: `test_proxy` — 80 checks, 0 failures.

`tests/test_proxy_transport.c` (69 проверок) — loopback-интеграция:
- `junq_circuit_send_proxy()` передаёт proxy-кадр через 3-хоповый circuit
  (R1 → R2 → R3) без per-cell KEM/PoW;
- `junq_service_config.on_proxy_frame` вызывается на exit-ноде (R3) для
  не-COVER кадров; OPEN создаёт сессию через `junq_proxy_open_session`,
  DATA доставляется в origin через `junq_proxy_registry_dispatch`;
- COVER/junk proxy-кадр проходит тот же circuit, но exit-сервис его
  отбрасывает: handler не вызывается, растут `proxy_cover_drops` /
  `cover_drops`;
- битый proxy-payload отклоняется до входа в circuit.

Полный `ctest`: **30/30 passed**.

## 6. Seed-history c2f-сервис

`include/junq/seed_history.h`, `src/beacon/seed_history.c`:

- запрос `JHS1` (16 байт): `flags`, `from_epoch`; `from_epoch=0` — полная
  история, `>0` — дельта `epoch > from_epoch`;
- ответ `JHR1`: `entry_count`, `checkpoint_len`, записи
  `(epoch, seed, prev_hash, hash)` и один подписанный чекпоинт;
- сервер (`junq_seed_history_on_frame`, совместим с `junq_proxy_origin_fn`)
  берёт историю из `junq_beacon`, подписывает чекпоинт головы своей
  identity, кодирует ответ и режет его на padded `DATA`-кадры
  `JUNQ_PROXY_MAX_PAYLOAD` с флагом `MORE` на промежуточных;
- кадры отдаются через callback `junq_seed_history_send_fn` (в тесте
  собираются/проверяются; подключение обратного proxy-пути к живому
  circuit — следующий шаг);
- клиент проверяет весь срез одной подписью чекпоинта через
  `junq_seedchain_verify_history` от anchor (genesis или известного хеша).

`tests/test_seed_history.c` (85 проверок): полная история из 5 эпох
(2+ фрейма), проверка цепочки/чекпоинта, wire-roundtrip чекпоинта, дельта
2 эпох, пустая дельта, битые запросы, пустая история, COVER-no-op.

## 7. Планировщик COVER-кадров

`junq_proxy_cover` (`proxy.h`/`proxy.c`):

- `junq_proxy_cover_init(config)` с callback отправки, `frame_size`,
  `interval_ms`, `jitter_ms`;
- `junq_proxy_cover_tick(cover, now_ms)` генерирует COVER-кадр
  фиксированного размера и отправляет через callback; следующий тик —
  `now + interval + random(0..jitter)`;
- `junq_proxy_cover_sent()` — счётчик;
- тест в `test_proxy.c` проверяет расписание, размер, тип COVER и
  валидацию конфига. Callback может быть обёрткой над
  `junq_circuit_send_proxy()`; exit-сервис отбрасывает такие кадры.

## 8. Локальный потоковый C API

`include/junq/proxy_stream.h`, `src/proxy/proxy_stream.c`:

- `junq_proxy_streams_new(config)` — callback отправки, размер окна
  неподтверждённых кадров (по умолчанию 4, максимум 8), `retry_ms`;
- `connect(stream_id, target)` — отправляет padded OPEN-кадр;
- `send(stream_id, data, len)` — фрагментирует на DATA-кадры
  `<= JUNQ_PROXY_MAX_PAYLOAD`, назначает `seq`, ставит в окно; при
  переполнении окна возвращает `JUNQ_ERR_AGAIN`;
- `recv(stream_id, out, cap, &len)` — выдаёт reassembled байты из
  RX-буфера (8192 байт), `JUNQ_ERR_AGAIN` если пусто;
- `on_frame()` — обрабатывает DATA (in-order reassembly, дубликаты
  ACK'аются, out-of-order отбрасывается), AUTO-ACK с `ack = next expected
  seq` и окном, входящие ACK (кумулятивное подтверждение), WINDOW, CLOSE,
  RESET, COVER;
- `close/reset` — отправляют CLOSE/RESET, очищают pending/RX;
- `tick(now_ms)` — переотправляет неподтверждённые DATA-кадры по таймауту.

`tests/test_proxy_stream.c` (82 проверки): connect/open target, фрагментация
5000 байт на 2 кадра, окно/`AGAIN`, retry по таймауту, кумулятивный ACK,
reassembly, дубликаты, out-of-order, частичный `recv`, close/reset,
неизвестные stream id, ошибки аргументов.

`test_proxy_transport.c` (94 проверки) дополнительно прогоняет потоковый API
через реальный 3-хоповый circuit: OPEN + DATA + CLOSE доходят до exit-origin
через `junq_circuit_send_proxy` (callback-обёртку), а обратный ответ
exit → client проходит через `JCR1`-обёртки и `junq_circuit_reverse_open`.

## 9. Обратный proxy-путь exit → client

Реализован без изменения прямых circuit-ключей:

- при circuit setup каждый hop вместе с `data_key` выводит
  `reverse_key = HKDF(shared, "junq-circuit-reverse-v1")` и запоминает
  `prev_hop` (источник setup);
- `junq_service_circuit_send_reverse(service, circuit_id, frame, len, now)`
  на final-exit оборачивает opaque payload (proxy frame) своей reverse-ключом
  и отправляет по `prev_hop`;
- промежуточные relay при получении пакета `JCR1` проверяют, что он пришёл
  со стороны `next_hop`, оборачивают пакет своим reverse-ключом и передают
  дальше по `prev_hop`; entry отправляет пакет клиентскому узлу;
- клиентский сервис отдаёт сырой пакет в `on_reverse_circuit`; клиент
  разворачивает слои
  `junq_circuit_reverse_open(circuit, packet, len, ...)` в порядке
  маршрута 0..n-1 и получает исходный proxy frame (например, DATA-кадр);
- тест `test_proxy_transport` (94 проверки) проверяет полный путь:
  exit R3 отправляет DATA-ответ, R2/R1 переупаковывают, клиент
  расшифровывает и `junq_proxy_stream_recv` получает `proxy-reply`;
  `send_reverse` на не-final relay возвращает `JUNQ_ERR_ROLE`.

## 10. Origin bridge (forward callback ↔ registry ↔ reverse path)

`include/junq/proxy_bridge.h`, `src/proxy/proxy_bridge.c`:

- `junq_proxy_bridge_new({send, ctx})` — send callback получает
  `(circuit_id, proxy_frame_bytes, len, now)`;
- bridge хранит до 64 независимых сессий, ключ `(circuit_id, stream_id)`
  (LRU-вытеснение при переполнении), поэтому параллельные sync-воркеры,
  blind/seed-history запросы и несколько клиентов не перетирают сессию
  друг друга;
- `junq_proxy_bridge_on_proxy_frame(ctx=bridge, prev_hop, circuit_id,
  frame_bytes, len, now)` подходит для `junq_service_config.on_proxy_frame`:
  - декодирует padded proxy-кадр;
  - COVER игнорирует;
  - OPEN создаёт/запоминает текущую сессию (`stream_id` + target), origin'ам
    не диспатчится;
  - DATA/CLOSE/RESET с совпадающим `stream_id` диспатчится в
    `junq_proxy_registry`, при этом запоминается `circuit_id` текущего
    запроса;
- `junq_proxy_bridge_send_reply(ctx=bridge, session, frame, len, now)` —
  send callback для origin'ов (`junq_blind_service`, seed-history):
  отправляет ответ через reverse send callback с `circuit_id` текущего
  запроса;
- `junq_proxy_bridge_registry(bridge)` — доступ к реестру origin'ов.

`tests/test_proxy_bridge.c` (39 проверок): OPEN→session, DATA→origin,
reply через `send_reply` с текущим `circuit_id`, COVER-no-op, DATA до OPEN,
неверный stream id, NULL circuit_id, битый кадр, вызовы вне dispatch.

`tests/test_blind_transport.c` (96 проверок) прогоняет связку
bridge + `junq_blind_service` + `junq_proxy_bridge_send_reply` через реальный
3-хоповый circuit и reverse-путь: PUT/GET/ERROR и reassembly записи.
Полный `ctest`: **34/34 passed**.

## 11. Интеграция в node/client (M6)

- `junq-node`: bridge + origin'ы `BS_LOCAL`, `BS_GLOBAL`,
  `FEDERATION_SERVICE` (seed-history); `on_proxy_frame` → bridge,
  bridge send → `junq_service_circuit_send_reverse`; `--bs-dir DIR`
  сохраняет `bs-local.jqst`/`bs-global.jqst` через atomic file layer;
  `--beacon-threshold N` для локальной федерации с одним участником.
- `junq-client`: `--history`, `--bs-put`, `--bs-get` (`--bs local|global`,
  `--salt`/`--column`, `--bs-columns`, `--bs-hours 1..6` для чтения текущего
  и до 5 предыдущих hour-start столбцов, `--pow-bits 0..4`, `--instant`,
  `--to`, `--message`, `--trusted-entry`
  для `verify_history`, `--from-epoch`, `--wait-ms`, `--cover-ms`) поверх onion
  proxy к последнему hop'у маршрута (target_id/federation_id = id узла).
  В proxy-режиме клиента работает планировщик `junq_proxy_cover`:
  COVER-кадры фиксированного размера периодически отправляются через тот же
  circuit (`--cover-ms`, default 5000, 0 = выкл.), сервер сбрасывает их в
  `service->stats.proxy_cover_drops` (выводится в `junq-node` stats).
- Сквозной тест `test_m6_integration` (103 проверки): 2-хоповый circuit
  C→R→N, получение полной истории через `FEDERATION_SERVICE` и проверка
  checkpoint, `PUT` в `BS-local`, `PUT`/`GET_COLUMN` в `BS-global`,
  расшифровка записи; полный `ctest` **42/42 passed**.
- Live в WSL jnet: `--history` с `--trusted-entry` → `verified=1` после
  финализации эпохи; `--bs-get --column 0` → пустой столбец по proxy;
  `--cover-ms 100` → `cover_sent=19` и `proxy_cover=19` в stats узла.
- Fuzz/sanitizers: цели `fuzz_seedchain`, `fuzz_proxy`, `fuzz_storage`
  (standalone smoke под ASan/UBSan чистый); полный `ctest` в ASan/UBSan
  сборке 42/42.
- Multi-hop reassembly: клиент собирает seed-history ответ по `seq`
  proxy-кадра (2..last) и `COLUMN_DATA` по `chunk_index`, устойчиво к
  переупорядочиванию из-за независимых per-hop задержек.
- Live 3 хопа laptop → Orange Pi (riscv64) → VPS (x86_64, OpenSSL):
  `--history --trusted-entry` → `verified=1`, полный цикл 25.6 с;
  `ctest` 42/42 на обеих удалённых сборках.
- Cross-federation core: sync `JSY1` сервис `bs_sync_proxy` зарегистрирован
  в `junq-node` как origin на target `CUSTOM` (federation_id=target_id=id
  узла); `test_m6_cross_federation` (144 проверки) проверяет 3 федерации с
  общей seed-цепочкой, `PUT` в `BS-local`/`BS-global`, sync по onion proxy
  A→B/A→C, чтение `BS-global` с реплик и first-contact. `ctest` 43/43 на
  локальном хосте, VPS и Orange Pi.
- Node-initiated sync: `bs_sync_worker` в `junq-node` (`--sync-peer`,
  `--sync-interval-ms`, stats `sync_cols`/`sync_ins`) открывает 1-хоповый
  circuit к peer, proxy-сессию на `CUSTOM` и тянет `JSY1` по всем столбцам;
  `test_m6_sync_worker` 59 проверок, `ctest` 44/44 локально/VPS/Orange Pi.
- Federation-peer admission для sync: воркер отправляет `JCA2`-токен
  (подписанный `circuit_id`) до setup и открывает circuit через
  `junq_circuit_open_with_id`; live WSL: два `junq-node` в jnet, B
  `--sync-peer A` → A `circuit_setups=1`, B `sync_cols=9` на пустой
  `BS-global`.
- Задержки: `junq-node --forward-delay-min-ms/--forward-delay-max-ms`
  (default 1000–3000 мс/хоп); `junq-client --open-wait-ms` (default 1200)
  ждёт доставки proxy OPEN перед DATA на многохоповом маршруте. Live 3 хопа
  laptop→OPi→VPS: 25.6 с на дефолте, 9.7 с на 300–900 мс/хоп.
- First-contact live: `junq-client --first-contact` / `--first-contact-get`
  через proxy PUT/GET_COLUMN (JFS1+salt в unsalted и контент в salted
  столбце); live WSL прогон с импортированным hour-start снапшотом прошёл.
- E2E cover-метрики: `test_m6_integration` (114 проверок) тикает
  `junq_proxy_cover` поверх реального circuit и проверяет stats exit-узла
  (`proxy_cover_drops`, `cover_drops`, `proxy_frames_rx`); в `junq-node`
  доступны `mesh real/cover`, `proxy_cover`, `proxy_frames_rx` для оценки
  overhead/бюджета полосы.
- Route-delay-budget: `junq_service_config.forward_delay_budget_ms`
  распределяет бюджет по TTL (`budget >> (ttl-1)`, reverse/control
  `budget/4`), сумма по маршруту <= бюджета; в `junq-node`
  `--forward-delay-budget-ms`; `test_m6_delay_budget` 534 проверки.
- Осталось: потоковый API `proxy_stream` в цикле клиента/сервиса рядом с
  DATA-кадрами (API и тесты уже есть, не подключён к CLI-циклу).
