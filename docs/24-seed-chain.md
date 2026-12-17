# 24 — Seed-цепочка, чекпоинты и история (M1)

Статус: ядро M1 реализовано и покрыто unit-тестами. Сетевая выдача истории
как c2f-сервиса поверх универсального proxy подключается на M2 (до этого
история доступна через API `junq_beacon_history_*`/`junq_seedchain_*`).

## 1. Эпохи

- `epoch_ms = 15000` (по умолчанию), 4 эпохи в минуте, 240 в часе.
- Эпоха вычисляется из Unix time:
  `epoch = floor(unix_ms / epoch_ms)`.
  Для 15000 границы попадают на 15/30/45/60 секунд каждой минуты.
- Нужна NTP-синхронизация хостов. `junq_beacon_epoch_at(now_ms, epoch_ms,
  &epoch)` — публичный helper.
- `seed_hour` по умолчанию — seed эпохи на границе часа; это историческое
  публичное значение берётся из истории/цепочки, а не из 30-секундного
  PoW-окна.

## 2. Запись цепочки (`junq_seedchain_entry`)

```c
typedef struct junq_seedchain_entry {
    uint64_t epoch;
    uint8_t seed[32];
    uint8_t prev_hash[32];
    uint8_t hash[32];
} junq_seedchain_entry;
```

Хеш записи:

```
hash = SHA256("junq-seedchain-entry-v1" ||
              prev_hash[32] ||
              epoch_be64 ||
              seed[32])
```

- Первая запись цепочки использует `prev_hash = 0^32`.
- Каждая следующая финализированная эпоха ссылается на `hash` предыдущей
  финализированной записи.
- Эпохи, не собравшие порог, отсутствуют в цепочке (никакого fallback);
  номера эпох в цепочке строго возрастают, разрывы допустимы.

## 3. Чекпоинт (`junq_seedchain_checkpoint`)

```c
typedef struct junq_seedchain_signer {
    junq_node_id node_id;
    uint8_t sign_pk[HYBRID_SIGN_PUBLIC_SIZE];
    uint8_t signature[HYBRID_SIGNATURE_SIZE];
} junq_seedchain_signer;

typedef struct junq_seedchain_checkpoint {
    uint32_t version;          /* = 1 */
    uint64_t epoch;            /* epoch последней записи цепочки */
    uint8_t head_hash[32];     /* hash последней записи цепочки */
    uint32_t signer_count;
    junq_seedchain_signer signers[32];
} junq_seedchain_checkpoint;
```

Подписываемый digest:

```
SHA256("junq-seedchain-checkpoint-v1" ||
       version_be32 ||
       epoch_be64 ||
       head_hash[32])
```

- Каждый подписант подписывает digest гибридной подписью
  Ed25519+ML-DSA-65; в записи хранится `sign_pk` и `signature`.
- Проверка (`junq_seedchain_checkpoint_verify`):
  - `version == 1`; `signer_count <= 32`; `threshold >= 1`;
  - `signer_count >= threshold`, иначе `JUNQ_ERR_AGAIN`;
  - все подписи валидны, `node_id` не нулевые и не дублируются;
  - при заданном allowlist каждый `(node_id, sign_pk)` должен присутствовать
    в allowlist; иначе `JUNQ_ERR_CRYPTO`.
- Клиенту для проверки полной истории достаточно **одной подписи
  цепочки/чекпоинта** (точнее, одного чекпоинта с подписями кворума) плюс
  доверенного anchor, а не подписи каждой эпохи.

## 3.5. Bootstrap/импорт истории (`junq_beacon_import_history`)

`include/junq/beacon.h`, `src/beacon/beacon.c`:

- импортирует срез истории в пустой beacon: `entries[0].prev_hash` должен
  быть нулевым (genesis), цепочка проверяется
  `junq_seedchain_verify_history` от `entries[0]` до checkpoint с allowlist
  и threshold;
- после успеха заполняются `history`, `chain_head`, `seed_prev` (последний
  seed импорта); ring не трогается, новые эпохи продолжают цепочку;
- `junq_beacon_seed_for_epoch` находит импортированные эпохи (включая
  hour-start эпохи для storage-PoW);
- `junq-node --bs-dir` сохраняет `seed-history.jhr` (JHR1, чекпоинт подписан
  собственным identity) и восстанавливает при рестарте; внешний снапшот
  импортируется через `--seed-history FILE --seed-signer NODE_HEX:PUB_FILE`
  (экспорт — `junq-client --history --history-out FILE`).

## 4. Проверка истории (`junq_seedchain_verify_history`)

Параметры: массив `entries[count]`, `anchor_epoch`, `anchor_hash`, `checkpoint`,
allowlist, threshold.

- Если `entries[0].epoch == anchor_epoch`: требуется
  `entries[0].hash == anchor_hash` (anchor — доверенный хеш этой записи).
- Если `entries[0].epoch > anchor_epoch`: требуется
  `entries[0].prev_hash == anchor_hash` (anchor — доверенный хеш
  непосредственно перед срезом; для генезиса это `epoch=0, hash=0^32`).
- Записи с `epoch < anchor_epoch` не принимаются.
- Все записи проверяются по хешу; каждая следующая должна иметь
  `prev_hash == hash` предыдущей и строго больший `epoch`.
- `checkpoint.epoch` должен совпадать с epoch последней записи, а
  `checkpoint.head_hash` — с её `hash`; затем проверяется сам чекпоинт.
- Пустой срез допустим, если чекпоинт соответствует anchor.

## 5. Beacon API и интеграция

`junq_beacon` теперь хранит полную историю финализированных эпох (динамический
массив, не только кольцо 8 эпох):

- `junq_beacon_history_count(beacon)`;
- `junq_beacon_history_entry(beacon, index, &entry)`;
- `junq_beacon_chain_head(beacon, &head)`;
- `junq_beacon_seed_for_epoch(beacon, epoch, seed, &fallback)` ищет эпоху
  сначала в кольце, затем в полной истории; `fallback` всегда 0;
- `junq_beacon_epoch_at(now_ms, epoch_ms, &epoch)` — выравнивание по
  настенным часам;
- `junq_beacon_new`/`tick`/`free` обновляют и освобождают историю
  (история zeroize'ится при освобождении).

## 6. Тесты

`tests/test_seedchain.c` добавлен в `ctest`:
- границы 15-секундных эпох по Unix time (0/14999/15000/30000/45000/60000);
- 10 эпох одного beacon: 10 записей истории, связность `prev_hash/hash`,
  доступ к старой эпохе вне кольца 8, отсутствие несуществующей эпохи;
- чекпоинт с кворумом (2 из 3), allowlist, отказ при недостатке подписей,
  неверном ключе/подписи/дубликате/нулевом node_id;
- проверка полной истории одним чекпоинтом от genesis-anchor и от anchor в
  середине; отказ при подмене seed/разрыве ссылки/неверном anchor/порядке
  эпох.

Текущий результат: `test_seedchain` — 145 checks, 0 failures; полный
`ctest` — 26/26 passed.

## 7. Сетевой протокол истории (M2)

Реализован в `include/junq/seed_history.h`, `src/beacon/seed_history.c`:
- запрос `JHS1` (`from_epoch=0` — полная история, `>0` — дельта);
- ответ `JHR1` с записями и одним подписанным чекпоинтом, нарезанный на
  padded `DATA`-кадры с `MORE`;
- `junq_seed_history_on_frame` — origin-handler для
  `JUNQ_PROXY_TARGET_FEDERATION_SERVICE`; тест `test_seed_history` — 85
  проверок;
- обратный сетевой путь exit→client реализован (`JCR1` reverse layers,
  `junq_service_circuit_send_reverse`, `junq_circuit_reverse_open`) и
  проверен в `test_proxy_transport`.

Осталось: проводка origin в `junq-node`/`junq-client` и CLI; сборка/тесты
на Orange Pi и VPS на этапе live-интеграции (M6).
