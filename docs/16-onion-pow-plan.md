# 16 — Onion, distributed seed and Argon2id payment

Статус: ядро и loopback-интеграция реализованы. Расширяет `docs/14`
после этапа 3.

Реализовано в коде:

- hybrid PQ identity и envelope;
- ячейка 16384 B, replay-окно, 3-hop onion build/peel;
- seed commit/reveal с эпохами и fallback;
- Argon2id route ticket (params 0/1);
- `junq_service` + `junq_client`;
- loopback E2E A → R1 → R2 → R3 → B (`test_e2e_onion`).

Не реализовано: CLI-демо поверх jnet, подписанные descriptors, admission
token, persistent identity, fuzz, cover/batching.

## 1. Цель

1. E2E onion-сообщение: клиент → 3 relay → получатель; relay не видит
   plaintext и не знает всю цепочку.
2. Минимальный распределённый seed-генератор: commit/reveal, порог,
   эпохи, одинаковый seed у участников.
3. PoW-оплата onion-маршрута на Argon2id: средняя оплата 3-hop маршрута
   около 1.5 секунды на среднем телефоне.

Это по-прежнему каркас, не production mixnet.

## 2. Честные ограничения v0

- Первый relay видит отправителя и время отправки.
- Финальный relay знает, что он финальный, и видит destination service.
- `cipher_len` ячейки убывает с каждым слоем: глубина onion видна.
- Заголовок envelope (`sender_user`, `recipient_user`) виден финальному
  relay; это хеши, но метаданные.
- Глобальный наблюдатель не покрыт.
- Нет circuit handshake и нет постоянного per-route circuit. jnet держит
  постоянные TCP-линки, но onion-ячейки идут как датаграммы по `next_hop`.
- **Cover/noise пока нет.** Нельзя называть текущий трафик неотличимым:
  реальные и пустые интервалы различаются по времени и размеру.
- Argon2id-тикет проверяет только входной relay. Прямая инъекция в
  следующий hop может обойти оплату. Admission token/circuit handshake —
  позже.
- Проверка Argon2id стоит столько же, сколько генерация (~1.5 с на
  телефоне). Входной relay обязан кэшировать принятые `route_id` и иметь
  rate limit.
- Seed-генератор без консенсуса: потеря сообщений commit/reveal даёт
  другой seed или fallback. Это учебный, а не BFT-протокол.
- E2E: hybrid PQ — X25519+ML-KEM-768 → HKDF-SHA256 →
  ChaCha20-Poly1305; подпись Ed25519+ML-DSA-65. Это основной профиль v0,
  не «позже».
- Нет double ratchet: компрометация статического hybrid KEM-ключа
  получателя раскрывает старые сообщения.
- Ячейка 16 KiB, а не 4 KiB: hybrid KEM ciphertext (1120 B) и hybrid
  envelope (10767 B) не помещаются в 4 KiB.

## 3. Argon2id: расчёт сложности

### 3.1. Замеры

Стенд: Intel i5-12400F, Windows/MSYS2, Release-сборка jnet, OpenSSL
4.1.1, `jnet_crypto_argon2id` (OpenSSL `ARGON2ID`), один вызов:

|memory|iterations|lanes|desktop time|
|---|---|---|---|
|64 MiB|6|4|219 ms|
|128 MiB|4|4|297 ms|
|64 MiB|10|4|344 ms|
|96 MiB|7|4|375 ms|
|128 MiB|5|4|375 ms|
|256 MiB|3|4|469 ms|

### 3.2. Оценка телефона

Argon2id memory-hard, поэтому телефон проигрывает не только по CPU, но и
по памяти/bandwidth. Для среднего телефона принимаем коэффициент
**3.5–5×** к десктопу (нужна калибровка на устройстве).

Выбранные параметры v0:

```text
memory      = 64 MiB (65536 KiB)
iterations  = 10
lanes       = 4
output      = 32 bytes
```

Расчёт:

```text
desktop 344 ms × 3.5 = 1.20 s
desktop 344 ms × 4.3 = 1.48 s
desktop 344 ms × 5.0 = 1.72 s
```

Средняя ожидаемая оплата **≈1.5 s** на среднем телефоне.
Память 64 MiB выбрана вместо 128 MiB, чтобы не провоцировать OOM на
4-GB устройствах.

### 3.3. Один тикет на маршрут, не на hop

Тикет считается **один раз на 3-hop маршрут**. Если считать на каждый hop,
оплата была бы 3 × 1.5 = 4.5 s. Поэтому:

- тикет лежит в первом (входном) onion-слое;
- входной relay его проверяет;
- следующие relay проверяют AEAD/MAC/TTL/replay, но не Argon2id;
- это осознанное ограничение v0 (см. §2).

### 3.4. Формула

```text
password = "junq-route-pow-v1" || seed[32] || route_id[16] || client_id[32]
salt     = SHA256("junq-route-pow-salt-v1" || seed[32] || route_id[16])[0..15]
ticket   = Argon2id(password, salt, m=65536 KiB, t=10, p=4, out=32)
```

Проверка: пересчитать те же байты и сравнить constant-time.

Почему не leading-zero target: каждая попытка Argon2id уже стоит ~1.5 s;
grinding 2^bits попыток сделал бы оплату неприемлемой. Сложность задаётся
параметрами Argon2id, а не числом нулевых бит.

### 3.5. Параметры для тестов

`params_id` — публичный идентификатор набора параметров, а не сырые
числа от клиента. Verifier принимает только известные id и сам выбирает
параметры.

|id|memory|t|p|назначение|
|---|---|---|---|---|
|0|64 KiB|1|1|unit/ctest, быстрый|
|1|64 MiB|10|4|production v0, ~1.5 s phone|

Тесты используют id=0. Production-бенчмарк — отдельная опция/CLI, чтобы
`ctest` не длился минуты.

## 4. Seed-генератор v0

### 4.1. Эпоха

- `epoch_ms = 15000` фиксировано (15 s); в тестах 1000 ms.
- `epoch = now_ms / epoch_ms`.
- commit-фаза: начало эпохи.
- reveal-фаза: середина эпохи.
- финализация: конец эпохи.
- PoW принимает seed текущей финализированной эпохи (`latest`) и
  предыдущей (`latest - 1`); более старые и будущие отклоняются.

### 4.2. Сообщения

Формат control-сообщения (46 байт):

```text
magic     4   "JBS1"
version   1
type      1   COMMIT=1 / REVEAL=2
epoch     8   big-endian
payload   32  commit или reveal
```

`src` берётся из transport callback (jnet node id / loopback id), а не из
тела сообщения. Это привязывает участника к transport identity.

### 4.3. Commit/reveal

```text
commit_i = SHA256("junq-beacon-commit-v1" || seed_prev[32] ||
                  epoch_be64 || src[32] || reveal_i[32])
seed_e   = SHA256("junq-beacon-seed-v1" || epoch_be64 ||
                  count_be32 ||
                  for each valid participant sorted by src:
                      src[32] || commit_i[32] || reveal_i[32])
```

- reveal проверяется против commit;
- нужно не меньше `threshold` валидных reveal;
- иначе fallback:
  `seed_e = SHA256("junq-beacon-fallback-v1" || seed_prev || epoch_be64)`;
- `seed_prev` — seed предыдущей финализированной эпохи (нули для genesis);
- ring последних 8 эпох хранится для проверки PoW.

### 4.4. Ограничение

Разные участники могут увидеть разные наборы reveal. Для v0 финализация
происходит в конце эпохи; предполагается, что control-сообщения успевают
дойти. Это не консенсус и не защита от partition.

## 5. Cell v0

Фиксированный размер `16384` байта (16 KiB). Заголовок читается текущим
hop:

```text
offset size field
0      4    magic "JCL1"
4      1    version = 1
5      1    type: DATA=1, COVER=2, CONTROL=3
6      2    flags (BE)
8      16   cell_id
24     1    ttl
25     2    cipher_len (BE, включает AEAD tag)
27     1120 kem_ct (X25519+ML-KEM-768 ciphertext)
1147   1    reserved = 0
1148   ...  ciphertext || tag
...         random padding до 16384
```

- `JUNQ_CELL_SIZE = 16384`
- `JUNQ_CELL_HEADER_SIZE = 1148`
- `JUNQ_CELL_TAG_SIZE = 16`
- `JUNQ_CELL_MAX_CIPHER = 15220`
- AEAD: ChaCha20-Poly1305; AAD = 1148-байтовый заголовок;
- ключ: hybrid KEM shared secret → HKDF-SHA256;
- nonce: первые 12 байт
  `SHA256("junq-onion-nonce-v1" || cell_id || kem_ct)`;
- `cell_id` уникален для каждого hop, не для всего маршрута;
- wire-размер всегда 16384, padding случайный;
- `cipher_len` убывает с глубиной — это видимое ограничение v0.

### 5.1. Слой

Расшифрованный слой:

```text
next_hop       32
next_cell_id   16
next_ttl        1
layer_flags     1   bit0 = route ticket present
next_kem_ct   1120  hybrid KEM ciphertext для следующего hop
inner_len       2   BE
route_ticket   64   только у входного слоя:
                     route_id[16], epoch[8],
                     params_id[1], reserved[7], ticket[32]
inner          inner_len
padding        случайные байты до cipher_len - 16
```

- `next_hop == 0` → финальный слой, `inner` — envelope;
- иначе relay собирает следующий cell из `next_*` и `inner` и отправляет
  на `next_hop`;
- `ttl`:
  - первый hop получает `ttl = hop_count`;
  - каждый следующий `ttl - 1`;
  - `ttl == 0` → drop;
  - `ttl == 1` и `next_hop != 0` → несоответствие, drop.

### 5.2. Replay

- На каждом relay окно `cell_id` (1024 записи, TTL 60 s).
- Повтор → `JUNQ_ERR_REPLAY`, метрика, drop.
- Получатель отдельно проверяет `message_id` envelope.

## 6. Envelope v0

```text
version          1
type             1   DATA=1, RECEIPT=2, COVER=3, CONTROL=4
flags            2
sender_user     32   SHA256(Ed25519 pk || ML-DSA pk)
recipient_user  32   SHA256(X25519 pk || ML-KEM pk)
message_id      16
created_at_ms    8
expires_at_ms    8
kem_ct        1120   X25519+ML-KEM-768 ciphertext
nonce           12
payload_len      2   ciphertext length, includes tag
payload       6160   6144 plaintext + 16 tag
signature     3373   Ed25519 sig || ML-DSA-65 sig
```

Итого `JUNQ_ENVELOPE_SIZE = 1234 + 6160 + 3373 = 10767` байт.

- E2E: hybrid KEM shared secret → HKDF-SHA256 → ChaCha20-Poly1305.
- AAD = envelope header before payload (1234 bytes).
- `sender_user`/`recipient_user` — 32-байтовые id, полные ключи лежат в
  contact-файле. `junq_envelope_open` принимает полный sender public key и
  проверяет, что его хеш совпадает с `sender_user`.
- Plaintext внутри payload:

```text
real_len   2
message    real_len
padding    random до JUNQ_ENVELOPE_PLAINTEXT_SIZE
```

- `JUNQ_ENVELOPE_PLAINTEXT_SIZE = 6144`; максимум сообщения 6142 байта.
- Это фиксирует размер plaintext и не выдаёт длину текста.
- Contact-файл хранит пару `(hybrid signing pk, hybrid KEM pk)`.
- Human-readable адрес — представление хеша пары, не новый trust-механизм.

## 6.1. Ёмкость и задержки

Фактические лимиты v0:

| Параметр | Значение |
|---|---|
| Максимум сообщения | **6142 байта** |
| Envelope | 10767 байт |
| Ячейка | 16384 байт |
| Hop'ов в onion | 3 |
| Трафик на сообщение | ~48 KiB (3 × 16 KiB) |
| Очередь loopback | 64 датаграммы |
| Максимум peers | 64 |

Задержки:

- искусственных per-hop задержек нет;
- batching/cover отсутствуют;
- jnet `path_delay_max_ms` и cover-трафик доступны, но в
  `junq_jnet_options` пока не выведены и по умолчанию выключены;
- Argon2id params 1 добавляет ~1.5 s на клиенте и ~1.5 s на входном
  relay для каждого нового `route_id` (в тестах params 0);
- первый seed появляется после финализации первой эпохи (15 s), genesis
  seed пока не задан;
- первое сообщение по jnet может ждать установки E2E-сессии.

Фрагментации сообщений нет: больше 6142 байт отклоняется. Для больших
сообщений нужен либо chunking по нескольким ячейкам, либо увеличение
`JUNQ_CELL_SIZE` (jnet channel позволяет до ~65 KiB, но трафик растёт
линейно).

## 7. PoW-поток

1. Клиент получает последний финализированный seed из beacon.
2. Генерирует случайный `route_id[16]`.
3. Считает Argon2id-тикет (params_id=1; в тестах 0).
4. Собирает onion: тикет кладётся в слой первого relay.
5. Отправляет cell первому relay через `JUNQ_CHANNEL_CELL`.
6. Входной relay:
   - проверяет cell/replay/ttl/AEAD;
   - видит `route_ticket`, проверяет, что `epoch` равен latest или
     latest-1, затем seed/params_id/Argon2id constant-time;
   - кэширует `route_id` до конца эпохи;
   - пересылает следующий cell.
7. Следующие relay не считают Argon2id; проверяют AEAD/replay/ttl.
8. Финальный relay достаёт envelope и отдаёт клиенту-получателю.
9. Получатель проверяет подпись, расшифровывает, проверяет
   `message_id`/expiry.

## 8. Модули

```text
include/junq/
  crypto.h          тонкая обёртка над jnet_crypto_* (внутренняя)
  identity.h        Ed25519 + X25519, sign/verify
  envelope.h        seal/open, padding, подпись
  cell.h            фиксированная ячейка, encode/decode
  replay.h          окно cell_id/message_id
  onion.h           build/peel 3-hop
  beacon.h          commit/reveal, seed ring
  pow.h             Argon2id route ticket
  service.h         обработка входящего cell
  client.h          построение маршрута и отправка

src/crypto/         обёртки и zeroize
src/onion/          cell, envelope, onion, replay
src/beacon/         beacon, pow
src/service/        service handler
src/client/         client send
```

## 9. Этапы реализации

1. `crypto` + `identity` + tests: подпись, verify, tamper.
2. `envelope` + tests: round-trip, wrong recipient, tamper, expiry.
3. `cell` + `replay` + tests: fixed size, oversize, MAC, replay, TTL.
4. `onion` + tests: 3 слоя, peel, неверный hop, relay не видит plaintext.
5. `beacon` + tests: 3 участника, одинаковый seed, плохой reveal,
   fallback.
6. `pow` + tests: params id, accept/reject, constant-time compare; отдельный
   медленный benchmark для id=1.
7. `service` + `client` + integration: 3 relay + 2 клиента на loopback,
   сообщение через onion, relay-логи без plaintext.
8. CLI/demo — после стабильных тестов.

## 9.1. PQ vs EC: где сейчас реально PQ

Важно не путать три слоя:

| Слой | Что сейчас в коде |
|---|---|
| jnet link/session | адаптер умеет classic и hybrid; в `test_jnet_transport` используются **classic** Ed25519+X25519 identities. jnet умеет hybrid, но в тесте он не включён. |
| `junq` onion layer | hybrid X25519+ML-KEM-768 на каждый hop и каждое сообщение; в ячейке два KEM ct: текущий и следующий. |
| `junq` E2E envelope | hybrid KEM + hybrid подпись Ed25519+ML-DSA-65 на каждое сообщение. |

То есть «транспорт уже EC+PQ» в текущем тесте неверно: транспорт classic,
а PQ находится в E2E/onion. Если включить PQ в jnet, это защитит линки, но
**не заменит** E2E PQ: relay всё равно снимает transport-шифрование,
видит E2E ciphertext и может его сохранить.

### Что даёт EC-only

Если убрать PQ из E2E и onion:

| | hybrid PQ | EC-only |
|---|---|---|
| Envelope (2 KB payload) | 6671 B | ~2274 B |
| Cell | 16384 B | ~4096 B |
| Трафик на 3 hop | ~48 KiB | ~12 KiB |
| Макс. сообщение | 6142 B | 2046 B (2 KB plaintext) |
| PQ E2E | да | нет |

Экономия реальная, но теряется harvest-now-decrypt-later защита для
содержимого и PQ-аутентичность отправителя. Transport PQ этого не
компенсирует, потому что E2E ciphertext виден на каждом relay.

### Что реально overkill

Overkill — не PQ сам по себе, а **полный KEM+подпись на каждое сообщение
и каждый hop**. Правильное решение для трафика:

1. PQ handshake/circuit один раз.
2. Дальше симметричные ключи на сообщения/ячейки.
3. Onion-слой использует ключ circuit, а не новый KEM ct в каждой ячейке.

Тогда per-message overhead падает до header + AEAD tag, можно вернуться к
4 KiB ячейкам и увеличить максимальное сообщение без потери PQ.

### Практический компромисс

- `pq` (default): hybrid E2E, 16 KiB cell, 6142 B.
- `ec` (dev/perf, явный профиль): X25519+Ed25519, 4 KiB cell, ~12 KiB
  трафика. Не включать по умолчанию и честно писать «не PQ».
- `ec-onion` (компромисс): onion-слои X25519, E2E envelope остаётся
  hybrid PQ; 8 KiB cell, ~24 KiB трафика. PQ содержимого/подписи
  сохраняется, PQ hop-ключей — нет.
- стратегически: PQ session/circuit, затем симметричные сообщения.

## 10. Cover, circuit and persistent links

Текущее состояние:

- jnet-линки между сервисными нодами постоянные (TCP + reconnect), но это
  не circuit: `junq` отправляет каждую onion-ячейку как датаграмму.
- Cover/noise не реализованы. Простой `type=COVER` в открытом заголовке
  был бы отличим, поэтому такой вариант не годится.
- Реальные сообщения идут без батчинга; интервалы видны.

План:

1. Cover-ячейки должны быть **валидными onion-ячейками** того же размера:
   случайный 3-hop маршрут, случайный cover envelope, финальный узел
   дропает. Промежуточный relay не отличает cover от DATA.
2. Планировщик: фиксированный интервал и jitter; отправка cover даже без
   реального трафика; батчинг реальных ячеек в тот же тик.
3. Circuit handshake: состояние на relay, отдельный admission token,
   чтобы закрыть обход Argon2id и убрать `cipher_len`-утечку глубины.
4. Пока этого нет, в README/доках писать: приватность неполная, первый
   relay видит отправителя, финальный — destination service.

## 11. Acceptance

Выполнено в loopback-тестах:

- `ctest` зелёный, включая onion 3-hop и seed agreement;
- tampered cell/envelope отклоняется;
- replay и TTL=0 отклоняются;
- неверный Argon2id ticket отклоняется; params_id=0 в тестах;
- 3 relay + 2 клиента (B локально на R3): получатель видит plaintext,
  relay пересылает только ciphertext;
- `docs/16` обновлён параметрами и результатами бенчмарка;
- README содержит честные ограничения v0.

Осталось для полного demo: поднять 3 relay + 2 клиента как процессы
поверх jnet, добавить CLI и подписанные descriptors.
