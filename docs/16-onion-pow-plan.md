# 16 — Onion, distributed seed and Argon2id payment

Статус: ядро и loopback-интеграция реализованы. Расширяет `docs/14`
после этапа 3.

Реализовано в коде:

- hybrid PQ identity и envelope;
- ячейка 16384 B, replay-окно, 3-hop onion build/peel;
- seed commit/reveal с эпохами и fallback;
- Argon2id route ticket (params 0/1);
- динамическая `junq_policy`: onion/e2e/sig/cell/plaintext/hops отдельно;
- cover-ячейки + scheduler и entropy pool из наблюдений;
- stateful circuit: setup, per-hop keys, data/cover без per-cell KEM/PoW;
- `junq_service` + `junq_client`;
- loopback E2E A → R1 → R2 → R3 → B, включая `compact` профиль
  (`test_e2e_onion`).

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

## 2. Приоритеты защиты (решение v0)

1. **Трафик от внешнего глобального наблюдателя.** jnet link/session —
   hybrid PQ (X25519+ML-KEM-768, Ed25519+ML-DSA-65), ячейки фиксированного
   размера. Это защищает содержимое линков, но не скрывает timing/volume:
   cover и batching ещё не сделаны.
2. **Сообщения от атакующего внутри сети.** E2E envelope — hybrid PQ:
   relay/storage видят только ciphertext; даже будущий квантовый атакующий
   с записанным E2E ciphertext не должен прочитать сообщение.
3. **Sender/recipient metadata.** Первый relay видит отправителя,
   финальный — destination service. Пока принимаем это ограничение.

Следствия:

- jnet hybrid — обязателен, не downgrade.
- E2E envelope hybrid PQ — обязателен.
- Onion-слои в `pq` профиле hybrid; EC-слои допустимы только как явный
  компактный профиль, потому что transport уже hybrid, но PQ-защита
  метаданных onion при этом теряется.
- PQ-подписи между клиентами — обязательны. Лучше проверять их на
  handshake, а сообщения защищать симметричным MAC (session/circuit),
  чтобы не платить 3373 B подписи на каждое сообщение.

## 2.1. Честные ограничения v0

- Первый relay видит отправителя и время отправки.
- Финальный relay знает, что он финальный, и видит destination service.
- `cipher_len` ячейки убывает с каждым слоем: глубина onion видна.
- Envelope v3 не содержит `sender_user`/`recipient_user` в открытом
  заголовке; финальный relay видит только opaque KEM ct/nonce/подпись.
  Первый relay по-прежнему знает transport-источник.
- Глобальный наблюдатель не покрыт.
- Нет circuit handshake и нет постоянного per-route circuit. jnet держит
  постоянные TCP-линки, но onion-ячейки идут как датаграммы по `next_hop`.
- Cover первого уровня уже есть: валидная onion-ячейка того же размера,
  финальный узел её дропает, scheduler шлёт с фиксированным интервалом +
  jitter. Цель cover — **глобальный наблюдатель**, а не relay. Stateless
  cover не платит тикет, circuit cover идёт как data и на relay неотличим.
  Для constant-rate нужно `batch_max <= batch_min`: за tick уходит ровно
  `batch_min` ячеек, real + cover; очередь real ограничена.
- Cover/data наблюдения смешиваются в entropy pool beacon'а; reveal =
  SHA256(secret_random || pool). Публичный шум даёт вариативность, но не
  заменяет секретный reveal: adversar может влиять на pool, поэтому
  security root — secret random хотя бы одного честного участника.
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
  envelope (10713 B) не помещаются в 4 KiB.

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
|0|64 KiB|1|1|unit/ctest, быстрый (только точное совпадение)|
|1|64 MiB|10|4|production v0 / 0 бит, ~1.5 s phone|
|4|64 MiB|20|4|V0×2 / 1 бит, ~3 s|
|5|64 MiB|40|4|V0×4 / 2 бита, ~6 s|
|6|64 MiB|80|4|V0×8 / 3 бита, ~12 s|
|7|64 MiB|160|4|V0×16 / 4 бита, ~24 s|

Тесты используют id=0. Production-бенчмарк — отдельная опция/CLI, чтобы
`ctest` не длился минуты. Для relay-политики `pow_params_id` из семейства
V0 задаёт минимальный уровень: `JUNQ_POW_PARAMS_V0` принимает id 1/4/5/6/7,
`JUNQ_POW_PARAMS_V0_B2` — уровни 2..4 и т.д. (`junq_pow_route_params_satisfy`).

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

## 6. Envelope v3

```text
version          1
kem              1
sig              1
type             1   DATA=1, RECEIPT=2, COVER=3, CONTROL=4
flags            2
message_id      16
created_at_ms    8
expires_at_ms    8
kem_ct        1120   X25519+ML-KEM-768 ciphertext
nonce           12
payload_len      2   ciphertext length, includes tag
payload       6168   8 sender_key_id + 6144 plaintext + 16 tag
signature     3373   Ed25519 sig || ML-DSA-65 sig
```

Итого `JUNQ_ENVELOPE_SIZE = 1172 + 6168 + 3373 = 10713` байт.

- E2E: hybrid KEM shared secret → HKDF-SHA256 → ChaCha20-Poly1305.
- AAD = envelope header before payload (1172 bytes).
- Envelope v3 **не содержит** `sender_user`/`recipient_user` в открытом
  заголовке: relay и финальный service видят только KEM ct, nonce и
  подпись. `junq_envelope_open_any` делает один KEM decaps/AEAD open,
  читает `sender_key_id`, находит контакт по дешёвому хешу и проверяет
  ровно одну подпись; O(N) остаётся только по SHA-256 контактов.
- Plaintext внутри payload:

```text
sender_key_id   8   SHA256("junq-sender-key-id-v1" || sign pk)[0..8]
real_len        2
message         real_len
padding         random до JUNQ_ENVELOPE_PLAINTEXT_SIZE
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
| Envelope | 10713 байт |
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
| jnet link/session | **hybrid по умолчанию**: адаптер без внешней identity генерирует Ed25519+ML-DSA-65, jnet использует X25519+ML-KEM-768 на линках и E2E-сессиях. Classic — только явный opt-out через переданную classic identity. `test_jnet_transport` теперь hybrid. |
| `junq` onion layer | hybrid X25519+ML-KEM-768 на каждый hop и каждое сообщение; в ячейке два KEM ct: текущий и следующий. |
| `junq` E2E envelope | hybrid KEM + hybrid подпись Ed25519+ML-DSA-65 на каждое сообщение. |

jnet-транспорт теперь hybrid. Но это защищает **линки**, а не архивный E2E
ciphertext: relay снимает transport-шифрование, видит E2E ciphertext и может
его сохранить. Поэтому «jnet hybrid + E2E EC» — это осознанный downgrade
конфиденциальности, а не бесплатная оптимизация.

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

- `pq` (default): jnet hybrid + hybrid E2E/onion, 16 KiB cell, 6142 B.
- `ec-onion` (рекомендуемый компактный): jnet hybrid, onion-слои X25519,
  E2E envelope hybrid PQ + PQ подпись; 8 KiB cell, ~24 KiB трафика.
  PQ содержимого/подписи сохраняется, PQ hop-ключей — нет.
- `compact-ec` (предложение «всё кроме jnet и подписей в EC»): jnet
  hybrid, onion X25519, E2E KEM X25519, подпись hybrid PQ; 4–8 KiB cell,
  ~12–24 KiB трафика. PQ остаётся только в аутентичности и на линках;
  **конфиденциальность E2E не PQ**. Явный профиль, не default.
- `ec` (dev/perf): X25519+Ed25519, 4 KiB cell, ~12 KiB. Не PQ.
- стратегически: PQ session/circuit, затем симметричные сообщения. Это
  убирает per-message KEM/подпись и даёт PQ + малый трафик одновременно.

Вывод: jnet hybrid — правильно и уже включено. Onion-слои можно перевести
на EC без большой потери, потому что линки уже hybrid. E2E KEM лучше
оставить hybrid PQ; иначе теряется защита от harvest-now-decrypt-later.
PQ-подписи между клиентами — да, обязательны; лучше проверять их на
handshake, а сообщения защищать симметричным MAC.

## 9.2. Решение по профилю

Приоритеты:

1. трафик против глобального наблюдателя;
2. содержимое сообщения против атакующего внутри сети;
3. отправитель/получатель metadata — позже, когда решим вопрос с ценой
   трафика.

Решение:

- jnet link/session — **hybrid PQ по умолчанию** (X25519+ML-KEM-768,
  Ed25519+ML-DSA-65).
- E2E envelope — **hybrid PQ** (KEM + подпись). Не переводим сообщение
  в EC-only.
- onion-слои пока hybrid. EC-onion — возможная будущая оптимизация
  трафика, но не default и не замена E2E PQ.
- Глобального наблюдателя нельзя победить одной криптографией: нужны
  cover/batching/фиксированные интервалы. Сейчас этого нет.
- Sender/recipient id больше не входят в открытый envelope; остаются
  transport-источник на первом relay и destination service на финальном.
  Sealed sender: `sender_key_id` внутри AEAD, `junq_envelope_open_any`
  делает один decrypt, O(N) SHA-256 по контактам и одну проверку подписи.

### Политика: независимые оси (реализовано)

Дефолт — `pq`. Клиент задаёт `junq_policy`:

```c
typedef struct junq_policy {
    junq_kem_alg onion_kem;
    junq_kem_alg e2e_kem;
    junq_sig_alg e2e_sig;
    uint32_t cell_size;       /* 4096 / 8192 / 16384 */
    uint32_t plaintext_size;  /* padded envelope plaintext */
    uint8_t hop_count;        /* 1..3 */
} junq_policy;
```

Сервис принимает `allowed_cell_sizes` и `allowed_onion_kems` (0 = все).
Никакой жёсткой матрицы: можно смешивать любые поддерживаемые оси.

Примеры (не жёсткая матрица, а комбинации осей):

| combo | jnet | onion KEM | E2E KEM | подпись | cell | макс. сообщение | трафик 3 hop |
|---|---|---|---|---|---|---|---|
| `pq` (default) | hybrid | hybrid | hybrid | hybrid PQ | 16 KiB | 6142 B | ~48 KiB |
| `compact` | hybrid | EC | hybrid | hybrid PQ | 8 KiB | ~3124 B | ~24 KiB |
| `ec` | hybrid | EC | EC | Ed25519 | 4 KiB | ~3425 B | ~12 KiB |
| `ec-16k` | hybrid | EC | EC | Ed25519 | 16 KiB | ~11364 B | ~48 KiB |

`compact` — компромисс: PQ сохраняется для содержимого и подписи, но
hop-ключи onion EC. `ec` — максимальная экономия, но E2E-конфиденциальность
и аутентичность не PQ. `pq` остаётся дефолтом, пока клиент явно не выбрал
дешевле.

Формат уже versioned: cell header несёт `kem_alg` и длину, envelope несёт
`kem_alg`/`sig_alg`, ячейка и envelope переменного размера. Сервис проверяет
whitelist. Дефолт остаётся `pq`; дешёвые комбинации — явный выбор клиента.

## 10. Cover, circuit and persistent links

Сделано:

- `junq_client_send_cover`: cover envelope, валидная onion-ячейка того же
  размера; промежуточные relay не отличают её от DATA.
- `junq_cover`: scheduler с `interval_ms` и jitter; отправляет не чаще
  одной ячейки за tick.
- финальный service дропает cover по типу envelope, метрика
  `cover_drops`.
- batching: `batch_interval_ms`, `batch_min`, `batch_max`; real cells
  копятся в bounded queue, tick отправляет до `batch_max` и добивает cover
  до `batch_min`.
- circuit: `junq_circuit_open` строит setup через 1–3 relay, несёт один
  Argon2id ticket, relay хранят `{circuit_id, next_hop, data_key, expiry}`;
  data/cover идут по `circuit_id` + seq, без KEM ct и без тикета. Circuit
  cover финальный service дропает так же, как stateless cover.
- setup ACK: клиент кладёт в последний setup-слой обратный onion
  `R(n-1) → … → R1 → client` с control-envelope. Финальный relay шлёт
  её предыдущему relay, и ACK приходит клиенту onion-путём; service
  callback `on_circuit_ready`/`on_envelope` ставит `circuit.ready=1`.
  Прямой `CIRCUIT_READY` остаётся fallback для setup без return-блока.
- signed hop admission: каждый relay после проверки setup подписывает
  admission следующему hop; следующий relay проверяет его по descriptor
  predecessor'а (или по static pinned key, если descriptor ещё нет).
- service descriptors: self-signed `node_id + roles + sign/kem pk`,
  публикация по control-каналу и кэш на relay. Direct descriptor
  (`src == node_id`) используется для admission; forwarded descriptor
  принимается только при `allow_transitive_descriptors` и только для
  discovery, не для проверки admission.
- peer policy: optional allow-list `{node_id, required_roles}`. Если
  `require_peer_policy`, descriptors от неизвестных node/ролей
  отбрасываются; forwarded не может понизить direct descriptor.
- политика грузится из `junq_config`: `trust.require_peer_policy`,
  `trust.allow_transitive`, `trust.peer.N = <64 hex>:relay,storage,...`,
  `trust.tofu`, `trust.min_score`, `trust.initial_score`, `trust.penalty`,
  `trust.pin_ttl_ms`.
- dynamic trust: direct relay descriptor от неизвестного узла при
  `trust.tofu=1` пинится (TOFU) со score `initial`; static peer policy
  создаёт запись со score `initial` без срока. Forwarded descriptors не
  пинятся. Успешный admission повышает score, невалидная подпись —
  штраф; pinned-узел ниже `min_score` отзывается вместе с descriptor'ом.
  Score ограничен `JUNQ_SERVICE_TRUST_MAX_SCORE`.
- trust persistence: `junq_service_trust_export/import` сериализуют
  таблицу в текст `JRPT1\n<hex> <score> <expires> <pinned>\n`;
  `trust_pin/revoke/list` дают ручное управление во время работы.
  Import транзакционный: битый ввод не меняет таблицу.
- `junq_circuit_rekey` вращает per-hop data keys без нового PoW: на каждый
  hop уходит отдельная REKEY-ячейка (KEM ct на onion pk этого relay) со
  своим return onion ACK. Relay ставит новый ключ и держит предыдущий
  grace-окно, чтобы in-flight data ещё открывалась; ACK содержит
  `circuit_id + generation + hop`. Клиент переключает ключи только после
  ACK от всех hop. `junq_circuit_tick` повторяет rekey-ячейки до полного
  ACK и запускает плановую ротацию каждые
  `JUNQ_CIRCUIT_REKEY_INTERVAL_MS`.
- `junq_circuit_close` шлёт close-ячейку, relay снимают state hop by hop.
- cover/data/control наблюдения смешиваются в entropy pool beacon'а;
  cover/data — через секретное сэмплирование (`entropy_sample_bits`,
  default 3 = ~1/8), control — полностью. Reveal следующей эпохи зависит
  от pool и секретного random.

Ограничения circuit v0:

- setup ACK есть, но автоматического retry нет: при отсутствии ready нужно
  вызвать `junq_circuit_open` заново;
- descriptor gossip: direct + транзитивный forwarding. Forwarded
  descriptors discovery-only; для admission нужен direct descriptor или
  static `trusted_entry`. Peer allow-list есть; dynamic trust — TOFU +
  score + отзыв pinned-узлов, но Sybil/staking/глобальная репутация и
  персистентность score не решены; роли в descriptor self-asserted;
- TOFU-таблица ограничена 64 записями; export/import есть, но файловый
  формат и атомарная запись — на стороне приложения. Ручной `revoke`
  удаляет запись и cached descriptor; глобальной репутации/staking нет;
- static `trusted_entry` остаётся как fallback, но в e2e используется
  descriptor-based admission;
- ACK идёт onion-путём, если клиент прислал return-блок; прямой
  `CIRCUIT_READY` — только legacy fallback;
- circuit живёт 60 s; close есть. Rekey вращает только ключи, не
  `circuit_id` и не срок; ACK приходит от каждого hop через свой return
  onion, поэтому переключение не зависит от порядка доставки. Потеря
  ACK лечится retry; при `junq_circuit_set_auto_reopen(1)` исчерпание
  retry или истечение срока автоматически открывает новый circuit на том
  же route (платит один новый ticket). Неудачные reopen идут с
  экспоненциальным backoff (2 s … 60 s), счётчики —
  `junq_client_stats.reopens/reopen_failures`; если после reopen не
  пришёл `CIRCUIT_READY` за `JUNQ_CIRCUIT_READY_TIMEOUT_MS`, это
  считается неудачей (`ready_timeouts`) и reopen повторяется с backoff;
  reopen ограничен token bucket (`junq_client_config.reopen_burst`,
  `reopen_refill_ms`; по умолчанию 4 попытки и 1 токен в 60 s), лимит
  считается в `reopen_rate_limited`; без auto_reopen клиент остаётся на
  старых ключах до grace-окна;
- circuit cover неотличим от DATA на relay, но глобальный наблюдатель всё
  ещё видит объём/тайминг.

Дальше:

1. Индекс `sender_key_id -> contact` и ограничение timing-утечек при
   подборе; сейчас O(N) SHA-256 и одна проверка подписи.
2. Более сильная неотличимость объёма/тайминга и метрики по hop'ам.
3. Расширение fuzz-corpus и запуск дольше 60 s по расписанию.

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
