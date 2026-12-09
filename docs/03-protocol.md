# 03 — Protocol sketch

Это черновик. Форматы фиксируются после MVP-тестов; версия обязательна.

## Идентификаторы

- `node_id` — 32 байта, как в jnet;
- `user_id` — публичный ключ/хеш identity;
- `federation_id` — node id федерации;
- `conversation_id` — 16–32 байта, случайный;
- `message_id` — 16–32 байта, случайный;
- `cell_id` — 16 байт, для replay-фильтра onion;
- `blob_tag` — 32 байта, необратимый указатель.

## Конверт сообщения

```text
JUNQ envelope
  version           u8
  type              u8  (DIRECT, STORE, FETCH, RECEIPT, ...)
  flags             u16
  sender_id         32
  recipient_id      32
  conversation_id   32
  message_id        32
  epoch             u64
  created_at_ms     u64
  expires_at_ms     u64
  payload_len       u32
  payload           bytes (AEAD ciphertext)
  pow_nonce         u64
  signature         variable (hybrid Ed25519+ML-DSA)
```

- `payload` шифруется для получателя (X25519+ML-KEM → AEAD).
- `signature` покрывает весь конверт до `signature`.
- `pow_nonce` — доказательство работы для эпохи `epoch`.
- Для групп позже — sender keys / MLS-подобный слой.

## Blind storage

### Запись

Клиент вычисляет:

```text
tag = H("junq-tag-v1" || recipient_id || epoch_bucket || random)
blob_id = H("junq-blob-v1" || tag || message_id)
```

Отправляет на федерацию:

```text
STORE
  tag
  blob_id
  expires_at
  ciphertext  (envelope + padding)
  write_token (optional)
```

Сервер:

- проверяет квоту;
- не дешифрует;
- хранит `(blob_id, tag, expires_at, ciphertext)`;
- удаляет по TTL;
- не логирует содержимое.

### Чтение

```text
FETCH
  tag
  cursor
  limit
```

Ответ:

```text
BLOBS
  [blob_id, expires_at, ciphertext]
```

Клиент пробует расшифровать; мусор/чужие blob'ы игнорирует.

### Приватность

- tag не должен быть `H(recipient_id)` напрямую — иначе сервер считает
  сообщения получателя.
- Использовать случайный `tag_key`, передаваемый получателю в отдельном
  канале/конверте.
- Позже: OPRF/PIR, батчинг, cover reads.

## Onion

### Ячейка

Фиксированный размер, например 4096 байт:

```text
CELL
  version        u8
  cell_id        16
  layer_count    u8
  next_hop       32      (для текущего слоя)
  payload_len    u16
  payload        bytes
  padding        до 4096
```

Каждый слой:

- AEAD-ключ для hop'а;
- `next_hop` и `cell_id`;
- внутренний payload;
- MAC.

Клиент строит:

```text
E_k1( E_k2( E_k3( envelope ) ) )
```

Каждый relay:

1. проверяет `cell_id` в replay-окне;
2. расшифровывает свой слой;
3. отправляет остаток на `next_hop`;
4. не логирует.

### Ключи hop'ов

- KEM (X25519+ML-KEM) до каждого relay;
- либо использование jnet E2E-сессии к hop'у + отдельный onion-слой;
- для MVP можно использовать jnet E2E как канал, а onion-слой — как
  приложение-шифрование.

### Маршрут

- 3 hop'а в MVP;
- выбор случайный из доступных relay;
- без повторов;
- желательно разные операторы/федерации;
- таймаут на cell.

## Federation descriptor

Подписанный документ:

```json
{
  "version": 1,
  "node_id": "<hex>",
  "name": "example",
  "roles": ["relay", "storage", "beacon"],
  "endpoints": ["jnet:<hex>"],
  "storage": {"max_blob": 65536, "ttl_s": 604800},
  "beacon": {"pubkey": "<hex>", "epoch_s": 12},
  "sig": "<hex>"
}
```

Хранится в jnet key directory или в отдельном gossip-канале.

## Beacon

### Эпоха

- `epoch_s = 12` (10–15 допустимо);
- комитет `C` — подписанный список федераций;
- commit-фаза: до начала эпохи;
- reveal-фаза: в течение эпохи.

### Commit/reveal

```text
commit_i = H("junq-beacon-commit-v1" || seed_prev || epoch || i || r_i)
reveal_i = r_i
seed_e = H("junq-beacon-seed-v1" || epoch || sorted(commit_i) || sorted(reveal_i))
```

- commit фиксирует `r_i`;
- reveal проверяется против commit;
- если reveal'ов меньше порога `t`, эпоха считается invalid;
- fallback: `seed_e = H(seed_prev || epoch || "fallback")` + флаг.

### Ограничение

Commit/reveal не идеален против последнего раскрывающего. Для PoW это
приемлемо; для более сильной модели позже — threshold signatures/VRF с
PQ-стойкостью.

## PoW

```text
pow = H("junq-pow-v1" || seed_e || message_id || recipient_id || nonce)
valid if pow < target_e
```

- `target_e` адаптивный;
- проверяется на федерации и получателем;
- PoW не заменяет allow-list федерации.

## Версионирование

- `version` в конверте, cell, descriptor, beacon;
- неизвестная major-версия → reject;
- minor — игнорировать неизвестные поля.

## Формат кодирования

- канонический CBOR или собственный TLV/varint;
- для MVP проще TLV/varint, как в jnet wire;
- подпись считается по каноническому байтовому представлению.
