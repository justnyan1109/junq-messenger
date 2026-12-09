# 01 — Architecture

## Слои

```text
+-------------------------------------------------------------+
| client UI / CLI / bot                                       |
+-------------------------------------------------------------+
| junq core: identity, envelopes, conversations, receipts     |
+-------------------------------------------------------------+
| junq routing: direct, federation store/fetch, onion circuit |
+-------------------------------------------------------------+
| junq transport adapter                                      |
|   +-- jnet transport (primary)                              |
|   +-- tcp/loopback (tests)                                   |
+-------------------------------------------------------------+
| jnet: identity, E2E session, route, links, map              |
+-------------------------------------------------------------+
```

## Компоненты

### `libjunq`

Ядро мессенджера:

- `junq_client` — клиентская сессия;
- `junq_federation` — серверная нода;
- `junq_transport` — абстракция передачи;
- `junq_identity` — ключи и адрес;
- `junq_envelope` — формат сообщения;
- `junq_onion` — построение/разбор onion-ячеек;
- `junq_storage` — blind storage protocol;
- `junq_beacon` — commit/reveal и seed;
- `junq_pow` — проверка PoW;
- `junq_map` — снимок/события карты сети.

### `junq-node`

Демон федерации:

- поднимает jnet-узел;
- публикует federation descriptor;
- принимает `STORE`, `FETCH`, `ONION`, `BEACON_*`;
- хранит blobs с TTL и квотами;
- участвует в beacon committee.

### `junq-client`

Клиент:

- CLI/TUI для MVP;
- позже — локальный HTTP/WebSocket API для GUI;
- умеет `send`, `recv`, `contacts`, `federations`, `map`, `beacon`.

### `junq-transport-jnet`

Адаптер к jnet. Требует от jnet:

- `stream` или `sendto/recvfrom`;
- карту сети;
- E2E-сессии;
- identity.

## Границы

- `junq` не знает про TUN, SOCKS, IP-адреса и системный роутинг.
- `junq` не использует jnet route wire напрямую.
- `junq` не хранит plaintext на федерации.
- jnet не знает про сообщения, федерации и onion.
- Приложение не обязано быть jnet-узлом: адаптер может быть TCP.

## Потоки данных

### Direct online

```text
A --jnet E2E--> B
```

A и B имеют jnet-сессии. `junq` шлёт конверт через `junq_transport_jnet`.
Если B офлайн — ошибка/очередь.

### Offline via federation

```text
A --onion(3 hops)--> F1 --onion--> F2 --onion--> F3
F3 --blind storage--> ...
B --onion--> F3 --FETCH--> ...
```

Клиент A шифрует конверт для B, кладёт blob в федерацию. B забирает blob по
tag'у, расшифровывает.

### Onion relay

```text
A -> R1 -> R2 -> R3 -> B/F
```

Каждый relay снимает свой слой, видит только `next_hop` и `cell_id`.
Ячейки фиксированного размера, padding, повторный replay-фильтр.

## Карта сети

`junq_map` — снимок:

- node id;
- overlay address;
- coords/path;
- parent/root;
- link latency;
- capabilities (client/federation/relay/storage/beacon);
- last seen;
- federation descriptor (если есть).

Источники:

- jnet peers;
- jnet lookup/path notifications;
- federation gossip;
- beacon committee announcements.

## Хранилище

Blind storage — это key-value store на федерации:

```text
tag -> [blob]
```

- `tag` — необратимый указатель, вычисленный клиентом;
- `blob` — зашифрованный конверт + метаданные;
- сервер не может расшифровать;
- TTL и квоты;
- запись/чтение через onion.

## Seed/PoW

- эпоха 10–15 секунд;
- комитет федераций публикует commit/reveal;
- seed = H(epoch, commits, reveals);
- PoW = H(seed, message_id, recipient, nonce) < target;
- сложность адаптивная;
- PoW не заменяет членство в федерации и не защищает от Sybil сам по себе.

## Ошибки и надёжность

- jnet даёт доставку пакетов/сессий, но не гарантирует порядок на уровне
  приложения;
- `junq` использует свои message id, ACK и retry;
- для больших вложений — чанки и resume;
- для direct-режима — таймаут и fallback в федерацию.

## Тестируемость

- `junq_transport_loopback` — два клиента в одном процессе;
- детерминированные часы;
- тестовый beacon с фиксированными reveal;
- фейковый blind storage в памяти;
- property-тесты на onion-слои и replay.
