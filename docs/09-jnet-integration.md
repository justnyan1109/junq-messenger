# 09 — What jnet must provide

Это список требований к jnet со стороны `junq`. Пока не реализовано всё,
`junq` может стартовать на loopback/TCP adapter, но основной путь — прямой
API jnet без TUN/SOCKS.

## Приоритет 0 — без этого нет MVP

### 1. Прямой datagram API

Приложению нужен способ отправить произвольный payload узлу сети и получить
payload от узла:

```c
jnet_status jnet_node_send_channel(jnet_node *node,
                                   const jnet_node_id *dst,
                                   jnet_channel channel,
                                   const uint8_t *data, size_t len);

typedef void (*jnet_node_channel_cb)(void *ctx,
                                     const jnet_node_id *src,
                                     jnet_channel channel,
                                     const uint8_t *data, size_t len);
```

Статус: **готово в jnet** (`on_channel_message`, `JNET_CHANNEL_RAW == 0`,
заголовок `JCH1`). Есть `JNET_ERR_NO_ROUTE`, tracked receipts
(`JNET_OK`/`JNET_ERR_TIMEOUT`) и fuzz channel-диспетчера.

### 2. Stream API, похожий на TCP

Для direct-чата, загрузки blob'ов и HTTP-like взаимодействия удобнее stream:

```c
typedef struct jnet_stream jnet_stream;

jnet_status jnet_node_stream_open(jnet_node *node,
                                  const jnet_node_id *dst,
                                  jnet_stream **out);
jnet_status jnet_node_stream_accept(jnet_node *node,
                                    jnet_stream **out);
jnet_status jnet_node_stream_send(jnet_stream *s,
                                  const uint8_t *data, size_t len);
jnet_status jnet_node_stream_recv(jnet_stream *s,
                                  uint8_t *data, size_t cap, size_t *len);
void jnet_node_stream_close(jnet_stream *s);
```

Требования:

- over E2E session, с seq/ACK/retransmit;
- backpressure;
- half-close;
- idle timeout;
- ограниченные буферы;
- не блокирует reactor (события/таймеры);
- работает через multi-hop.

Это **не** заменяет jnet session: stream — надстройка для приложений,
которым нужен ordered byte stream.

Статус: **готова в jnet** (`jnet_node_stream_*`, sliding window 8 × 4 KB,
16 потоков, 64 KB TX/RX). 2-node 40 KB, multi-hop A—B—C 16 KB и idle timeout
проходят. Осталось: более серьёзный congestion control.

### 3. Map/coords API

Приложению нужно видеть сеть, а не только список peers:

```c
typedef struct jnet_map_entry {
    jnet_node_id id;
    uint8_t ipv6[16];
    uint64_t *coords;
    size_t coords_len;
    jnet_node_id parent;
    jnet_node_id root;
    uint32_t latency_ms;
    uint64_t last_seen_ms;
    uint32_t flags; /* peer, federation, relay, storage, beacon */
} jnet_map_entry;

size_t jnet_node_map_snapshot(const jnet_node *node,
                              jnet_map_entry *out, size_t max);
```

Статус: **базовая версия уже есть в jnet** (self, direct links, known ids,
coords, parent/root, latency, IPv6; события ADDED/REMOVED/COORDS/PARENT/
UPDATED с шагом 500 мс). Capabilities теперь есть через
`jnet_node_set_map_flags()`; осталось coord-cache entries.

### 4. Federation capabilities

`junq` должен уметь пометить узел как:

- federation server;
- onion relay;
- blind storage;
- beacon committee member.

Статус: `jnet_node_set_map_flags()` уже есть; это локальная аннотация
карты, не wire-authenticated. `junq` ставит флаги после проверки
подписанного federation descriptor.

Пока это можно держать в `junq`-слое (подписанный descriptor), но jnet
должен отдавать стабильный node id и уметь адресовать его.

## Mixnet primitives in jnet

На стороне jnet уже есть база, которую `junq` может включать по политике:

- `cover_interval_ms` / `cover_size` — случайный cover-трафик direct peer'ам
  по каналу `0xFFFE`; получатель его отбрасывает;
- `jnet_node_send_channel_delayed()` — локальная очередь небольших channel-
  датаграмм с задержкой до отправки (per-hop jitter);
- map snapshot и map events — выбор relay/federation и контроль изменений.

Это не полный mixnet: расписание cover-трафика, padding policy, батчинг и
защита от глобального наблюдателя остаются задачей `junq`. Конкретная
политика — в [13-mixnet-policy.md](13-mixnet-policy.md).

## Приоритет 1 — для onion и offline

### 5. Explicit path / source route

Для onion-маршрута клиенту нужно либо:

- отправлять cell следующему hop'у по node id (достаточно `sendto`);
- либо задать явный path и получить ошибку на конкретном hop'е.

Статус: `jnet_node_send_path()` уже есть: hop list, forwarding на
`JNET_NODE_CHANNEL_PATH`, origin в финальном callback, random relay delay,
а также `send_path_tracked()` с receipt. Multi-hop A—B—C проверен отдельным
`test_node_path`; 1-hop path также проверяется в `test_node_multihop`.

### 6. Delivery status / ACK

Приложению нужен ответ «принято/не принято»:

- `JNET_OK` — поставлено в очередь;
- `JNET_ERR_AGAIN` — backpressure;
- `JNET_ERR_NO_ROUTE`;
- `JNET_ERR_TIMEOUT`;
- опционально `jnet_node_delivery_status(msg_id)`.

Статус: `jnet_node_send_channel_tracked()` уже даёт receipt-callback
(`JNET_OK` или `JNET_ERR_TIMEOUT` через 5 с). `jnet_node_has_route()` и
`JNET_ERR_NO_ROUTE` для channel send уже есть; path send пока без receipt;
stream использует ACK/FIN.

### 7. Replay/duplicate hints

Для onion relay и blind storage полезно знать, что пакет дубликат. Сейчас
это можно делать в `junq` по cell id, но jnet может отдавать
`duplicate` флаг.

## Приоритет 2 — удобство и производительность

- `jnet_node_stats_json()` или готовый API для метрик.
- `jnet_node_set_capabilities()`.
- `jnet_node_ban()`/allow-list на уровне node.
- TCP/UDP/QUIC transport adapters.
- снимок карты без блокировки reactor.

## Что НЕ нужно для messenger

- TUN;
- SOCKS;
- системный роутинг;
- IPv4 NAT;
- exit-узлы (это для обычных приложений).

## Reference points in jnet

Read these first:

- `include/jnet/node.h` — node facade, `jnet_node_send`,
  `on_session_message`, peers, known ids, sessions;
- `src/node/node.c` — E2E queue, fragmentation, session retry, key gossip;
- `src/session/session.c` — AEAD data plane, replay/ratchet;
- `src/route/ironwood/route_iw.c` — coords, path, forwarding, map-adjacent
  state;
- `include/jnet/identity_file.h` — Argon2id identity storage;
- `include/jnet/link.h`, `src/link/link.c` — link AEAD;
- `include/jnet/api.h` — local HTTP/Unix API (not the messenger transport);
- `docs/benchmarks.md` — current performance and 6-hop limits.

Do not reuse the HTTP API for messenger transport. It is a control/status
interface, not a data plane.

## Acceptance для jnet-интеграции

1. Два процесса на loopback без TUN и без root:
   - `stream_open` → `stream_send` → `stream_recv`;
   - datagram `send_channel` → callback.
2. Три процесса A—B—C: stream и datagram через B.
3. Map snapshot содержит A/B/C, coords и parent/root.
4. Onion cell 4 KB проходит A→B→C→D без TUN.
5. Всё работает на Windows и Linux.
