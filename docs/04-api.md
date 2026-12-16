# 04 — Proposed C API

Черновик. Имена и сигнатуры можно менять до первого стабильного релиза.

## Транспорт

```c
typedef struct junq_transport junq_transport;

typedef struct junq_transport_ops {
    int (*send)(void *ctx, const uint8_t dst_id[32],
                uint32_t channel, const uint8_t *data, size_t len);
    int (*set_recv_cb)(void *ctx,
                       void (*cb)(void *cb_ctx,
                                  const uint8_t src_id[32],
                                  uint32_t channel,
                                  const uint8_t *data, size_t len),
                       void *cb_ctx);
    int (*map_snapshot)(void *ctx, junq_map_entry *out, size_t max);
    void (*destroy)(void *ctx);
} junq_transport_ops;

junq_transport *junq_transport_jnet_new(void *jnet_node);
junq_transport *junq_transport_loopback_new(void);
```

`junq` не знает, jnet это или TCP. Всё, что ниже, работает через
`junq_transport`.

## Клиент

```c
typedef struct junq_client junq_client;

typedef struct junq_client_config {
    const char *identity_path;
    const char *passphrase;
    const uint8_t **bootstrap;   /* node ids */
    size_t bootstrap_count;
    junq_transport *transport;   /* borrowed */
    uint32_t flags;
} junq_client_config;

typedef struct junq_callbacks {
    void (*on_message)(void *ctx, const junq_message *msg);
    void (*on_receipt)(void *ctx, const uint8_t message_id[32], int status);
    void (*on_map)(void *ctx, const junq_map_entry *entry);
    void (*on_error)(void *ctx, int code, const char *text);
} junq_callbacks;

junq_status junq_client_new(const junq_client_config *cfg,
                            const junq_callbacks *cb, void *ctx,
                            junq_client **out);
void junq_client_free(junq_client *c);
junq_status junq_client_start(junq_client *c);
junq_status junq_client_stop(junq_client *c);
junq_status junq_client_tick(junq_client *c, uint64_t now_ms);
```

## Отправка/приём

```c
typedef struct junq_send_opts {
    int want_receipt;
    int allow_store;      /* fallback в федерацию */
    uint64_t ttl_ms;
    uint32_t pow_target;
} junq_send_opts;

junq_status junq_send(junq_client *c,
                      const uint8_t recipient_id[32],
                      const uint8_t *data, size_t len,
                      const junq_send_opts *opts,
                      uint8_t message_id[32]);

/* callback on_message отдаёт расшифрованный payload */
```

## Контакты и федерации

```c
junq_status junq_contact_add(junq_client *c, const uint8_t id[32],
                             const char *name);
size_t junq_contact_list(junq_client *c, junq_contact *out, size_t max);

junq_status junq_federation_add(junq_client *c,
                                const junq_federation_desc *desc);
size_t junq_federation_list(junq_client *c,
                            junq_federation_desc *out, size_t max);
```

## Карта сети

```c
typedef struct junq_map_entry {
    uint8_t node_id[32];
    uint8_t ipv6[16];
    uint64_t coords[32];
    size_t coords_len;
    uint8_t parent[32];
    uint8_t root[32];
    uint32_t latency_ms;
    uint32_t flags;
    uint64_t last_seen_ms;
} junq_map_entry;

size_t junq_map_snapshot(junq_client *c, junq_map_entry *out, size_t max);
```

`flags`: `CLIENT`, `FEDERATION`, `RELAY`, `STORAGE`, `BEACON`.

## Федерация

```c
typedef struct junq_federation_config {
    const char *identity_path;
    const char *passphrase;
    const char *storage_dir;
    uint64_t storage_max_bytes;
    uint32_t roles;
    junq_transport *transport;
} junq_federation_config;

junq_status junq_federation_new(const junq_federation_config *cfg,
                                junq_federation **out);
junq_status junq_federation_start(junq_federation *f);
junq_status junq_federation_tick(junq_federation *f, uint64_t now_ms);
void junq_federation_free(junq_federation *f);
```

## Blind storage

```c
junq_status junq_store_put(junq_client *c,
                           const uint8_t federation_id[32],
                           const uint8_t tag[32],
                           const uint8_t *blob, size_t len,
                           uint64_t expires_at_ms);

junq_status junq_store_get(junq_client *c,
                           const uint8_t federation_id[32],
                           const uint8_t tag[32],
                           junq_blob_cb cb, void *ctx);
```

## Onion

```c
typedef struct junq_onion_route {
    uint8_t hops[8][32];
    size_t hop_count;
} junq_onion_route;

junq_status junq_onion_send(junq_client *c,
                            const junq_onion_route *route,
                            const uint8_t *payload, size_t len);
```

## Beacon/PoW

```c
typedef struct junq_beacon_epoch {
    uint64_t epoch;
    uint8_t seed[32];
    uint64_t valid_from_ms;
    uint64_t valid_until_ms;
} junq_beacon_epoch;

junq_status junq_beacon_get(junq_client *c, junq_beacon_epoch *out);
junq_status junq_pow_check(const junq_beacon_epoch *e,
                           const uint8_t message_id[32],
                           const uint8_t recipient_id[32],
                           uint64_t nonce, uint32_t target);
```

## Ошибки

```c
typedef enum junq_status {
    JUNQ_OK = 0,
    JUNQ_ERR_INVALID = -1,
    JUNQ_ERR_NOMEM = -2,
    JUNQ_ERR_NOT_FOUND = -3,
    JUNQ_ERR_TIMEOUT = -4,
    JUNQ_ERR_NO_ROUTE = -5,
    JUNQ_ERR_POW = -6,
    JUNQ_ERR_STORAGE = -7,
    JUNQ_ERR_CRYPTO = -8,
    JUNQ_ERR_LIMIT = -9
} junq_status;
```

## Потокобезопасность

MVP: один `junq_client` — один поток/event loop. Все callbacks синхронные,
повторный вход запрещён. Позже — per-thread handles.
