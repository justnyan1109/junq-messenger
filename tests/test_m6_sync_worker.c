#include "junq/beacon.h"
#include "junq/bs_sync_proxy.h"
#include "junq/bs_sync_worker.h"
#include "junq/identity.h"
#include "junq/pow.h"
#include "junq/proxy.h"
#include "junq/proxy_bridge.h"
#include "junq/service.h"
#include "junq/storage.h"
#include "junq/transport.h"

#include <stdlib.h>
#include <string.h>

#include "test.h"

#define NODE_COUNT 2u
#define IDX_A 0u
#define IDX_B 1u
#define RECORD_SIZE 4096u
#define BASE_MS 3600000u
#define NOW_MS (BASE_MS + 30000u)
#define CREATED_AT_MS (BASE_MS + 16000u)
#define HOUR_EPOCH 240u

typedef struct seed_net {
    junq_transport *transports[NODE_COUNT];
    junq_node_id ids[NODE_COUNT];
    size_t self;
} seed_net;

typedef struct node_ctx {
    junq_service *service;
    junq_proxy_bridge *bridge;
    junq_bs_sync_proxy *sync_proxy;
    junq_storage *storage;
    junq_bs_sync_worker *worker;
} node_ctx;

static junq_node_id make_id(uint8_t tag)
{
    junq_node_id id = {{0u}};

    id.bytes[0] = 0xC8u;
    id.bytes[31] = tag;
    return id;
}

static void seed_broadcast(void *ctx, const uint8_t *data, size_t len)
{
    seed_net *net = (seed_net *)ctx;
    size_t i;

    for (i = 0u; i < NODE_COUNT; i++) {
        if (i != net->self) {
            (void)junq_transport_send(net->transports[net->self],
                                      &net->ids[i], JUNQ_CHANNEL_CONTROL, data,
                                      len);
        }
    }
}

static void pump_rounds(junq_transport *transports[NODE_COUNT],
                        uint64_t now_ms, unsigned rounds)
{
    unsigned r;
    size_t i;

    for (r = 0u; r < rounds; r++) {
        for (i = 0u; i < NODE_COUNT; i++) {
            (void)junq_transport_poll(transports[i], now_ms, 64u);
        }
    }
}

static junq_status node_bridge_send(void *ctx, const uint8_t circuit_id[16],
                                    const uint8_t *frame_bytes, size_t len,
                                    uint64_t now_ms)
{
    node_ctx *node = (node_ctx *)ctx;

    if (node == NULL || node->service == NULL) {
        return JUNQ_ERR_STATE;
    }
    return junq_service_circuit_send_reverse(node->service, circuit_id,
                                             frame_bytes, len, now_ms);
}

static void node_on_proxy_frame(void *ctx, const junq_node_id *prev_hop,
                                const uint8_t circuit_id[16],
                                const uint8_t *frame_bytes, size_t len,
                                uint64_t now_ms)
{
    node_ctx *node = (node_ctx *)ctx;

    if (node != NULL && node->bridge != NULL) {
        (void)junq_proxy_bridge_on_proxy_frame(
            node->bridge, prev_hop, circuit_id, frame_bytes, len, now_ms);
    }
}

static void node_on_envelope(void *ctx, const junq_node_id *prev_hop,
                             const uint8_t *envelope, size_t len,
                             uint64_t now_ms)
{
    node_ctx *node = (node_ctx *)ctx;

    (void)prev_hop;
    if (node != NULL && node->worker != NULL) {
        junq_bs_sync_worker_on_envelope(node->worker, envelope, len, now_ms);
    }
}

static void node_on_circuit_ready(void *ctx, const junq_node_id *src,
                                  const uint8_t circuit_id[16],
                                  uint8_t status)
{
    node_ctx *node = (node_ctx *)ctx;

    if (node != NULL && node->worker != NULL) {
        junq_bs_sync_worker_on_circuit_ready(node->worker, src, circuit_id,
                                             status);
    }
}

static void node_on_reverse_circuit(void *ctx, const junq_node_id *prev_hop,
                                    const uint8_t *packet, size_t len,
                                    uint64_t now_ms)
{
    node_ctx *node = (node_ctx *)ctx;

    if (node != NULL && node->worker != NULL) {
        junq_bs_sync_worker_on_reverse_circuit(node->worker, prev_hop, packet,
                                               len, now_ms);
    }
}

int main(void)
{
    junq_loopback_net *net = NULL;
    junq_transport *transports[NODE_COUNT] = {NULL, NULL};
    junq_service *services[NODE_COUNT] = {NULL, NULL};
    junq_identity identities[NODE_COUNT];
    junq_node_id ids[NODE_COUNT];
    junq_identity recipient;
    junq_beacon *beacons[NODE_COUNT] = {NULL, NULL};
    seed_net seed;
    junq_manual_clock manual;
    junq_clock clock;
    junq_storage_params params;
    node_ctx nodes[NODE_COUNT];
    junq_proxy_bridge_config bridge_config;
    junq_bs_sync_proxy_config sync_config;
    junq_proxy_target target;
    junq_bs_sync_worker_config worker_config;
    junq_bs_sync_worker_peer_config peer_config;
    junq_service_config service_config;
    uint8_t seed_hour[JUNQ_HASH_SIZE];
    uint8_t record[RECORD_SIZE];
    uint8_t out[RECORD_SIZE];
    size_t record_len = 0u;
    size_t out_len = 0u;
    uint32_t col = 0u;
    size_t i;
    unsigned iter;
    int fallback = -1;
    int synced = 0;
    static const uint8_t salt[] = "sync-worker-salt";
    static const uint8_t message[] = "sync-worker-global-message";

    memset(identities, 0, sizeof(identities));
    memset(&seed, 0, sizeof(seed));
    memset(nodes, 0, sizeof(nodes));
    memset(&recipient, 0, sizeof(recipient));
    JUNQ_TEST_CHECK_EQ(junq_crypto_init(), JUNQ_OK);
    net = junq_loopback_net_new(4u);
    JUNQ_TEST_CHECK(net != NULL);
    if (net == NULL) {
        return junq_test_finish("test_m6_sync_worker");
    }
    junq_manual_clock_init(&manual, 0u);
    JUNQ_TEST_CHECK_EQ(junq_manual_clock_as_clock(&manual, &clock), JUNQ_OK);

    for (i = 0u; i < NODE_COUNT; i++) {
        junq_beacon_config bc;

        JUNQ_TEST_CHECK_EQ(junq_identity_generate(&identities[i]), JUNQ_OK);
        ids[i] = make_id((uint8_t)(0x50u + i));
        transports[i] =
            junq_loopback_transport_new(net, &ids[i], JUNQ_ROLE_RELAY);
        JUNQ_TEST_CHECK(transports[i] != NULL);
        if (transports[i] == NULL) {
            goto cleanup;
        }
        seed.transports[i] = transports[i];
        seed.ids[i] = ids[i];
        JUNQ_TEST_CHECK_EQ(junq_beacon_config_default(&ids[i], &bc),
                           JUNQ_OK);
        bc.identity = &identities[i];
        bc.epoch_ms = 15000u;
        bc.threshold = 2u;
        bc.max_participants = 2u;
        seed.self = i;
        beacons[i] = junq_beacon_new(&bc, seed_broadcast, &seed);
        JUNQ_TEST_CHECK(beacons[i] != NULL);
        if (beacons[i] == NULL) {
            goto cleanup;
        }
    }
    JUNQ_TEST_CHECK_EQ(junq_identity_generate(&recipient), JUNQ_OK);

    junq_storage_params_default(&params);
    params.column_count = 8u;
    params.rows_per_column = 4u;
    params.record_size = RECORD_SIZE;
    params.pow_params_id = JUNQ_POW_PARAMS_TEST;
    params.min_pow_difficulty = 0u;
    params.max_pow_difficulty = 8u;
    JUNQ_TEST_CHECK_EQ(junq_storage_params_validate(&params), JUNQ_OK);
    for (i = 0u; i < NODE_COUNT; i++) {
        nodes[i].storage = junq_storage_new(&params);
        JUNQ_TEST_CHECK(nodes[i].storage != NULL);
        if (nodes[i].storage == NULL) {
            goto cleanup;
        }
    }

    /* A: federation node with sync origin serving its BS-global. */
    memset(&bridge_config, 0, sizeof(bridge_config));
    bridge_config.send = node_bridge_send;
    bridge_config.ctx = &nodes[IDX_A];
    nodes[IDX_A].bridge = junq_proxy_bridge_new(&bridge_config);
    JUNQ_TEST_CHECK(nodes[IDX_A].bridge != NULL);
    if (nodes[IDX_A].bridge == NULL) {
        goto cleanup;
    }
    memset(&sync_config, 0, sizeof(sync_config));
    sync_config.storage = nodes[IDX_A].storage;
    sync_config.send = junq_proxy_bridge_send_reply;
    sync_config.ctx = nodes[IDX_A].bridge;
    nodes[IDX_A].sync_proxy = junq_bs_sync_proxy_new(&sync_config);
    JUNQ_TEST_CHECK(nodes[IDX_A].sync_proxy != NULL);
    if (nodes[IDX_A].sync_proxy == NULL) {
        goto cleanup;
    }
    memset(&target, 0, sizeof(target));
    target.type = (uint8_t)JUNQ_PROXY_TARGET_CUSTOM;
    memcpy(target.federation_id, ids[IDX_A].bytes,
           sizeof(target.federation_id));
    memcpy(target.target_id, ids[IDX_A].bytes, sizeof(target.target_id));
    JUNQ_TEST_CHECK_EQ(junq_proxy_registry_add(
                           junq_proxy_bridge_registry(nodes[IDX_A].bridge),
                           &target, junq_bs_sync_proxy_on_frame,
                           nodes[IDX_A].sync_proxy),
                       JUNQ_OK);

    for (i = 0u; i < NODE_COUNT; i++) {
        memset(&service_config, 0, sizeof(service_config));
        service_config.identity = &identities[i];
        service_config.transport = transports[i];
        service_config.roles = JUNQ_ROLE_RELAY;
        service_config.require_pow = 0;
        service_config.beacon = beacons[i];
        service_config.clock = clock;
        service_config.disable_forward_delay = 1;
        if (i == IDX_A) {
            service_config.on_proxy_frame = node_on_proxy_frame;
        } else {
            service_config.on_envelope = node_on_envelope;
            service_config.on_circuit_ready = node_on_circuit_ready;
            service_config.on_reverse_circuit = node_on_reverse_circuit;
        }
        service_config.ctx = &nodes[i];
        services[i] = junq_service_new(&service_config);
        JUNQ_TEST_CHECK(services[i] != NULL);
        if (services[i] == NULL) {
            goto cleanup;
        }
        nodes[i].service = services[i];
    }

    {
        static const uint64_t offsets[5] = {0u, 7500u, 15000u, 22500u,
                                            30000u};

        for (i = 0u; i < 5u; i++) {
            uint64_t t = BASE_MS + offsets[i];

            junq_manual_clock_set(&manual, t);
            for (size_t k = 0u; k < NODE_COUNT; k++) {
                seed.self = k;
                JUNQ_TEST_CHECK_EQ(junq_beacon_tick(beacons[k], t), JUNQ_OK);
            }
            pump_rounds(transports, t, 16u);
        }
    }
    JUNQ_TEST_CHECK_EQ(junq_beacon_history_count(beacons[IDX_A]) >= 2u, 1);
    JUNQ_TEST_CHECK_EQ(junq_beacon_history_count(beacons[IDX_B]) >= 2u, 1);
    {
        junq_seedchain_entry ea;
        junq_seedchain_entry eb;

        JUNQ_TEST_CHECK_EQ(junq_beacon_history_entry(beacons[IDX_A], 0u, &ea),
                           JUNQ_OK);
        JUNQ_TEST_CHECK_EQ(junq_beacon_history_entry(beacons[IDX_B], 0u, &eb),
                           JUNQ_OK);
        JUNQ_TEST_CHECK_EQ(ea.epoch, HOUR_EPOCH);
        JUNQ_TEST_CHECK_EQ(eb.epoch, HOUR_EPOCH);
        JUNQ_TEST_CHECK(memcmp(ea.seed, eb.seed, sizeof(ea.seed)) == 0);
    }
    JUNQ_TEST_CHECK_EQ(junq_beacon_seed_for_epoch(beacons[IDX_A], HOUR_EPOCH,
                                                  seed_hour, &fallback),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(fallback, 0);

    JUNQ_TEST_CHECK_EQ(junq_storage_column_for_salt(
                           &params, seed_hour, salt, sizeof(salt) - 1u, &col),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_storage_record_seal(
                           &params, seed_hour, CREATED_AT_MS, 0u, 0u,
                           recipient.kem_pk, message, sizeof(message) - 1u,
                           record, sizeof(record), &record_len),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_storage_put(nodes[IDX_A].storage, col, record,
                                        RECORD_SIZE, seed_hour, NOW_MS),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_storage_column_count(nodes[IDX_A].storage, 0u,
                                                 col),
                       1u);
    JUNQ_TEST_CHECK_EQ(junq_storage_column_count(nodes[IDX_B].storage, 0u,
                                                 col),
                       0u);

    /* B: worker pulls A's BS-global via its own onion circuit + JSY1. */
    memset(&worker_config, 0, sizeof(worker_config));
    memset(&peer_config, 0, sizeof(peer_config));
    peer_config.node_id = ids[IDX_A];
    {
        junq_policy policy;
        const uint8_t *kem_pk;
        size_t kem_pk_len = 0u;

        junq_policy_default(&policy);
        kem_pk = junq_identity_kem_pk_for(&identities[IDX_A],
                                          policy.onion_kem, &kem_pk_len);
        JUNQ_TEST_CHECK(kem_pk != NULL);
        if (kem_pk == NULL || kem_pk_len > sizeof(peer_config.kem_pk)) {
            goto cleanup;
        }
        memcpy(peer_config.kem_pk, kem_pk, kem_pk_len);
        peer_config.kem_pk_len = kem_pk_len;
    }
    worker_config.identity = &identities[IDX_B];
    worker_config.transport = transports[IDX_B];
    worker_config.beacon = beacons[IDX_B];
    worker_config.storage = nodes[IDX_B].storage;
    worker_config.peers = &peer_config;
    worker_config.peer_count = 1u;
    worker_config.interval_ms = 1000u;
    worker_config.column_count = params.column_count;
    nodes[IDX_B].worker = junq_bs_sync_worker_new(&worker_config);
    JUNQ_TEST_CHECK(nodes[IDX_B].worker != NULL);
    if (nodes[IDX_B].worker == NULL) {
        goto cleanup;
    }
    JUNQ_TEST_CHECK(junq_bs_sync_worker_stats_get(NULL) == NULL);

    for (iter = 0u; iter < 3000u; iter++) {
        junq_bs_sync_worker_tick(nodes[IDX_B].worker, NOW_MS);
        pump_rounds(transports, NOW_MS, 4u);
        if (junq_storage_column_count(nodes[IDX_B].storage, 0u, col) == 1u &&
            junq_bs_sync_worker_stats_get(nodes[IDX_B].worker)
                    ->records_inserted >= 1u) {
            synced = 1;
            break;
        }
    }
    JUNQ_TEST_CHECK(synced);
    JUNQ_TEST_CHECK_EQ(junq_storage_column_count(nodes[IDX_B].storage, 0u,
                                                 col),
                       1u);
    {
        const junq_bs_sync_worker_stats *stats =
            junq_bs_sync_worker_stats_get(nodes[IDX_B].worker);

        JUNQ_TEST_CHECK(stats != NULL);
        if (stats != NULL) {
            JUNQ_TEST_CHECK(stats->circuits_opened >= 1u);
            JUNQ_TEST_CHECK(stats->columns_done >= 1u);
            JUNQ_TEST_CHECK(stats->records_inserted >= 1u);
        }
    }
    {
        size_t count = 0u;
        size_t record_size = 0u;

        JUNQ_TEST_CHECK_EQ(junq_storage_get_column(
                               nodes[IDX_B].storage, 0u, col, out, sizeof(out),
                               &count, &record_size),
                           JUNQ_OK);
        JUNQ_TEST_CHECK_EQ(count, 1u);
        JUNQ_TEST_CHECK_EQ(record_size, (size_t)RECORD_SIZE);
        {
            uint8_t plain[128];
            size_t plain_len = 0u;

            JUNQ_TEST_CHECK_EQ(junq_storage_record_open(
                                   &recipient, out, RECORD_SIZE, plain,
                                   sizeof(plain), &plain_len, NULL),
                               JUNQ_OK);
            JUNQ_TEST_CHECK_EQ(plain_len, sizeof(message) - 1u);
            JUNQ_TEST_CHECK(memcmp(plain, message,
                                   sizeof(message) - 1u) == 0);
        }
    }
    (void)out_len;

cleanup:
    for (i = 0u; i < NODE_COUNT; i++) {
        if (nodes[i].worker != NULL) {
            junq_bs_sync_worker_free(nodes[i].worker);
        }
    }
    for (i = NODE_COUNT; i-- > 0u;) {
        junq_service_free(services[i]);
        services[i] = NULL;
    }
    junq_bs_sync_proxy_free(nodes[IDX_A].sync_proxy);
    junq_proxy_bridge_free(nodes[IDX_A].bridge);
    for (i = 0u; i < NODE_COUNT; i++) {
        junq_storage_free(nodes[i].storage);
    }
    for (i = NODE_COUNT; i-- > 0u;) {
        junq_transport_destroy(transports[i]);
        transports[i] = NULL;
    }
    for (i = 0u; i < NODE_COUNT; i++) {
        junq_beacon_free(beacons[i]);
        junq_identity_clear(&identities[i]);
    }
    junq_identity_clear(&recipient);
    junq_loopback_net_free(net);
    return junq_test_finish("test_m6_sync_worker");
}
