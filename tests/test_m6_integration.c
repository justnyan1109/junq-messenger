#include "junq/beacon.h"
#include "junq/blind.h"
#include "junq/circuit.h"
#include "junq/client.h"
#include "junq/envelope.h"
#include "junq/identity.h"
#include "junq/pow.h"
#include "junq/proxy.h"
#include "junq/proxy_bridge.h"
#include "junq/seed_history.h"
#include "junq/seedchain.h"
#include "junq/service.h"
#include "junq/storage.h"
#include "junq/transport.h"

#include <stdlib.h>
#include <string.h>

#include "test.h"

#define NODE_COUNT 3u
#define IDX_C 0u
#define IDX_R 1u
#define IDX_N 2u
#define MAX_REVERSE 64u
#define RECORD_SIZE 4096u
#define SESSION_HISTORY 41u
#define SESSION_BS_LOCAL 42u
#define SESSION_BS_GLOBAL 43u
#define BASE_MS 3600000u
#define NOW_MS (BASE_MS + 30000u)
#define CREATED_AT_MS (BASE_MS + 16000u)

typedef struct client_ctx {
    junq_circuit *circuit;
    junq_identity identity;
    unsigned ready_acks;
    unsigned bad_reverse;
    uint8_t payloads[MAX_REVERSE][JUNQ_PROXY_MAX_PAYLOAD];
    size_t payload_len[MAX_REVERSE];
    uint8_t flags[MAX_REVERSE];
    size_t count;
} client_ctx;

typedef struct cover_send_ctx {
    junq_client *client;
    junq_circuit *circuit;
    unsigned sent;
} cover_send_ctx;

static junq_status cover_send_fn(void *ctx, const uint8_t *frame, size_t len,
                                 uint64_t now_ms)
{
    cover_send_ctx *send = (cover_send_ctx *)ctx;
    junq_status status;

    if (send == NULL || send->client == NULL || send->circuit == NULL) {
        return JUNQ_ERR_INVALID;
    }
    status = junq_circuit_send_proxy(send->client, send->circuit, frame, len,
                                     now_ms);
    if (status == JUNQ_OK) {
        send->sent++;
    }
    return status;
}

typedef struct node_ctx {
    junq_service *service;
    junq_proxy_bridge *bridge;
    junq_proxy_bridge *proxy_bridge;
    junq_blind_service *bs_local;
    junq_blind_service *bs_global;
    junq_seed_history *seed_history;
    junq_storage *bs_local_storage;
    junq_storage *bs_global_storage;
} node_ctx;

static junq_node_id make_id(uint8_t tag)
{
    junq_node_id id = {{0u}};

    id.bytes[0] = 0xC6u;
    id.bytes[31] = tag;
    return id;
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

static void on_ack_envelope(void *ctx, const junq_node_id *prev_hop,
                            const uint8_t *envelope, size_t len,
                            uint64_t now_ms)
{
    client_ctx *client = (client_ctx *)ctx;
    junq_envelope_info info;
    uint8_t payload[128];
    size_t payload_len = 0u;

    (void)prev_hop;
    if (client == NULL || client->circuit == NULL || envelope == NULL) {
        return;
    }
    if (junq_envelope_open(&client->identity, &client->identity, envelope,
                           len, now_ms, payload, sizeof(payload),
                           &payload_len, &info) == JUNQ_OK &&
        info.type == JUNQ_ENVELOPE_CONTROL &&
        payload_len == JUNQ_CIRCUIT_ID_SIZE &&
        memcmp(payload, client->circuit->circuit_id,
               JUNQ_CIRCUIT_ID_SIZE) == 0) {
        client->circuit->ready = 1;
        client->ready_acks++;
    }
}

static void on_circuit_ready(void *ctx, const junq_node_id *src,
                             const uint8_t circuit_id[16], uint8_t status)
{
    client_ctx *client = (client_ctx *)ctx;

    (void)src;
    if (client != NULL && client->circuit != NULL && status == 1u &&
        memcmp(circuit_id, client->circuit->circuit_id,
               JUNQ_CIRCUIT_ID_SIZE) == 0) {
        client->circuit->ready = 1;
        client->ready_acks++;
    }
}

static void on_reverse_circuit(void *ctx, const junq_node_id *prev_hop,
                               const uint8_t *packet, size_t len,
                               uint64_t now_ms)
{
    client_ctx *client = (client_ctx *)ctx;
    uint8_t payload[JUNQ_PROXY_FRAME_MAX];
    size_t payload_len = 0u;
    junq_proxy_frame frame;
    size_t consumed = 0u;

    (void)prev_hop;
    (void)now_ms;
    if (client == NULL || client->circuit == NULL || packet == NULL ||
        len == 0u) {
        return;
    }
    if (junq_circuit_reverse_open(client->circuit, packet, len, payload,
                                  sizeof(payload),
                                  &payload_len) != JUNQ_OK ||
        junq_proxy_frame_decode(payload, payload_len, &frame, &consumed) !=
            JUNQ_OK ||
        frame.type != (uint8_t)JUNQ_PROXY_FRAME_DATA ||
        frame.payload_len > JUNQ_PROXY_MAX_PAYLOAD ||
        client->count >= MAX_REVERSE) {
        client->bad_reverse++;
        return;
    }
    memcpy(client->payloads[client->count], frame.payload,
           frame.payload_len);
    client->payload_len[client->count] = frame.payload_len;
    client->flags[client->count] = frame.flags;
    client->count++;
}

static junq_status bridge_send(void *ctx, const uint8_t circuit_id[16],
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

static void on_node_proxy_frame(void *ctx, const junq_node_id *prev_hop,
                                const uint8_t circuit_id[16],
                                const uint8_t *frame_bytes, size_t len,
                                uint64_t now_ms)
{
    node_ctx *node = (node_ctx *)ctx;

    if (node == NULL || node->proxy_bridge == NULL) {
        return;
    }
    (void)junq_proxy_bridge_on_proxy_frame(
        node->proxy_bridge, prev_hop, circuit_id, frame_bytes, len, now_ms);
}

static junq_status send_proxy_data(junq_client *client,
                                   junq_circuit *circuit,
                                   uint32_t stream_id, uint64_t seq,
                                   const uint8_t *payload, size_t len,
                                   uint64_t now_ms)
{
    uint8_t frame_buf[JUNQ_PROXY_FRAME_MAX];
    size_t frame_len = 0u;
    junq_proxy_frame frame;
    junq_status status;

    memset(&frame, 0, sizeof(frame));
    frame.type = JUNQ_PROXY_FRAME_DATA;
    frame.stream_id = stream_id;
    frame.seq = seq;
    frame.payload = payload;
    frame.payload_len = len;
    status = junq_proxy_frame_encode_padded(&frame, frame_buf,
                                            sizeof(frame_buf), &frame_len);
    if (status != JUNQ_OK) {
        return status;
    }
    return junq_circuit_send_proxy(client, circuit, frame_buf, frame_len,
                                   now_ms);
}

static junq_status send_open(junq_client *client, junq_circuit *circuit,
                             uint32_t stream_id,
                             const junq_proxy_target *target,
                             uint64_t now_ms)
{
    uint8_t target_buf[JUNQ_PROXY_TARGET_MAX];
    uint8_t frame_buf[JUNQ_PROXY_FRAME_MAX];
    size_t target_len = 0u;
    size_t frame_len = 0u;
    junq_proxy_frame frame;
    junq_status status;

    status = junq_proxy_target_encode(target, target_buf, sizeof(target_buf),
                                      &target_len);
    if (status != JUNQ_OK) {
        return status;
    }
    memset(&frame, 0, sizeof(frame));
    frame.type = JUNQ_PROXY_FRAME_OPEN;
    frame.stream_id = stream_id;
    frame.payload = target_buf;
    frame.payload_len = target_len;
    status = junq_proxy_frame_encode_padded(&frame, frame_buf,
                                            sizeof(frame_buf), &frame_len);
    if (status != JUNQ_OK) {
        return status;
    }
    return junq_circuit_send_proxy(client, circuit, frame_buf, frame_len,
                                   now_ms);
}

static junq_status send_blind_msg(junq_client *client, junq_circuit *circuit,
                                  uint32_t stream_id, const junq_blind_msg *msg,
                                  const uint8_t *payload, size_t payload_len,
                                  uint64_t seq, uint64_t now_ms)
{
    uint8_t app_buf[JUNQ_PROXY_MAX_PAYLOAD];
    size_t app_len = 0u;
    junq_status status;

    status = junq_blind_msg_encode(msg, payload, payload_len, app_buf,
                                   sizeof(app_buf), &app_len);
    if (status != JUNQ_OK) {
        return status;
    }
    return send_proxy_data(client, circuit, stream_id, seq, app_buf, app_len,
                           now_ms);
}

int main(void)
{
    junq_loopback_net *net = NULL;
    junq_transport *transports[NODE_COUNT] = {NULL, NULL, NULL};
    junq_service *services[NODE_COUNT] = {NULL, NULL, NULL};
    junq_beacon *beacons[NODE_COUNT] = {NULL, NULL, NULL};
    junq_identity identities[NODE_COUNT];
    junq_node_id ids[NODE_COUNT];
    junq_manual_clock manual;
    junq_clock clock;
    client_ctx cctx;
    node_ctx nctx;
    junq_proxy_bridge_config bridge_config;
    junq_blind_service_config bsc;
    junq_seed_history_config shc;
    junq_storage_params params;
    junq_proxy_target target;
    junq_policy policy;
    junq_client_config client_config;
    junq_client *client = NULL;
    junq_circuit circuit;
    junq_onion_route route;
    junq_seed_history_request request;
    junq_seedchain_entry history[8];
    junq_seedchain_checkpoint checkpoint;
    junq_seedchain_allowlist_entry allowlist[1];
    uint8_t req_bytes[JUNQ_SEED_HISTORY_REQ_SIZE];
    uint8_t history_bytes[65536];
    size_t history_len = 0u;
    size_t history_count = 0u;
    uint8_t seed_hour[JUNQ_HASH_SIZE];
    uint8_t record[RECORD_SIZE];
    uint8_t out_records[RECORD_SIZE * 4u];
    size_t record_len = 0u;
    size_t out_total = 0u;
    uint8_t opened[128];
    size_t opened_len = 0u;
    uint32_t col = 0u;
    uint32_t chunk_count;
    uint64_t seq = 1u;
    size_t i;
    unsigned chunk;
    static const uint8_t salt[] = "m6-integration-salt";
    static const uint8_t message[] = "m6-blind-storage-message";

    memset(&cctx, 0, sizeof(cctx));
    memset(&nctx, 0, sizeof(nctx));
    memset(&target, 0, sizeof(target));
    memset(&circuit, 0, sizeof(circuit));
    memset(&route, 0, sizeof(route));
    memset(&checkpoint, 0, sizeof(checkpoint));
    JUNQ_TEST_CHECK_EQ(junq_crypto_init(), JUNQ_OK);
    net = junq_loopback_net_new(8u);
    JUNQ_TEST_CHECK(net != NULL);
    if (net == NULL) {
        return junq_test_finish("test_m6_integration");
    }
    junq_manual_clock_init(&manual, 0u);
    JUNQ_TEST_CHECK_EQ(junq_manual_clock_as_clock(&manual, &clock), JUNQ_OK);

    for (i = 0u; i < NODE_COUNT; i++) {
        junq_beacon_config bc;
        junq_role_flags roles =
            (i == IDX_C) ? JUNQ_ROLE_CLIENT : JUNQ_ROLE_RELAY;

        JUNQ_TEST_CHECK_EQ(junq_identity_generate(&identities[i]), JUNQ_OK);
        ids[i] = make_id((uint8_t)(0x30u + i));
        transports[i] = junq_loopback_transport_new(net, &ids[i], roles);
        JUNQ_TEST_CHECK(transports[i] != NULL);
        if (transports[i] == NULL) {
            goto cleanup;
        }
        JUNQ_TEST_CHECK_EQ(junq_beacon_config_default(&ids[i], &bc),
                           JUNQ_OK);
        bc.identity = &identities[i];
        bc.epoch_ms = 15000u;
        bc.threshold = 1u;
        bc.max_participants = 1u;
        beacons[i] = junq_beacon_new(&bc, NULL, NULL);
        JUNQ_TEST_CHECK(beacons[i] != NULL);
        if (beacons[i] == NULL) {
            goto cleanup;
        }
    }

    /* Tick all beacons across two 15s epochs aligned to hour 1 (epoch 240). */
    {
        static const uint64_t offsets[5] = {0u, 7500u, 15000u, 22500u,
                                            30000u};

        for (chunk = 0u; chunk < 5u; chunk++) {
            uint64_t t = BASE_MS + offsets[chunk];

            junq_manual_clock_set(&manual, t);
            for (i = 0u; i < NODE_COUNT; i++) {
                JUNQ_TEST_CHECK_EQ(junq_beacon_tick(beacons[i], t),
                                   JUNQ_OK);
            }
        }
    }
    JUNQ_TEST_CHECK_EQ(junq_beacon_history_count(beacons[IDX_N]) >= 2u, 1);

    /* Node N: storage local/global, bridge, seed-history origin. */
    params = (junq_storage_params){0};
    junq_storage_params_default(&params);
    params.column_count = 8u;
    params.rows_per_column = 4u;
    params.record_size = RECORD_SIZE;
    params.pow_params_id = JUNQ_POW_PARAMS_TEST;
    params.min_pow_difficulty = 0u;
    params.max_pow_difficulty = 8u;
    JUNQ_TEST_CHECK_EQ(junq_storage_params_validate(&params), JUNQ_OK);
    nctx.bs_local_storage = junq_storage_new(&params);
    nctx.bs_global_storage = junq_storage_new(&params);
    JUNQ_TEST_CHECK(nctx.bs_local_storage != NULL &&
                    nctx.bs_global_storage != NULL);
    if (nctx.bs_local_storage == NULL || nctx.bs_global_storage == NULL) {
        goto cleanup;
    }
    memset(&bridge_config, 0, sizeof(bridge_config));
    bridge_config.send = bridge_send;
    bridge_config.ctx = &nctx;
    nctx.proxy_bridge = junq_proxy_bridge_new(&bridge_config);
    JUNQ_TEST_CHECK(nctx.proxy_bridge != NULL);
    if (nctx.proxy_bridge == NULL) {
        goto cleanup;
    }
    memset(&bsc, 0, sizeof(bsc));
    bsc.beacon = beacons[IDX_N];
    bsc.send = junq_proxy_bridge_send_reply;
    bsc.ctx = nctx.proxy_bridge;
    bsc.storage = nctx.bs_local_storage;
    nctx.bs_local = junq_blind_service_new(&bsc);
    bsc.storage = nctx.bs_global_storage;
    nctx.bs_global = junq_blind_service_new(&bsc);
    nctx.seed_history =
        (junq_seed_history *)calloc(1u, sizeof(*nctx.seed_history));
    memset(&shc, 0, sizeof(shc));
    shc.beacon = beacons[IDX_N];
    shc.identity = &identities[IDX_N];
    shc.node_id = &ids[IDX_N];
    shc.send = junq_proxy_bridge_send_reply;
    shc.ctx = nctx.proxy_bridge;
    JUNQ_TEST_CHECK(nctx.bs_local != NULL && nctx.bs_global != NULL &&
                    nctx.seed_history != NULL);
    if (nctx.bs_local == NULL || nctx.bs_global == NULL ||
        nctx.seed_history == NULL ||
        junq_seed_history_init(nctx.seed_history, &shc) != JUNQ_OK) {
        goto cleanup;
    }
    memset(&target, 0, sizeof(target));
    memcpy(target.federation_id, ids[IDX_N].bytes,
           sizeof(target.federation_id));
    memcpy(target.target_id, ids[IDX_N].bytes, sizeof(target.target_id));
    target.type = (uint8_t)JUNQ_PROXY_TARGET_BS_LOCAL;
    JUNQ_TEST_CHECK_EQ(junq_proxy_registry_add(
                           junq_proxy_bridge_registry(nctx.proxy_bridge),
                           &target, junq_blind_service_on_frame,
                           nctx.bs_local),
                       JUNQ_OK);
    target.type = (uint8_t)JUNQ_PROXY_TARGET_BS_GLOBAL;
    JUNQ_TEST_CHECK_EQ(junq_proxy_registry_add(
                           junq_proxy_bridge_registry(nctx.proxy_bridge),
                           &target, junq_blind_service_on_frame,
                           nctx.bs_global),
                       JUNQ_OK);
    target.type = (uint8_t)JUNQ_PROXY_TARGET_FEDERATION_SERVICE;
    JUNQ_TEST_CHECK_EQ(junq_proxy_registry_add(
                           junq_proxy_bridge_registry(nctx.proxy_bridge),
                           &target, junq_seed_history_on_frame,
                           nctx.seed_history),
                       JUNQ_OK);

    /* Services: client C, entry relay R, federation node N. */
    for (i = 0u; i < NODE_COUNT; i++) {
        junq_service_config config;

        memset(&config, 0, sizeof(config));
        config.identity = &identities[i];
        config.transport = transports[i];
        config.roles = (i == IDX_C) ? JUNQ_ROLE_CLIENT : JUNQ_ROLE_RELAY;
        config.beacon = beacons[i];
        config.clock = clock;
        config.disable_forward_delay = 1;
        config.pow_params_id = JUNQ_POW_PARAMS_TEST;
        if (i == IDX_C) {
            config.require_pow = 0;
            config.on_envelope = on_ack_envelope;
            config.on_circuit_ready = on_circuit_ready;
            config.on_reverse_circuit = on_reverse_circuit;
            config.ctx = &cctx;
        } else if (i == IDX_R) {
            config.require_pow = 0;
        } else {
            config.require_pow = 0;
            config.on_proxy_frame = on_node_proxy_frame;
            config.ctx = &nctx;
            config.trusted_entry.enabled = 1;
            config.trusted_entry.node_id = ids[IDX_R];
            memcpy(config.trusted_entry.sign_pk, identities[IDX_R].sign_pk,
                   JUNQ_HYBRID_SIGN_PUBLIC_SIZE);
            config.trusted_entry.sign_pk_len =
                JUNQ_HYBRID_SIGN_PUBLIC_SIZE;
        }
        services[i] = junq_service_new(&config);
        JUNQ_TEST_CHECK(services[i] != NULL);
        if (services[i] == NULL) {
            goto cleanup;
        }
    }
    nctx.service = services[IDX_N];
    cctx.circuit = &circuit;
    cctx.identity = identities[IDX_C];

    junq_policy_default(&policy);
    policy.hop_count = 2u;
    memset(&client_config, 0, sizeof(client_config));
    client_config.identity = &identities[IDX_C];
    client_config.transport = transports[IDX_C];
    client_config.beacon = beacons[IDX_C];
    client_config.policy = policy;
    client_config.pow_params_id = JUNQ_POW_PARAMS_TEST;
    client_config.ttl_ms = 60000u;
    client = junq_client_new(&client_config);
    JUNQ_TEST_CHECK(client != NULL);
    if (client == NULL) {
        goto cleanup;
    }

    /* Route C -> R -> N. */
    route.hop_count = 2u;
    {
        static const size_t hop_idx[2] = {IDX_R, IDX_N};

        for (i = 0u; i < 2u; i++) {
            const uint8_t *pk = junq_identity_kem_pk_for(
                &identities[hop_idx[i]], policy.onion_kem, &record_len);

            JUNQ_TEST_CHECK(pk != NULL);
            route.hops[i].node_id = ids[hop_idx[i]];
            memcpy(route.hops[i].kem_pk, pk, record_len);
            route.hops[i].kem_pk_len = record_len;
        }
    }
    JUNQ_TEST_CHECK_EQ(junq_circuit_open(client, &route, NOW_MS, &circuit),
                       JUNQ_OK);
    pump_rounds(transports, NOW_MS, 50u);
    JUNQ_TEST_CHECK_EQ(junq_circuit_is_ready(&circuit), 1);
    JUNQ_TEST_CHECK(cctx.ready_acks >= 1u);

    /* 1) Fetch full seed history via FEDERATION_SERVICE over onion proxy. */
    cctx.count = 0u;
    target.type = (uint8_t)JUNQ_PROXY_TARGET_FEDERATION_SERVICE;
    JUNQ_TEST_CHECK_EQ(send_open(client, &circuit, SESSION_HISTORY, &target,
                                 NOW_MS),
                       JUNQ_OK);
    pump_rounds(transports, NOW_MS, 20u);
    memset(&request, 0, sizeof(request));
    JUNQ_TEST_CHECK_EQ(junq_seed_history_request_encode(&request,
                                                        req_bytes),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(send_proxy_data(client, &circuit, SESSION_HISTORY,
                                       seq++, req_bytes, sizeof(req_bytes),
                                       NOW_MS),
                       JUNQ_OK);
    pump_rounds(transports, NOW_MS, 80u);
    JUNQ_TEST_CHECK_EQ(cctx.bad_reverse, 0u);
    JUNQ_TEST_CHECK(cctx.count >= 1u);
    for (i = 0u; i < cctx.count; i++) {
        JUNQ_TEST_CHECK(cctx.flags[i] ==
                        ((i + 1u < cctx.count)
                             ? (uint8_t)JUNQ_PROXY_FRAME_FLAG_MORE
                             : 0u));
        JUNQ_TEST_CHECK(cctx.payload_len[i] <= JUNQ_PROXY_MAX_PAYLOAD);
        if (history_len + cctx.payload_len[i] <= sizeof(history_bytes)) {
            memcpy(history_bytes + history_len, cctx.payloads[i],
                   cctx.payload_len[i]);
            history_len += cctx.payload_len[i];
        }
    }
    JUNQ_TEST_CHECK_EQ(junq_seed_history_response_decode(
                           history_bytes, history_len, history, 8u,
                           &history_count, &checkpoint),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(history_count, 2u);
    JUNQ_TEST_CHECK_EQ(history[0].epoch, 240u);
    JUNQ_TEST_CHECK_EQ(history[1].epoch, 241u);
    memset(allowlist, 0, sizeof(allowlist));
    allowlist[0].node_id = ids[IDX_N];
    memcpy(allowlist[0].sign_pk, identities[IDX_N].sign_pk,
           JUNQ_HYBRID_SIGN_PUBLIC_SIZE);
    JUNQ_TEST_CHECK_EQ(junq_seedchain_verify_history(
                           history, history_count, history[0].epoch,
                           history[0].hash, &checkpoint, allowlist, 1u, 1u),
                       JUNQ_OK);
    memcpy(seed_hour, history[0].seed, sizeof(seed_hour));

    /* 2) Seal a record using fetched seed_hour and PUT to BS-local. */
    params.column_count = 8u;
    params.record_size = RECORD_SIZE;
    JUNQ_TEST_CHECK_EQ(junq_storage_column_for_salt(&params, seed_hour,
                                                    salt, sizeof(salt) - 1u,
                                                    &col),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_storage_record_seal(
                           &params, seed_hour, CREATED_AT_MS, 0u, 0u,
                           identities[IDX_C].kem_pk, message,
                           sizeof(message) - 1u, record, sizeof(record),
                           &record_len),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(record_len, RECORD_SIZE);
    cctx.count = 0u;
    target.type = (uint8_t)JUNQ_PROXY_TARGET_BS_LOCAL;
    JUNQ_TEST_CHECK_EQ(send_open(client, &circuit, SESSION_BS_LOCAL, &target,
                                 NOW_MS),
                       JUNQ_OK);
    pump_rounds(transports, NOW_MS, 20u);
    chunk_count = (RECORD_SIZE + JUNQ_BLIND_MAX_CHUNK - 1u) /
                  JUNQ_BLIND_MAX_CHUNK;
    for (chunk = 0u; chunk < chunk_count; chunk++) {
        junq_blind_msg msg;
        size_t offset = (size_t)chunk * JUNQ_BLIND_MAX_CHUNK;
        size_t len = RECORD_SIZE - offset;

        if (len > JUNQ_BLIND_MAX_CHUNK) {
            len = JUNQ_BLIND_MAX_CHUNK;
        }
        memset(&msg, 0, sizeof(msg));
        msg.op = JUNQ_BLIND_OP_PUT;
        msg.request_id = 5u;
        msg.column = col;
        msg.generation_version = 0u;
        msg.total_len = RECORD_SIZE;
        msg.chunk_index = (uint16_t)chunk;
        msg.chunk_count = (uint16_t)chunk_count;
        JUNQ_TEST_CHECK_EQ(send_blind_msg(
                               client, &circuit, SESSION_BS_LOCAL, &msg,
                               record + offset, len, seq++, NOW_MS),
                           JUNQ_OK);
        pump_rounds(transports, NOW_MS, 20u);
    }
    pump_rounds(transports, NOW_MS, 60u);
    JUNQ_TEST_CHECK_EQ(cctx.bad_reverse, 0u);
    JUNQ_TEST_CHECK_EQ(cctx.count, 1u);
    {
        junq_blind_msg ack;
        const uint8_t *ack_payload = NULL;
        size_t ack_len = 0u;

        JUNQ_TEST_CHECK_EQ(junq_blind_msg_decode(
                               cctx.payloads[0], cctx.payload_len[0], &ack,
                               &ack_payload, &ack_len),
                           JUNQ_OK);
        JUNQ_TEST_CHECK_EQ(ack.op, JUNQ_BLIND_OP_PUT_ACK);
        JUNQ_TEST_CHECK_EQ(ack.request_id, 5u);
        JUNQ_TEST_CHECK_EQ(ack.result, JUNQ_OK);
    }
    JUNQ_TEST_CHECK_EQ(junq_storage_column_count(nctx.bs_local_storage, 0u,
                                                 col),
                       1u);

    /* 3) PUT same record to BS-global and GET_COLUMN over onion proxy. */
    cctx.count = 0u;
    target.type = (uint8_t)JUNQ_PROXY_TARGET_BS_GLOBAL;
    JUNQ_TEST_CHECK_EQ(send_open(client, &circuit, SESSION_BS_GLOBAL, &target,
                                 NOW_MS),
                       JUNQ_OK);
    pump_rounds(transports, NOW_MS, 20u);
    for (chunk = 0u; chunk < chunk_count; chunk++) {
        junq_blind_msg msg;
        size_t offset = (size_t)chunk * JUNQ_BLIND_MAX_CHUNK;
        size_t len = RECORD_SIZE - offset;

        if (len > JUNQ_BLIND_MAX_CHUNK) {
            len = JUNQ_BLIND_MAX_CHUNK;
        }
        memset(&msg, 0, sizeof(msg));
        msg.op = JUNQ_BLIND_OP_PUT;
        msg.request_id = 6u;
        msg.column = col;
        msg.total_len = RECORD_SIZE;
        msg.chunk_index = (uint16_t)chunk;
        msg.chunk_count = (uint16_t)chunk_count;
        JUNQ_TEST_CHECK_EQ(send_blind_msg(
                               client, &circuit, SESSION_BS_GLOBAL, &msg,
                               record + offset, len, seq++, NOW_MS),
                           JUNQ_OK);
        pump_rounds(transports, NOW_MS, 20u);
    }
    pump_rounds(transports, NOW_MS, 60u);
    JUNQ_TEST_CHECK_EQ(cctx.count, 1u);
    JUNQ_TEST_CHECK_EQ(junq_storage_column_count(nctx.bs_global_storage, 0u,
                                                 col),
                       1u);

    cctx.count = 0u;
    {
        junq_blind_msg msg;

        memset(&msg, 0, sizeof(msg));
        msg.op = JUNQ_BLIND_OP_GET_COLUMN;
        msg.request_id = 7u;
        msg.column = col;
        msg.generation_version = 0u;
        JUNQ_TEST_CHECK_EQ(send_blind_msg(client, &circuit, SESSION_BS_GLOBAL,
                                          &msg, NULL, 0u, seq++, NOW_MS),
                           JUNQ_OK);
    }
    pump_rounds(transports, NOW_MS, 100u);
    JUNQ_TEST_CHECK_EQ(cctx.bad_reverse, 0u);
    JUNQ_TEST_CHECK(cctx.count >= 1u);
    out_total = 0u;
    for (i = 0u; i < cctx.count; i++) {
        junq_blind_msg reply;
        const uint8_t *reply_payload = NULL;
        size_t reply_len = 0u;

        JUNQ_TEST_CHECK_EQ(junq_blind_msg_decode(
                               cctx.payloads[i], cctx.payload_len[i],
                               &reply, &reply_payload, &reply_len),
                           JUNQ_OK);
        JUNQ_TEST_CHECK_EQ(reply.op, JUNQ_BLIND_OP_COLUMN_DATA);
        JUNQ_TEST_CHECK_EQ(reply.request_id, 7u);
        JUNQ_TEST_CHECK_EQ(reply.column, col);
        JUNQ_TEST_CHECK_EQ(reply.total_len, RECORD_SIZE);
        JUNQ_TEST_CHECK_EQ(reply.chunk_count, chunk_count);
        JUNQ_TEST_CHECK_EQ(reply.chunk_index, i);
        JUNQ_TEST_CHECK(out_total + reply_len <= sizeof(out_records));
        if (out_total + reply_len <= sizeof(out_records)) {
            memcpy(out_records + out_total, reply_payload, reply_len);
            out_total += reply_len;
        }
    }
    JUNQ_TEST_CHECK_EQ(out_total, RECORD_SIZE);
    JUNQ_TEST_CHECK(memcmp(out_records, record, RECORD_SIZE) == 0);
    JUNQ_TEST_CHECK_EQ(junq_storage_record_open(
                           &identities[IDX_C], out_records, RECORD_SIZE,
                           opened, sizeof(opened), &opened_len, NULL),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(opened_len, sizeof(message) - 1u);
    JUNQ_TEST_CHECK(memcmp(opened, message, sizeof(message) - 1u) == 0);

    /* Proxy COVER scheduler over the real circuit: frames reach the exit
     * service and are dropped with proxy_cover_drops stats, without touching
     * DATA/origin handlers. */
    {
        junq_proxy_cover cover;
        junq_proxy_cover_config cover_config;
        cover_send_ctx cover_ctx;
        const junq_service_stats *stats =
            junq_service_stats_get(services[IDX_N]);
        uint64_t cover_before = (stats != NULL) ? stats->proxy_cover_drops : 0u;
        uint64_t drops_before = (stats != NULL) ? stats->cover_drops : 0u;
        unsigned k;

        memset(&cover_ctx, 0, sizeof(cover_ctx));
        cover_ctx.client = client;
        cover_ctx.circuit = &circuit;
        memset(&cover_config, 0, sizeof(cover_config));
        cover_config.send = cover_send_fn;
        cover_config.ctx = &cover_ctx;
        cover_config.frame_size = JUNQ_PROXY_FRAME_MAX;
        cover_config.interval_ms = 100u;
        cover_config.jitter_ms = 0u;
        JUNQ_TEST_CHECK_EQ(junq_proxy_cover_init(&cover, &cover_config),
                           JUNQ_OK);
        JUNQ_TEST_CHECK_EQ(junq_proxy_cover_tick(&cover, NOW_MS), JUNQ_OK);
        for (k = 1u; k <= 3u; k++) {
            uint64_t t = NOW_MS + (uint64_t)k * 100u;

            JUNQ_TEST_CHECK_EQ(junq_proxy_cover_tick(&cover, t), JUNQ_OK);
            pump_rounds(transports, t, 20u);
        }
        JUNQ_TEST_CHECK_EQ(junq_proxy_cover_sent(&cover), 3u);
        JUNQ_TEST_CHECK_EQ(cover_ctx.sent, 3u);
        stats = junq_service_stats_get(services[IDX_N]);
        JUNQ_TEST_CHECK(stats != NULL);
        if (stats != NULL) {
            JUNQ_TEST_CHECK_EQ(stats->proxy_cover_drops, cover_before + 3u);
            JUNQ_TEST_CHECK(stats->cover_drops >= drops_before + 3u);
            JUNQ_TEST_CHECK(stats->proxy_frames_rx > 0u);
        }
    }

cleanup:
    junq_client_free(client);
    for (i = NODE_COUNT; i-- > 0u;) {
        junq_service_free(services[i]);
        services[i] = NULL;
    }
    junq_blind_service_free(nctx.bs_local);
    junq_blind_service_free(nctx.bs_global);
    free(nctx.seed_history);
    junq_proxy_bridge_free(nctx.proxy_bridge);
    junq_storage_free(nctx.bs_local_storage);
    junq_storage_free(nctx.bs_global_storage);
    for (i = NODE_COUNT; i-- > 0u;) {
        junq_transport_destroy(transports[i]);
        transports[i] = NULL;
    }
    for (i = NODE_COUNT; i-- > 0u;) {
        junq_beacon_free(beacons[i]);
        beacons[i] = NULL;
    }
    for (i = 0u; i < NODE_COUNT; i++) {
        junq_identity_clear(&identities[i]);
    }
    junq_loopback_net_free(net);
    return junq_test_finish("test_m6_integration");
}
