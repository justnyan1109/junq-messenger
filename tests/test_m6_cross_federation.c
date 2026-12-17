#include "junq/beacon.h"
#include "junq/blind.h"
#include "junq/bs_sync_net.h"
#include "junq/bs_sync_proxy.h"
#include "junq/circuit.h"
#include "junq/client.h"
#include "junq/envelope.h"
#include "junq/identity.h"
#include "junq/pow.h"
#include "junq/proxy.h"
#include "junq/proxy_bridge.h"
#include "junq/seed_history.h"
#include "junq/service.h"
#include "junq/storage.h"
#include "junq/transport.h"

#include <stdlib.h>
#include <string.h>

#include "test.h"

#define NODE_COUNT 5u
#define IDX_X 0u
#define IDX_R 1u
#define IDX_A 2u
#define IDX_B 3u
#define IDX_C 4u
#define FED_COUNT 3u
#define RECORD_SIZE 4096u
#define MAX_RESP 64u
#define BASE_MS 3600000u
#define NOW_MS (BASE_MS + 30000u)
#define CREATED_AT_MS (BASE_MS + 16000u)
#define HOUR_EPOCH 240u
#define STREAM_HISTORY 41u
#define STREAM_BS 42u
#define STREAM_SYNC 44u

typedef struct seed_net {
    junq_transport *transports[NODE_COUNT];
    junq_node_id ids[NODE_COUNT];
    size_t self;
} seed_net;

typedef struct client_ctx {
    junq_circuit *circuit;
    junq_identity identity;
    unsigned ready_acks;
    unsigned bad_reverse;
    uint8_t payloads[MAX_RESP][JUNQ_PROXY_MAX_PAYLOAD];
    size_t payload_len[MAX_RESP];
    uint8_t flags[MAX_RESP];
    size_t count;
} client_ctx;

typedef struct fed_ctx {
    size_t node_index;
    junq_proxy_bridge *bridge;
    junq_blind_service *bs_local;
    junq_blind_service *bs_global;
    junq_bs_sync_proxy *bs_sync;
    junq_seed_history *seed_history;
    junq_storage *bs_local_storage;
    junq_storage *bs_global_storage;
    junq_service *service;
} fed_ctx;

typedef struct sync_send_ctx {
    junq_client *client;
    junq_circuit *circuit;
    uint32_t stream_id;
    uint64_t seq;
} sync_send_ctx;

static junq_node_id make_id(uint8_t tag)
{
    junq_node_id id = {{0u}};

    id.bytes[0] = 0xC7u;
    id.bytes[31] = tag;
    return id;
}

static void seed_broadcast(void *ctx, const uint8_t *data, size_t len)
{
    seed_net *net = (seed_net *)ctx;
    size_t i;
    static const size_t members[FED_COUNT] = {IDX_A, IDX_B, IDX_C};

    for (i = 0u; i < FED_COUNT; i++) {
        size_t idx = members[i];

        if (idx != net->self) {
            (void)junq_transport_send(net->transports[net->self],
                                      &net->ids[idx], JUNQ_CHANNEL_CONTROL,
                                      data, len);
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

static void on_ready_envelope(void *ctx, const junq_node_id *prev_hop,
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

static void on_ready_cb(void *ctx, const junq_node_id *src,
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

static void on_reverse(void *ctx, const junq_node_id *prev_hop,
                       const uint8_t *packet, size_t len, uint64_t now_ms)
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
        frame.payload_len > JUNQ_PROXY_MAX_PAYLOAD) {
        client->bad_reverse++;
        return;
    }
    if (client->count >= MAX_RESP) {
        client->bad_reverse++;
        return;
    }
    memcpy(client->payloads[client->count], frame.payload, frame.payload_len);
    client->payload_len[client->count] = frame.payload_len;
    client->flags[client->count] = frame.flags;
    client->count++;
}

static junq_status fed_bridge_send(void *ctx, const uint8_t circuit_id[16],
                                   const uint8_t *frame_bytes, size_t len,
                                   uint64_t now_ms)
{
    fed_ctx *fed = (fed_ctx *)ctx;

    if (fed == NULL || fed->service == NULL) {
        return JUNQ_ERR_STATE;
    }
    return junq_service_circuit_send_reverse(fed->service, circuit_id,
                                             frame_bytes, len, now_ms);
}

static void fed_on_proxy_frame(void *ctx, const junq_node_id *prev_hop,
                               const uint8_t circuit_id[16],
                               const uint8_t *frame_bytes, size_t len,
                               uint64_t now_ms)
{
    fed_ctx *fed = (fed_ctx *)ctx;

    if (fed == NULL || fed->bridge == NULL) {
        return;
    }
    (void)junq_proxy_bridge_on_proxy_frame(
        fed->bridge, prev_hop, circuit_id, frame_bytes, len, now_ms);
}

static void make_target(junq_proxy_target *target, uint8_t type,
                        const junq_node_id *id)
{
    memset(target, 0, sizeof(*target));
    target->type = type;
    memcpy(target->federation_id, id->bytes,
           sizeof(target->federation_id));
    memcpy(target->target_id, id->bytes, sizeof(target->target_id));
}

static junq_status proxy_open(junq_client *client, junq_circuit *circuit,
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
    frame.type = (uint8_t)JUNQ_PROXY_FRAME_OPEN;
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

static junq_status proxy_data(junq_client *client, junq_circuit *circuit,
                              uint32_t stream_id, uint64_t seq,
                              const uint8_t *payload, size_t len,
                              uint64_t now_ms)
{
    uint8_t frame_buf[JUNQ_PROXY_FRAME_MAX];
    size_t frame_len = 0u;
    junq_proxy_frame frame;
    junq_status status;

    memset(&frame, 0, sizeof(frame));
    frame.type = (uint8_t)JUNQ_PROXY_FRAME_DATA;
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

static junq_status proxy_blind(junq_client *client, junq_circuit *circuit,
                               uint32_t stream_id,
                               const junq_blind_msg *msg,
                               const uint8_t *payload, size_t payload_len,
                               uint64_t seq, uint64_t now_ms)
{
    uint8_t app[JUNQ_PROXY_MAX_PAYLOAD];
    size_t app_len = 0u;
    junq_status status;

    status = junq_blind_msg_encode(msg, payload, payload_len, app,
                                   sizeof(app), &app_len);
    if (status != JUNQ_OK) {
        return status;
    }
    return proxy_data(client, circuit, stream_id, seq, app, app_len, now_ms);
}

static int open_circuit(junq_client *client, junq_circuit *circuit,
                        client_ctx *ctx, junq_transport *transports[NODE_COUNT],
                        const junq_node_id *ids, const junq_identity *ids_ids,
                        size_t node_idx, const junq_policy *policy)
{
    junq_onion_route route;
    static const size_t hops[2] = {IDX_R, 0u};
    size_t i;

    memset(&route, 0, sizeof(route));
    memset(circuit, 0, sizeof(*circuit));
    route.hop_count = 2u;
    for (i = 0u; i < 2u; i++) {
        size_t idx = (i == 0u) ? hops[0] : node_idx;
        const uint8_t *pk;
        size_t pk_len = 0u;

        pk = junq_identity_kem_pk_for(&ids_ids[idx], policy->onion_kem,
                                      &pk_len);
        if (pk == NULL || pk_len > sizeof(route.hops[i].kem_pk)) {
            return 0;
        }
        route.hops[i].node_id = ids[idx];
        memcpy(route.hops[i].kem_pk, pk, pk_len);
        route.hops[i].kem_pk_len = pk_len;
    }
    ctx->circuit = circuit;
    ctx->ready_acks = 0u;
    ctx->bad_reverse = 0u;
    ctx->count = 0u;
    if (junq_circuit_open(client, &route, NOW_MS, circuit) != JUNQ_OK) {
        return 0;
    }
    pump_rounds(transports, NOW_MS, 80u);
    return junq_circuit_is_ready(circuit) &&
           (circuit->ready || ctx->ready_acks > 0u);
}

static int node_put(junq_client *client, junq_circuit *circuit,
                    client_ctx *ctx, junq_transport *transports[NODE_COUNT],
                    const junq_node_id *ids, size_t node_idx, int global,
                    const uint8_t *record, size_t record_len, uint32_t column,
                    uint32_t request_id)
{
    junq_proxy_target target;
    junq_blind_msg msg;
    uint32_t chunk_count = (uint32_t)((record_len +
                                       JUNQ_BLIND_MAX_CHUNK - 1u) /
                                      JUNQ_BLIND_MAX_CHUNK);
    uint32_t chunk;
    uint64_t seq = 1u;
    size_t i;

    make_target(&target,
                global ? (uint8_t)JUNQ_PROXY_TARGET_BS_GLOBAL
                       : (uint8_t)JUNQ_PROXY_TARGET_BS_LOCAL,
                &ids[node_idx]);
    ctx->count = 0u;
    if (proxy_open(client, circuit, STREAM_BS, &target, NOW_MS) != JUNQ_OK) {
        return 0;
    }
    pump_rounds(transports, NOW_MS, 12u);
    for (chunk = 0u; chunk < chunk_count; chunk++) {
        size_t offset = (size_t)chunk * JUNQ_BLIND_MAX_CHUNK;
        size_t len = record_len - offset;

        if (len > JUNQ_BLIND_MAX_CHUNK) {
            len = JUNQ_BLIND_MAX_CHUNK;
        }
        memset(&msg, 0, sizeof(msg));
        msg.op = (uint8_t)JUNQ_BLIND_OP_PUT;
        msg.request_id = request_id;
        msg.column = column;
        msg.generation_version = 0u;
        msg.total_len = (uint32_t)record_len;
        msg.chunk_index = (uint16_t)chunk;
        msg.chunk_count = (uint16_t)chunk_count;
        if (proxy_blind(client, circuit, STREAM_BS, &msg, record + offset,
                        len, seq++, NOW_MS) != JUNQ_OK) {
            return 0;
        }
        pump_rounds(transports, NOW_MS, 8u);
    }
    pump_rounds(transports, NOW_MS, 40u);
    for (i = 0u; i < ctx->count; i++) {
        junq_blind_msg ack;
        const uint8_t *payload = NULL;
        size_t payload_len = 0u;

        if (junq_blind_msg_decode(ctx->payloads[i], ctx->payload_len[i],
                                  &ack, &payload, &payload_len) == JUNQ_OK &&
            ack.op == (uint8_t)JUNQ_BLIND_OP_PUT_ACK &&
            ack.request_id == request_id) {
            return ack.result == (int32_t)JUNQ_OK;
        }
    }
    return 0;
}

static int node_get_column(junq_client *client, junq_circuit *circuit,
                           client_ctx *ctx,
                           junq_transport *transports[NODE_COUNT],
                           const junq_node_id *ids, size_t node_idx, int global,
                           uint32_t column, uint8_t *out, size_t out_cap,
                           size_t *out_len)
{
    junq_proxy_target target;
    junq_blind_msg msg;
    size_t i;
    size_t total = 0u;
    uint32_t chunk_count = 0u;
    uint32_t chunk;

    make_target(&target,
                global ? (uint8_t)JUNQ_PROXY_TARGET_BS_GLOBAL
                       : (uint8_t)JUNQ_PROXY_TARGET_BS_LOCAL,
                &ids[node_idx]);
    ctx->count = 0u;
    if (proxy_open(client, circuit, STREAM_BS, &target, NOW_MS) != JUNQ_OK) {
        return 0;
    }
    pump_rounds(transports, NOW_MS, 12u);
    memset(&msg, 0, sizeof(msg));
    msg.op = (uint8_t)JUNQ_BLIND_OP_GET_COLUMN;
    msg.request_id = 77u;
    msg.column = column;
    msg.generation_version = 0u;
    if (proxy_blind(client, circuit, STREAM_BS, &msg, NULL, 0u, 99u,
                    NOW_MS) != JUNQ_OK) {
        return 0;
    }
    pump_rounds(transports, NOW_MS, 80u);
    for (i = 0u; i < ctx->count; i++) {
        junq_blind_msg reply;
        const uint8_t *payload = NULL;
        size_t payload_len = 0u;

        if (junq_blind_msg_decode(ctx->payloads[i], ctx->payload_len[i],
                                  &reply, &payload, &payload_len) !=
                JUNQ_OK ||
            reply.op != (uint8_t)JUNQ_BLIND_OP_COLUMN_DATA ||
            reply.request_id != 77u) {
            continue;
        }
        if (reply.chunk_count > chunk_count) {
            chunk_count = reply.chunk_count;
        }
    }
    if (chunk_count == 0u) {
        *out_len = 0u;
        return 1;
    }
    for (chunk = 0u; chunk < chunk_count; chunk++) {
        int found = 0;

        for (i = 0u; i < ctx->count; i++) {
            junq_blind_msg reply;
            const uint8_t *payload = NULL;
            size_t payload_len = 0u;

            if (junq_blind_msg_decode(ctx->payloads[i], ctx->payload_len[i],
                                      &reply, &payload, &payload_len) !=
                    JUNQ_OK ||
                reply.op != (uint8_t)JUNQ_BLIND_OP_COLUMN_DATA ||
                reply.request_id != 77u || reply.chunk_index != chunk) {
                continue;
            }
            if (total + payload_len > out_cap) {
                return 0;
            }
            memcpy(out + total, payload, payload_len);
            total += payload_len;
            found = 1;
            break;
        }
        if (!found) {
            return 0;
        }
    }
    *out_len = total;
    return 1;
}

static junq_status sync_proxy_send(void *ctx, const uint8_t *msg, size_t len,
                                   uint64_t now_ms)
{
    sync_send_ctx *send = (sync_send_ctx *)ctx;
    uint8_t frame_buf[JUNQ_PROXY_FRAME_MAX];
    size_t frame_len = 0u;
    junq_proxy_frame frame;
    junq_status status;

    if (send == NULL || send->client == NULL || send->circuit == NULL) {
        return JUNQ_ERR_STATE;
    }
    memset(&frame, 0, sizeof(frame));
    frame.type = (uint8_t)JUNQ_PROXY_FRAME_DATA;
    frame.stream_id = send->stream_id;
    frame.seq = send->seq++;
    frame.payload = msg;
    frame.payload_len = len;
    status = junq_proxy_frame_encode_padded(&frame, frame_buf,
                                            sizeof(frame_buf), &frame_len);
    if (status != JUNQ_OK) {
        return status;
    }
    return junq_circuit_send_proxy(send->client, send->circuit, frame_buf,
                                   frame_len, now_ms);
}

static int sync_pull_via_proxy(
    junq_client *client, junq_circuit *circuit, client_ctx *ctx,
    junq_transport *transports[NODE_COUNT], const junq_node_id *ids,
    const junq_identity *identity, size_t source_idx,
    junq_storage *target_storage, const junq_beacon *beacon, uint32_t column)
{
    junq_proxy_target target;
    junq_bs_sync_client_config sc_config;
    junq_bs_sync_client *sc = NULL;
    sync_send_ctx sctx;
    size_t consumed = 0u;
    unsigned iter;
    int ok = 0;

    make_target(&target, (uint8_t)JUNQ_PROXY_TARGET_CUSTOM, &ids[source_idx]);
    ctx->count = 0u;
    if (proxy_open(client, circuit, STREAM_SYNC, &target, NOW_MS) != JUNQ_OK) {
        return 0;
    }
    pump_rounds(transports, NOW_MS, 12u);
    memset(&sctx, 0, sizeof(sctx));
    sctx.client = client;
    sctx.circuit = circuit;
    sctx.stream_id = STREAM_SYNC;
    sctx.seq = 1u;
    memset(&sc_config, 0, sizeof(sc_config));
    sc_config.storage = target_storage;
    sc_config.beacon = beacon;
    sc_config.send = sync_proxy_send;
    sc_config.ctx = &sctx;
    (void)identity;
    sc = junq_bs_sync_client_new(&sc_config);
    if (sc == NULL) {
        return 0;
    }
    if (junq_bs_sync_client_start_column(sc, 0u, column, NOW_MS) !=
        JUNQ_OK) {
        goto cleanup;
    }
    for (iter = 0u; iter < 400u; iter++) {
        junq_bs_sync_client_state state;

        pump_rounds(transports, NOW_MS, 6u);
        while (consumed < ctx->count) {
            (void)junq_bs_sync_client_on_message(
                sc, ctx->payloads[consumed], ctx->payload_len[consumed],
                NOW_MS);
            consumed++;
        }
        state = junq_bs_sync_client_state_get(sc);
        if (state == JUNQ_BS_SYNC_CLIENT_DONE) {
            ok = 1;
            break;
        }
        if (state == JUNQ_BS_SYNC_CLIENT_FAILED) {
            break;
        }
    }

cleanup:
    junq_bs_sync_client_free(sc);
    return ok;
}

int main(void)
{
    junq_loopback_net *net = NULL;
    junq_transport *transports[NODE_COUNT] = {NULL, NULL, NULL, NULL, NULL};
    junq_service *services[NODE_COUNT] = {NULL, NULL, NULL, NULL, NULL};
    junq_identity identities[NODE_COUNT];
    junq_node_id ids[NODE_COUNT];
    junq_identity recipient;
    junq_beacon *fed_beacons[FED_COUNT] = {NULL, NULL, NULL};
    junq_beacon *client_beacon = NULL;
    seed_net seed;
    junq_manual_clock manual;
    junq_clock clock;
    junq_storage_params params;
    fed_ctx fed[FED_COUNT];
    junq_service_trusted_entry trusted;
    client_ctx cctx;
    junq_client_config client_config;
    junq_client *client = NULL;
    junq_policy policy;
    junq_circuit circuit;
    junq_proxy_bridge_config bridge_config;
    junq_blind_service_config bsc;
    junq_bs_sync_proxy_config sync_config;
    junq_seed_history_config shc;
    junq_proxy_target target;
    uint8_t seed_hour[JUNQ_HASH_SIZE];
    uint8_t record[RECORD_SIZE];
    uint8_t record2[RECORD_SIZE];
    uint8_t service_record[RECORD_SIZE];
    uint8_t content_record[RECORD_SIZE];
    uint8_t out_buf[RECORD_SIZE * 2u];
    size_t out_len = 0u;
    size_t record_len = 0u;
    uint32_t col_local = 0u;
    uint32_t col_global = 0u;
    uint32_t col_service = 0u;
    uint32_t col_content = 0u;
    uint32_t i;
    unsigned attempt;
    int fallback = -1;
    static const uint8_t salt_local[] = "cross-fed-local-salt";
    static const uint8_t salt_global[] = "cross-fed-global-salt";
    static uint8_t salt_fc[] = "first-contact-salt";
    static const uint8_t msg_local[] = "cross-federation-local-message";
    static const uint8_t msg_global[] = "cross-federation-global-message";
    static const uint8_t msg_fc[] = "first-contact-message";

    memset(identities, 0, sizeof(identities));
    memset(&seed, 0, sizeof(seed));
    memset(fed, 0, sizeof(fed));
    memset(&cctx, 0, sizeof(cctx));
    memset(&recipient, 0, sizeof(recipient));
    memset(&trusted, 0, sizeof(trusted));
    JUNQ_TEST_CHECK_EQ(junq_crypto_init(), JUNQ_OK);
    net = junq_loopback_net_new(8u);
    JUNQ_TEST_CHECK(net != NULL);
    if (net == NULL) {
        return junq_test_finish("test_m6_cross_federation");
    }
    junq_manual_clock_init(&manual, 0u);
    JUNQ_TEST_CHECK_EQ(junq_manual_clock_as_clock(&manual, &clock), JUNQ_OK);

    for (i = 0u; i < NODE_COUNT; i++) {
        junq_role_flags roles =
            (i == IDX_X) ? JUNQ_ROLE_CLIENT : JUNQ_ROLE_RELAY;

        JUNQ_TEST_CHECK_EQ(junq_identity_generate(&identities[i]), JUNQ_OK);
        ids[i] = make_id((uint8_t)(0x40u + i));
        transports[i] = junq_loopback_transport_new(net, &ids[i], roles);
        JUNQ_TEST_CHECK(transports[i] != NULL);
        if (transports[i] == NULL) {
            goto cleanup;
        }
        seed.transports[i] = transports[i];
        seed.ids[i] = ids[i];
    }
    JUNQ_TEST_CHECK_EQ(junq_identity_generate(&recipient), JUNQ_OK);

    /* Shared beacon network for federations A/B/C (threshold 3). */
    for (i = 0u; i < FED_COUNT; i++) {
        junq_beacon_config bc;
        size_t idx = IDX_A + i;

        JUNQ_TEST_CHECK_EQ(junq_beacon_config_default(&ids[idx], &bc),
                           JUNQ_OK);
        bc.identity = &identities[idx];
        bc.epoch_ms = 15000u;
        bc.threshold = 3u;
        bc.max_participants = 3u;
        seed.self = idx;
        fed_beacons[i] = junq_beacon_new(&bc, seed_broadcast, &seed);
        JUNQ_TEST_CHECK(fed_beacons[i] != NULL);
        if (fed_beacons[i] == NULL) {
            goto cleanup;
        }
    }
    {
        junq_beacon_config bc;

        JUNQ_TEST_CHECK_EQ(junq_beacon_config_default(&ids[IDX_X], &bc),
                           JUNQ_OK);
        bc.identity = &identities[IDX_X];
        bc.epoch_ms = 15000u;
        bc.threshold = 1u;
        bc.max_participants = 1u;
        client_beacon = junq_beacon_new(&bc, NULL, NULL);
        JUNQ_TEST_CHECK(client_beacon != NULL);
        if (client_beacon == NULL) {
            goto cleanup;
        }
    }

    junq_storage_params_default(&params);
    params.column_count = 8u;
    params.rows_per_column = 4u;
    params.record_size = RECORD_SIZE;
    params.pow_params_id = JUNQ_POW_PARAMS_TEST;
    params.min_pow_difficulty = 0u;
    params.max_pow_difficulty = 8u;
    JUNQ_TEST_CHECK_EQ(junq_storage_params_validate(&params), JUNQ_OK);

    for (i = 0u; i < FED_COUNT; i++) {
        size_t idx = IDX_A + i;

        fed[i].node_index = idx;
        fed[i].bs_local_storage = junq_storage_new(&params);
        fed[i].bs_global_storage = junq_storage_new(&params);
        JUNQ_TEST_CHECK(fed[i].bs_local_storage != NULL &&
                        fed[i].bs_global_storage != NULL);
        if (fed[i].bs_local_storage == NULL ||
            fed[i].bs_global_storage == NULL) {
            goto cleanup;
        }
        memset(&bridge_config, 0, sizeof(bridge_config));
        bridge_config.send = fed_bridge_send;
        bridge_config.ctx = &fed[i];
        fed[i].bridge = junq_proxy_bridge_new(&bridge_config);
        JUNQ_TEST_CHECK(fed[i].bridge != NULL);
        if (fed[i].bridge == NULL) {
            goto cleanup;
        }
        memset(&bsc, 0, sizeof(bsc));
        bsc.storage = fed[i].bs_local_storage;
        bsc.beacon = fed_beacons[i];
        bsc.send = junq_proxy_bridge_send_reply;
        bsc.ctx = fed[i].bridge;
        fed[i].bs_local = junq_blind_service_new(&bsc);
        bsc.storage = fed[i].bs_global_storage;
        fed[i].bs_global = junq_blind_service_new(&bsc);
        memset(&sync_config, 0, sizeof(sync_config));
        sync_config.storage = fed[i].bs_global_storage;
        sync_config.send = junq_proxy_bridge_send_reply;
        sync_config.ctx = fed[i].bridge;
        fed[i].bs_sync = junq_bs_sync_proxy_new(&sync_config);
        fed[i].seed_history = (junq_seed_history *)calloc(
            1u, sizeof(*fed[i].seed_history));
        memset(&shc, 0, sizeof(shc));
        shc.beacon = fed_beacons[i];
        shc.identity = &identities[idx];
        shc.node_id = &ids[idx];
        shc.send = junq_proxy_bridge_send_reply;
        shc.ctx = fed[i].bridge;
        JUNQ_TEST_CHECK(fed[i].bs_local != NULL &&
                        fed[i].bs_global != NULL && fed[i].bs_sync != NULL &&
                        fed[i].seed_history != NULL);
        if (fed[i].seed_history == NULL ||
            junq_seed_history_init(fed[i].seed_history, &shc) != JUNQ_OK) {
            goto cleanup;
        }
        make_target(&target, (uint8_t)JUNQ_PROXY_TARGET_BS_LOCAL, &ids[idx]);
        JUNQ_TEST_CHECK_EQ(junq_proxy_registry_add(
                               junq_proxy_bridge_registry(fed[i].bridge),
                               &target, junq_blind_service_on_frame,
                               fed[i].bs_local),
                           JUNQ_OK);
        target.type = (uint8_t)JUNQ_PROXY_TARGET_BS_GLOBAL;
        JUNQ_TEST_CHECK_EQ(junq_proxy_registry_add(
                               junq_proxy_bridge_registry(fed[i].bridge),
                               &target, junq_blind_service_on_frame,
                               fed[i].bs_global),
                           JUNQ_OK);
        target.type = (uint8_t)JUNQ_PROXY_TARGET_FEDERATION_SERVICE;
        JUNQ_TEST_CHECK_EQ(junq_proxy_registry_add(
                               junq_proxy_bridge_registry(fed[i].bridge),
                               &target, junq_seed_history_on_frame,
                               fed[i].seed_history),
                           JUNQ_OK);
        target.type = (uint8_t)JUNQ_PROXY_TARGET_CUSTOM;
        JUNQ_TEST_CHECK_EQ(junq_proxy_registry_add(
                               junq_proxy_bridge_registry(fed[i].bridge),
                               &target, junq_bs_sync_proxy_on_frame,
                               fed[i].bs_sync),
                           JUNQ_OK);
    }

    memset(&trusted, 0, sizeof(trusted));
    trusted.enabled = 1;
    trusted.node_id = ids[IDX_R];
    memcpy(trusted.sign_pk, identities[IDX_R].sign_pk,
           JUNQ_HYBRID_SIGN_PUBLIC_SIZE);
    trusted.sign_pk_len = JUNQ_HYBRID_SIGN_PUBLIC_SIZE;

    for (i = 0u; i < NODE_COUNT; i++) {
        junq_service_config config;

        memset(&config, 0, sizeof(config));
        config.identity = &identities[i];
        config.transport = transports[i];
        config.roles = (i == IDX_X) ? JUNQ_ROLE_CLIENT : JUNQ_ROLE_RELAY;
        config.clock = clock;
        config.disable_forward_delay = 1;
        config.pow_params_id = JUNQ_POW_PARAMS_TEST;
        if (i == IDX_X) {
            config.require_pow = 0;
            config.on_envelope = on_ready_envelope;
            config.on_circuit_ready = on_ready_cb;
            config.on_reverse_circuit = on_reverse;
            config.ctx = &cctx;
        } else if (i == IDX_R) {
            config.require_pow = 0;
        } else {
            size_t fi = i - IDX_A;

            config.require_pow = 0;
            config.beacon = fed_beacons[fi];
            config.trusted_entry = trusted;
            config.on_proxy_frame = fed_on_proxy_frame;
            config.ctx = &fed[fi];
        }
        services[i] = junq_service_new(&config);
        JUNQ_TEST_CHECK(services[i] != NULL);
        if (services[i] == NULL) {
            goto cleanup;
        }
        if (i >= IDX_A) {
            fed[i - IDX_A].service = services[i];
        }
    }

    /* Advance shared beacon network and client beacon through two epochs. */
    {
        static const uint64_t offsets[5] = {0u, 7500u, 15000u, 22500u,
                                            30000u};

        for (i = 0u; i < 5u; i++) {
            uint64_t t = BASE_MS + offsets[i];
            size_t fi;

            junq_manual_clock_set(&manual, t);
            for (fi = 0u; fi < FED_COUNT; fi++) {
                seed.self = IDX_A + fi;
                JUNQ_TEST_CHECK_EQ(
                    junq_beacon_tick(fed_beacons[fi], t), JUNQ_OK);
            }
            JUNQ_TEST_CHECK_EQ(junq_beacon_tick(client_beacon, t), JUNQ_OK);
            pump_rounds(transports, t, 32u);
        }
    }
    JUNQ_TEST_CHECK_EQ(junq_beacon_history_count(fed_beacons[0]) >= 2u, 1);
    for (i = 0u; i < FED_COUNT; i++) {
        junq_seedchain_entry e0;
        junq_seedchain_entry e1;

        JUNQ_TEST_CHECK_EQ(junq_beacon_history_count(fed_beacons[i]) >= 2u, 1);
        JUNQ_TEST_CHECK_EQ(junq_beacon_history_entry(fed_beacons[i], 0u, &e0),
                           JUNQ_OK);
        JUNQ_TEST_CHECK_EQ(e0.epoch, HOUR_EPOCH);
        JUNQ_TEST_CHECK_EQ(junq_beacon_history_entry(fed_beacons[i], 1u, &e1),
                           JUNQ_OK);
        JUNQ_TEST_CHECK_EQ(e1.epoch, HOUR_EPOCH + 1u);
    }
    {
        junq_seedchain_entry a0;
        junq_seedchain_entry b0;
        junq_seedchain_entry c0;

        JUNQ_TEST_CHECK_EQ(junq_beacon_history_entry(fed_beacons[0], 0u, &a0),
                           JUNQ_OK);
        JUNQ_TEST_CHECK_EQ(junq_beacon_history_entry(fed_beacons[1], 0u, &b0),
                           JUNQ_OK);
        JUNQ_TEST_CHECK_EQ(junq_beacon_history_entry(fed_beacons[2], 0u, &c0),
                           JUNQ_OK);
        JUNQ_TEST_CHECK(memcmp(a0.seed, b0.seed, sizeof(a0.seed)) == 0);
        JUNQ_TEST_CHECK(memcmp(a0.seed, c0.seed, sizeof(a0.seed)) == 0);
    }
    JUNQ_TEST_CHECK_EQ(junq_beacon_seed_for_epoch(fed_beacons[0], HOUR_EPOCH,
                                                  seed_hour, &fallback),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(fallback, 0);

    junq_policy_default(&policy);
    policy.hop_count = 2u;
    memset(&client_config, 0, sizeof(client_config));
    client_config.identity = &identities[IDX_X];
    client_config.transport = transports[IDX_X];
    client_config.beacon = client_beacon;
    client_config.policy = policy;
    client_config.pow_params_id = JUNQ_POW_PARAMS_TEST;
    client_config.ttl_ms = 60000u;
    client = junq_client_new(&client_config);
    JUNQ_TEST_CHECK(client != NULL);
    if (client == NULL) {
        goto cleanup;
    }
    cctx.circuit = &circuit;
    cctx.identity = identities[IDX_X];

    /* Prepare local and global records in federation A. */
    JUNQ_TEST_CHECK_EQ(junq_storage_column_for_salt(
                           &params, seed_hour, salt_local,
                           sizeof(salt_local) - 1u, &col_local),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_storage_record_seal(
                           &params, seed_hour, CREATED_AT_MS, 0u, 0u,
                           identities[IDX_X].kem_pk, msg_local,
                           sizeof(msg_local) - 1u, record, sizeof(record),
                           &record_len),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_storage_column_for_salt(
                           &params, seed_hour, salt_global,
                           sizeof(salt_global) - 1u, &col_global),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_storage_record_seal(
                           &params, seed_hour, CREATED_AT_MS, 0u, 0u,
                           identities[IDX_X].kem_pk, msg_global,
                           sizeof(msg_global) - 1u, record2, sizeof(record2),
                           &record_len),
                       JUNQ_OK);

    JUNQ_TEST_CHECK(open_circuit(client, &circuit, &cctx, transports, ids,
                                 identities, IDX_A, &policy));
    JUNQ_TEST_CHECK(node_put(client, &circuit, &cctx, transports, ids, IDX_A,
                             0, record, RECORD_SIZE, col_local, 1u));
    JUNQ_TEST_CHECK_EQ(junq_storage_column_count(
                           fed[0].bs_local_storage, 0u, col_local),
                       1u);
    JUNQ_TEST_CHECK_EQ(junq_storage_column_count(
                           fed[1].bs_local_storage, 0u, col_local),
                       0u);

    JUNQ_TEST_CHECK(node_put(client, &circuit, &cctx, transports, ids, IDX_A,
                             1, record2, RECORD_SIZE, col_global, 2u));
    JUNQ_TEST_CHECK_EQ(junq_storage_column_count(
                           fed[0].bs_global_storage, 0u, col_global),
                       1u);
    JUNQ_TEST_CHECK_EQ(junq_storage_column_count(
                           fed[1].bs_global_storage, 0u, col_global),
                       0u);
    JUNQ_TEST_CHECK_EQ(junq_storage_column_count(
                           fed[2].bs_global_storage, 0u, col_global),
                       0u);

    /* Sync A's BS-global into replicas B and C over onion proxy JSY1. */
    JUNQ_TEST_CHECK(open_circuit(client, &circuit, &cctx, transports, ids,
                                 identities, IDX_A, &policy));
    JUNQ_TEST_CHECK(sync_pull_via_proxy(
        client, &circuit, &cctx, transports, ids, identities, IDX_A,
        fed[1].bs_global_storage, fed_beacons[1], col_global));
    JUNQ_TEST_CHECK_EQ(junq_storage_column_count(
                           fed[1].bs_global_storage, 0u, col_global),
                       1u);
    JUNQ_TEST_CHECK(open_circuit(client, &circuit, &cctx, transports, ids,
                                 identities, IDX_A, &policy));
    JUNQ_TEST_CHECK(sync_pull_via_proxy(
        client, &circuit, &cctx, transports, ids, identities, IDX_A,
        fed[2].bs_global_storage, fed_beacons[2], col_global));
    JUNQ_TEST_CHECK_EQ(junq_storage_column_count(
                           fed[2].bs_global_storage, 0u, col_global),
                       1u);

    /* Read replicated BS-global from replicas B and C via onion proxy. */
    JUNQ_TEST_CHECK(open_circuit(client, &circuit, &cctx, transports, ids,
                                 identities, IDX_B, &policy));
    JUNQ_TEST_CHECK(node_get_column(client, &circuit, &cctx, transports, ids,
                                    IDX_B, 1, col_global, out_buf,
                                    sizeof(out_buf), &out_len));
    JUNQ_TEST_CHECK_EQ(out_len, (size_t)RECORD_SIZE);
    {
        uint8_t opened[128];
        size_t opened_len = 0u;

        JUNQ_TEST_CHECK_EQ(junq_storage_record_open(
                               &identities[IDX_X], out_buf, RECORD_SIZE,
                               opened, sizeof(opened), &opened_len, NULL),
                           JUNQ_OK);
        JUNQ_TEST_CHECK_EQ(opened_len, sizeof(msg_global) - 1u);
        JUNQ_TEST_CHECK(memcmp(opened, msg_global,
                               sizeof(msg_global) - 1u) == 0);
    }
    JUNQ_TEST_CHECK(open_circuit(client, &circuit, &cctx, transports, ids,
                                 identities, IDX_C, &policy));
    JUNQ_TEST_CHECK(node_get_column(client, &circuit, &cctx, transports, ids,
                                    IDX_C, 1, col_global, out_buf,
                                    sizeof(out_buf), &out_len));
    JUNQ_TEST_CHECK_EQ(out_len, (size_t)RECORD_SIZE);
    {
        uint8_t opened[128];
        size_t opened_len = 0u;

        JUNQ_TEST_CHECK_EQ(junq_storage_record_open(
                               &identities[IDX_X], out_buf, RECORD_SIZE,
                               opened, sizeof(opened), &opened_len, NULL),
                           JUNQ_OK);
        JUNQ_TEST_CHECK(memcmp(opened, msg_global,
                               sizeof(msg_global) - 1u) == 0);
    }

    /* First-contact: service JFS1 record in unsalted column + content in
     * salted column, written to B's BS-global via onion proxy. Retry salt
     * variants if the two columns collide in the small test table. */
    {
        int distinct = 0;

        for (attempt = 0u; attempt < 64u && !distinct; attempt++) {
            unsigned sa;

            if (attempt != 0u) {
                junq_identity_clear(&recipient);
                JUNQ_TEST_CHECK_EQ(junq_identity_generate(&recipient),
                                   JUNQ_OK);
            }
            for (sa = 0u; sa < 32u && !distinct; sa++) {
                salt_fc[sizeof(salt_fc) - 2u] =
                    (uint8_t)('a' + (sa % 26u));
                JUNQ_TEST_CHECK_EQ(junq_blind_first_contact_seal(
                                       &params, seed_hour, CREATED_AT_MS,
                                       0u, recipient.kem_pk, salt_fc,
                                       sizeof(salt_fc) - 1u, msg_fc,
                                       sizeof(msg_fc) - 1u, &col_service,
                                       service_record, sizeof(service_record),
                                       &col_content, content_record,
                                       sizeof(content_record)),
                                   JUNQ_OK);
                if (col_service != col_content &&
                    col_service != col_global &&
                    col_content != col_global) {
                    distinct = 1;
                }
            }
        }
        JUNQ_TEST_CHECK(distinct);
    }
    JUNQ_TEST_CHECK(open_circuit(client, &circuit, &cctx, transports, ids,
                                 identities, IDX_B, &policy));
    JUNQ_TEST_CHECK(node_put(client, &circuit, &cctx, transports, ids, IDX_B,
                             1, service_record, RECORD_SIZE, col_service,
                             10u));
    JUNQ_TEST_CHECK(node_put(client, &circuit, &cctx, transports, ids, IDX_B,
                             1, content_record, RECORD_SIZE, col_content,
                             11u));
    JUNQ_TEST_CHECK_EQ(junq_storage_column_count(
                           fed[1].bs_global_storage, 0u, col_service),
                       1u);
    JUNQ_TEST_CHECK_EQ(junq_storage_column_count(
                           fed[1].bs_global_storage, 0u, col_content),
                       1u);
    {
        uint8_t service_plain[RECORD_SIZE];
        size_t service_plain_len = 0u;
        uint8_t fc_salt[JUNQ_STORAGE_SALT_MAX];
        size_t fc_salt_len = 0u;
        uint32_t derived_col = 0u;

        JUNQ_TEST_CHECK(open_circuit(client, &circuit, &cctx, transports,
                                     ids, identities, IDX_B, &policy));
        JUNQ_TEST_CHECK(node_get_column(client, &circuit, &cctx, transports,
                                        ids, IDX_B, 1, col_service, out_buf,
                                        sizeof(out_buf), &out_len));
        JUNQ_TEST_CHECK_EQ(out_len, (size_t)RECORD_SIZE);
        JUNQ_TEST_CHECK_EQ(junq_storage_record_open(
                               &recipient, out_buf, RECORD_SIZE, service_plain,
                               sizeof(service_plain), &service_plain_len,
                               NULL),
                           JUNQ_OK);
        JUNQ_TEST_CHECK_EQ(junq_blind_first_contact_decode(
                               service_plain, service_plain_len, fc_salt,
                               sizeof(fc_salt), &fc_salt_len),
                           JUNQ_OK);
        JUNQ_TEST_CHECK_EQ(fc_salt_len, sizeof(salt_fc) - 1u);
        JUNQ_TEST_CHECK(memcmp(fc_salt, salt_fc, fc_salt_len) == 0);
        JUNQ_TEST_CHECK_EQ(junq_storage_column_for_salt(
                               &params, seed_hour, fc_salt, fc_salt_len,
                               &derived_col),
                           JUNQ_OK);
        JUNQ_TEST_CHECK_EQ(derived_col, col_content);
        JUNQ_TEST_CHECK(open_circuit(client, &circuit, &cctx, transports,
                                     ids, identities, IDX_B, &policy));
        JUNQ_TEST_CHECK(node_get_column(client, &circuit, &cctx, transports,
                                        ids, IDX_B, 1, col_content, out_buf,
                                        sizeof(out_buf), &out_len));
        JUNQ_TEST_CHECK_EQ(out_len, (size_t)RECORD_SIZE);
        {
            uint8_t content_plain[RECORD_SIZE];
            size_t content_plain_len = 0u;

            JUNQ_TEST_CHECK_EQ(junq_storage_record_open(
                                   &recipient, out_buf, RECORD_SIZE,
                                   content_plain, sizeof(content_plain),
                                   &content_plain_len, NULL),
                               JUNQ_OK);
            JUNQ_TEST_CHECK_EQ(content_plain_len, sizeof(msg_fc) - 1u);
            JUNQ_TEST_CHECK(memcmp(content_plain, msg_fc,
                                   sizeof(msg_fc) - 1u) == 0);
        }
    }

cleanup:
    junq_client_free(client);
    for (i = NODE_COUNT; i-- > 0u;) {
        junq_service_free(services[i]);
        services[i] = NULL;
    }
    for (i = 0u; i < FED_COUNT; i++) {
        junq_blind_service_free(fed[i].bs_local);
        junq_blind_service_free(fed[i].bs_global);
        junq_bs_sync_proxy_free(fed[i].bs_sync);
        free(fed[i].seed_history);
        junq_proxy_bridge_free(fed[i].bridge);
        junq_storage_free(fed[i].bs_local_storage);
        junq_storage_free(fed[i].bs_global_storage);
    }
    for (i = NODE_COUNT; i-- > 0u;) {
        junq_transport_destroy(transports[i]);
        transports[i] = NULL;
    }
    for (i = 0u; i < FED_COUNT; i++) {
        junq_beacon_free(fed_beacons[i]);
    }
    junq_beacon_free(client_beacon);
    for (i = 0u; i < NODE_COUNT; i++) {
        junq_identity_clear(&identities[i]);
    }
    junq_identity_clear(&recipient);
    junq_loopback_net_free(net);
    return junq_test_finish("test_m6_cross_federation");
}
