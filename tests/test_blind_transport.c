#include "junq/beacon.h"
#include "junq/blind.h"
#include "junq/circuit.h"
#include "junq/client.h"
#include "junq/envelope.h"
#include "junq/identity.h"
#include "junq/pow.h"
#include "junq/proxy.h"
#include "junq/proxy_bridge.h"
#include "junq/service.h"
#include "junq/storage.h"
#include "junq/transport.h"

#include <string.h>

#include "circuit/circuit_wire.h"
#include "test.h"

#define NODE_COUNT 4u
#define IDX_A 0u
#define IDX_R1 1u
#define IDX_R2 2u
#define IDX_R3 3u
#define BLIND_RECORD_SIZE 4096u
#define MAX_RESPONSES 16u

typedef struct seed_net {
    junq_transport *transports[NODE_COUNT];
    junq_node_id ids[NODE_COUNT];
    junq_beacon *beacons[NODE_COUNT];
    size_t count;
    size_t self;
} seed_net;

typedef struct client_ctx {
    junq_circuit *circuit;
    junq_identity identity;
    unsigned ready_acks;
    uint8_t responses[MAX_RESPONSES][JUNQ_PROXY_MAX_PAYLOAD];
    size_t response_len[MAX_RESPONSES];
    unsigned response_count;
    unsigned bad_reverse;
} client_ctx;

typedef struct server_ctx {
    junq_service *service;
    junq_proxy_bridge *bridge;
} server_ctx;

typedef struct bridge_send_ctx {
    server_ctx *server;
    unsigned sends;
    unsigned failures;
} bridge_send_ctx;

static junq_node_id make_id(uint8_t tag)
{
    junq_node_id id = {{0u}};

    id.bytes[0] = 0xB1u;
    id.bytes[31] = tag;
    return id;
}

static void seed_broadcast(void *ctx, const uint8_t *data, size_t len)
{
    seed_net *net = (seed_net *)ctx;
    size_t i;

    for (i = 0u; i < net->count; i++) {
        if (i != net->self) {
            (void)junq_transport_send(net->transports[net->self],
                                      &net->ids[i], JUNQ_CHANNEL_CONTROL,
                                      data, len);
        }
    }
}

static void pump_rounds(seed_net *net, uint64_t now_ms, unsigned rounds)
{
    unsigned r;
    size_t i;

    for (r = 0u; r < rounds; r++) {
        for (i = 0u; i < net->count; i++) {
            (void)junq_transport_poll(net->transports[i], now_ms, 64u);
        }
    }
}

static void tick_seeds(seed_net *net, junq_manual_clock *manual,
                       uint64_t now_ms)
{
    size_t i;

    junq_manual_clock_set(manual, now_ms);
    for (i = 0u; i < net->count; i++) {
        net->self = i;
        JUNQ_TEST_CHECK_EQ(junq_beacon_tick(net->beacons[i], now_ms),
                           JUNQ_OK);
    }
    pump_rounds(net, now_ms, 8u);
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
        client->response_count >= MAX_RESPONSES) {
        client->bad_reverse++;
        return;
    }
    memcpy(client->responses[client->response_count], frame.payload,
           frame.payload_len);
    client->response_len[client->response_count] = frame.payload_len;
    client->response_count++;
}

static junq_status bridge_send_reverse(void *ctx, const uint8_t circuit_id[16],
                                       const uint8_t *frame_bytes, size_t len,
                                       uint64_t now_ms)
{
    bridge_send_ctx *send = (bridge_send_ctx *)ctx;
    junq_status status;

    if (send == NULL || send->server == NULL ||
        send->server->service == NULL) {
        return JUNQ_ERR_STATE;
    }
    send->sends++;
    if (send->server->service == NULL) {
        return JUNQ_ERR_STATE;
    }
    status = junq_service_circuit_send_reverse(
        send->server->service, circuit_id, frame_bytes, len, now_ms);
    if (status != JUNQ_OK) {
        send->failures++;
    }
    return status;
}

static void on_server_proxy_frame(
    void *ctx, const junq_node_id *prev_hop, const uint8_t circuit_id[16],
    const uint8_t *frame_bytes, size_t len, uint64_t now_ms)
{
    server_ctx *server = (server_ctx *)ctx;

    if (server == NULL || server->bridge == NULL) {
        return;
    }
    (void)junq_proxy_bridge_on_proxy_frame(
        server->bridge, prev_hop, circuit_id, frame_bytes, len, now_ms);
}

static void make_route(junq_onion_route *route, const junq_node_id *ids,
                       const junq_identity *identities,
                       const junq_policy *policy)
{
    size_t i;
    static const size_t relay_idx[3] = {IDX_R1, IDX_R2, IDX_R3};

    memset(route, 0, sizeof(*route));
    route->hop_count = policy->hop_count;
    for (i = 0u; i < route->hop_count; i++) {
        size_t pk_len = 0u;
        const uint8_t *pk = junq_identity_kem_pk_for(
            &identities[relay_idx[i]], policy->onion_kem, &pk_len);

        route->hops[i].node_id = ids[relay_idx[i]];
        JUNQ_TEST_CHECK(pk != NULL);
        if (pk != NULL) {
            memcpy(route->hops[i].kem_pk, pk, pk_len);
            route->hops[i].kem_pk_len = pk_len;
        }
    }
}

static junq_status send_proxy_frame(junq_client *client, junq_circuit *circuit,
                                    const uint8_t *frame_bytes, size_t len,
                                    uint64_t now_ms)
{
    return junq_circuit_send_proxy(client, circuit, frame_bytes, len,
                                   now_ms);
}

static junq_status send_open(junq_client *client, junq_circuit *circuit,
                             uint32_t stream_id, const junq_proxy_target *target,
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
    return send_proxy_frame(client, circuit, frame_buf, frame_len, now_ms);
}

static junq_status send_blind_msg(junq_client *client, junq_circuit *circuit,
                                  const junq_blind_msg *msg,
                                  const uint8_t *payload, size_t payload_len,
                                  uint64_t seq, uint64_t now_ms)
{
    uint8_t app_buf[JUNQ_PROXY_MAX_PAYLOAD];
    size_t app_len = 0u;
    uint8_t frame_buf[JUNQ_PROXY_FRAME_MAX];
    size_t frame_len = 0u;
    junq_proxy_frame frame;
    junq_status status;

    status = junq_blind_msg_encode(msg, payload, payload_len, app_buf,
                                   sizeof(app_buf), &app_len);
    if (status != JUNQ_OK) {
        return status;
    }
    memset(&frame, 0, sizeof(frame));
    frame.type = JUNQ_PROXY_FRAME_DATA;
    frame.stream_id = 33u;
    frame.seq = seq;
    frame.payload = app_buf;
    frame.payload_len = app_len;
    status = junq_proxy_frame_encode_padded(&frame, frame_buf,
                                            sizeof(frame_buf), &frame_len);
    if (status != JUNQ_OK) {
        return status;
    }
    return send_proxy_frame(client, circuit, frame_buf, frame_len, now_ms);
}

int main(void)
{
    junq_loopback_net *net = NULL;
    junq_transport *transports[NODE_COUNT] = {NULL, NULL, NULL, NULL};
    junq_service *services[NODE_COUNT] = {NULL, NULL, NULL, NULL};
    junq_beacon *beacons[NODE_COUNT] = {NULL, NULL, NULL, NULL};
    junq_identity identities[NODE_COUNT];
    junq_node_id ids[NODE_COUNT];
    junq_manual_clock manual;
    junq_clock clock;
    seed_net seed;
    client_ctx client_ctx_data;
    server_ctx server;
    bridge_send_ctx bridge_send;
    junq_proxy_bridge_config bridge_config;
    junq_proxy_bridge *bridge = NULL;
    junq_blind_service_config blind_config;
    junq_blind_service *blind = NULL;
    junq_beacon_config storage_beacon_config;
    junq_beacon *storage_beacon = NULL;
    junq_storage_params storage_params;
    junq_storage *storage = NULL;
    junq_identity recipient;
    junq_client *client = NULL;
    junq_circuit circuit;
    junq_onion_route route;
    junq_policy policy;
    junq_proxy_target target;
    uint8_t storage_id[JUNQ_HASH_SIZE];
    uint8_t seed_hour[JUNQ_HASH_SIZE];
    uint8_t record[BLIND_RECORD_SIZE];
    uint8_t out_records[BLIND_RECORD_SIZE * 2u];
    size_t record_len = 0u;
    uint8_t payload_data[64];
    size_t payload_len = 0u;
    uint8_t app_payload[64];
    size_t app_payload_len = 0u;
    junq_blind_msg msg;
    const uint8_t *decoded_payload = NULL;
    size_t decoded_payload_len = 0u;
    uint32_t col = 4u;
    size_t out_total = 0u;
    unsigned i;
    int fallback = -1;
    static const uint8_t message[] = "blind-over-circuit-message";
    uint64_t seq = 1u;

    memset(identities, 0, sizeof(identities));
    memset(&seed, 0, sizeof(seed));
    memset(&client_ctx_data, 0, sizeof(client_ctx_data));
    memset(&server, 0, sizeof(server));
    memset(&bridge_send, 0, sizeof(bridge_send));
    memset(&bridge_config, 0, sizeof(bridge_config));
    memset(&blind_config, 0, sizeof(blind_config));
    memset(&storage_beacon_config, 0, sizeof(storage_beacon_config));
    memset(&storage_params, 0, sizeof(storage_params));
    memset(&recipient, 0, sizeof(recipient));
    memset(&circuit, 0, sizeof(circuit));
    memset(&route, 0, sizeof(route));
    memset(&target, 0, sizeof(target));

    JUNQ_TEST_CHECK_EQ(junq_crypto_init(), JUNQ_OK);
    net = junq_loopback_net_new(8u);
    JUNQ_TEST_CHECK(net != NULL);
    if (net == NULL) {
        return junq_test_finish("test_blind_transport");
    }
    junq_manual_clock_init(&manual, 0u);
    JUNQ_TEST_CHECK_EQ(junq_manual_clock_as_clock(&manual, &clock), JUNQ_OK);
    for (i = 0u; i < sizeof(storage_id); i++) {
        storage_id[i] = (uint8_t)(0x20u + i);
    }
    seed.count = NODE_COUNT;
    for (i = 0u; i < NODE_COUNT; i++) {
        junq_role_flags roles =
            (i == IDX_A) ? JUNQ_ROLE_CLIENT : JUNQ_ROLE_RELAY;

        JUNQ_TEST_CHECK_EQ(junq_identity_generate(&identities[i]), JUNQ_OK);
        ids[i] = make_id((uint8_t)(0x10u + i));
        transports[i] = junq_loopback_transport_new(net, &ids[i], roles);
        JUNQ_TEST_CHECK(transports[i] != NULL);
        if (transports[i] == NULL) {
            goto cleanup;
        }
        seed.ids[i] = ids[i];
        seed.transports[i] = transports[i];
    }
    JUNQ_TEST_CHECK_EQ(junq_identity_generate(&recipient), JUNQ_OK);

    /* Circuit/PoW beacon network (1s epochs for fast circuit tickets). */
    for (i = 0u; i < NODE_COUNT; i++) {
        junq_beacon_config bc;

        JUNQ_TEST_CHECK_EQ(junq_beacon_config_default(&ids[i], &bc),
                           JUNQ_OK);
        bc.identity = &identities[i];
        bc.epoch_ms = 1000u;
        bc.threshold = 2u;
        bc.max_participants = NODE_COUNT;
        beacons[i] = junq_beacon_new(&bc, seed_broadcast, &seed);
        JUNQ_TEST_CHECK(beacons[i] != NULL);
        if (beacons[i] == NULL) {
            goto cleanup;
        }
        seed.beacons[i] = beacons[i];
    }

    /* Separate storage beacon: epoch 0 (hour 0 start) finalized. */
    JUNQ_TEST_CHECK_EQ(junq_beacon_config_default(&ids[IDX_R3],
                                                  &storage_beacon_config),
                       JUNQ_OK);
    storage_beacon_config.identity = &identities[IDX_R3];
    storage_beacon_config.epoch_ms = 15000u;
    storage_beacon_config.threshold = 1u;
    storage_beacon_config.max_participants = 1u;
    storage_beacon = junq_beacon_new(&storage_beacon_config, NULL, NULL);
    JUNQ_TEST_CHECK(storage_beacon != NULL);
    if (storage_beacon == NULL) {
        goto cleanup;
    }
    JUNQ_TEST_CHECK_EQ(junq_beacon_tick(storage_beacon, 0u), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_beacon_tick(storage_beacon, 7500u), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_beacon_tick(storage_beacon, 15000u), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_beacon_seed_for_epoch(
                           storage_beacon, 0u, seed_hour, &fallback),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(fallback, 0);

    junq_storage_params_default(&storage_params);
    storage_params.version = 1u;
    storage_params.column_count = 8u;
    storage_params.rows_per_column = 2u;
    storage_params.record_size = BLIND_RECORD_SIZE;
    storage_params.epoch_ms = 15000u;
    storage_params.pow_params_id = JUNQ_POW_PARAMS_TEST;
    storage_params.min_pow_difficulty = 1u;
    storage_params.max_pow_difficulty = 8u;
    storage_params.max_age_ms = 600000u;
    storage_params.future_skew_ms = 2000u;
    storage_params.value_decay_ms = 10000u;
    storage_params.value_scale = 1024u;
    storage = junq_storage_new(&storage_params);
    JUNQ_TEST_CHECK(storage != NULL);
    if (storage == NULL) {
        goto cleanup;
    }

    /* Proxy bridge on R3 with blind service origin BS-local. */
    bridge_send.server = &server;
    memset(&bridge_config, 0, sizeof(bridge_config));
    bridge_config.send = bridge_send_reverse;
    bridge_config.ctx = &bridge_send;
    bridge = junq_proxy_bridge_new(&bridge_config);
    JUNQ_TEST_CHECK(bridge != NULL);
    if (bridge == NULL) {
        goto cleanup;
    }
    server.bridge = bridge;
    memset(&blind_config, 0, sizeof(blind_config));
    blind_config.storage = storage;
    blind_config.beacon = storage_beacon;
    blind_config.send = junq_proxy_bridge_send_reply;
    blind_config.ctx = bridge;
    blind = junq_blind_service_new(&blind_config);
    JUNQ_TEST_CHECK(blind != NULL);
    if (blind == NULL) {
        goto cleanup;
    }
    target.type = (uint8_t)JUNQ_PROXY_TARGET_BS_LOCAL;
    memcpy(target.federation_id, storage_id, sizeof(target.federation_id));
    memcpy(target.target_id, storage_id, sizeof(target.target_id));
    JUNQ_TEST_CHECK_EQ(junq_proxy_registry_add(
                           junq_proxy_bridge_registry(bridge), &target,
                           junq_blind_service_on_frame, blind),
                       JUNQ_OK);

    /* Services: A client, R1 entry(PoW), R2/R3 trusted relay chain. */
    for (i = 0u; i < NODE_COUNT; i++) {
        junq_service_config config;

        memset(&config, 0, sizeof(config));
        config.identity = &identities[i];
        config.transport = transports[i];
        config.roles = (i == IDX_A) ? JUNQ_ROLE_CLIENT : JUNQ_ROLE_RELAY;
        config.beacon = beacons[i];
        config.clock = clock;
        config.disable_forward_delay = 1;
        if (i == IDX_A) {
            config.on_envelope = on_ack_envelope;
            config.on_reverse_circuit = on_reverse_circuit;
            config.ctx = &client_ctx_data;
        } else {
            config.pow_params_id = JUNQ_POW_PARAMS_TEST;
            config.require_pow = (i == IDX_R1) ? 1 : 0;
        }
        if (i == IDX_R2) {
            config.trusted_entry.enabled = 1;
            config.trusted_entry.node_id = ids[IDX_R1];
            memcpy(config.trusted_entry.sign_pk, identities[IDX_R1].sign_pk,
                   JUNQ_HYBRID_SIGN_PUBLIC_SIZE);
            config.trusted_entry.sign_pk_len = JUNQ_HYBRID_SIGN_PUBLIC_SIZE;
        } else if (i == IDX_R3) {
            config.trusted_entry.enabled = 1;
            config.trusted_entry.node_id = ids[IDX_R2];
            memcpy(config.trusted_entry.sign_pk, identities[IDX_R2].sign_pk,
                   JUNQ_HYBRID_SIGN_PUBLIC_SIZE);
            config.trusted_entry.sign_pk_len = JUNQ_HYBRID_SIGN_PUBLIC_SIZE;
            config.on_proxy_frame = on_server_proxy_frame;
            config.ctx = &server;
        }
        services[i] = junq_service_new(&config);
        JUNQ_TEST_CHECK(services[i] != NULL);
        if (services[i] == NULL) {
            goto cleanup;
        }
    }
    server.service = services[IDX_R3];
    client_ctx_data.circuit = &circuit;
    client_ctx_data.identity = identities[IDX_A];

    {
        junq_client_config cc;

        memset(&cc, 0, sizeof(cc));
        cc.identity = &identities[IDX_A];
        cc.transport = transports[IDX_A];
        cc.beacon = beacons[IDX_A];
        junq_policy_default(&cc.policy);
        cc.pow_params_id = JUNQ_POW_PARAMS_TEST;
        cc.ttl_ms = 60000u;
        client = junq_client_new(&cc);
        JUNQ_TEST_CHECK(client != NULL);
        if (client == NULL) {
            goto cleanup;
        }
    }
    seed.self = IDX_A;
    tick_seeds(&seed, &manual, 1000u);
    tick_seeds(&seed, &manual, 1500u);
    tick_seeds(&seed, &manual, 2000u);
    junq_policy_default(&policy);
    make_route(&route, ids, identities, &policy);
    JUNQ_TEST_CHECK_EQ(junq_circuit_open(client, &route, 2000u, &circuit),
                       JUNQ_OK);
    pump_rounds(&seed, 2000u, 50u);
    JUNQ_TEST_CHECK_EQ(junq_circuit_is_ready(&circuit), 1);
    JUNQ_TEST_CHECK_EQ(client_ctx_data.ready_acks, 1u);

    /* Seal record at hour-0 created_at and put it via onion proxy. */
    JUNQ_TEST_CHECK_EQ(junq_storage_record_seal(
                           &storage_params, seed_hour, 1000u, 1u, 0u,
                           recipient.kem_pk, message, sizeof(message) - 1u,
                           record, sizeof(record), &record_len),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_storage_column_for_salt(
                           &storage_params, seed_hour,
                           (const uint8_t *)"salt", 4u, &col),
                       JUNQ_OK);

    JUNQ_TEST_CHECK_EQ(send_open(client, &circuit, 33u, &target, 2000u),
                       JUNQ_OK);
    pump_rounds(&seed, 2000u, 50u);

    /* PUT chunk 0 and 1 over the real 3-hop circuit. */
    memset(&msg, 0, sizeof(msg));
    msg.op = JUNQ_BLIND_OP_PUT;
    msg.request_id = 7u;
    msg.column = col;
    msg.total_len = BLIND_RECORD_SIZE;
    msg.chunk_index = 0u;
    msg.chunk_count = 2u;
    JUNQ_TEST_CHECK_EQ(send_blind_msg(
                           client, &circuit, &msg, record,
                           JUNQ_BLIND_MAX_CHUNK, seq++, 2000u),
                       JUNQ_OK);
    pump_rounds(&seed, 2000u, 50u);
    JUNQ_TEST_CHECK_EQ(client_ctx_data.response_count, 0u);
    msg.chunk_index = 1u;
    JUNQ_TEST_CHECK_EQ(send_blind_msg(
                           client, &circuit, &msg,
                           record + JUNQ_BLIND_MAX_CHUNK,
                           BLIND_RECORD_SIZE - JUNQ_BLIND_MAX_CHUNK, seq++,
                           2000u),
                       JUNQ_OK);
    pump_rounds(&seed, 2000u, 50u);
    JUNQ_TEST_CHECK_EQ(client_ctx_data.bad_reverse, 0u);
    JUNQ_TEST_CHECK_EQ(client_ctx_data.response_count, 1u);
    JUNQ_TEST_CHECK_EQ(junq_blind_msg_decode(
                           client_ctx_data.responses[0],
                           client_ctx_data.response_len[0], &msg,
                           &decoded_payload, &decoded_payload_len),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(msg.op, JUNQ_BLIND_OP_PUT_ACK);
    JUNQ_TEST_CHECK_EQ(msg.request_id, 7u);
    JUNQ_TEST_CHECK_EQ(msg.result, JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_storage_column_count(storage, 0u, col), 1u);

    /* GET_COLUMN over onion; response chunks return via reverse path. */
    client_ctx_data.response_count = 0u;
    memset(&msg, 0, sizeof(msg));
    msg.op = JUNQ_BLIND_OP_GET_COLUMN;
    msg.request_id = 8u;
    msg.column = col;
    JUNQ_TEST_CHECK_EQ(send_blind_msg(client, &circuit, &msg, NULL, 0u,
                                      seq++, 2000u),
                       JUNQ_OK);
    pump_rounds(&seed, 2000u, 80u);
    JUNQ_TEST_CHECK_EQ(client_ctx_data.bad_reverse, 0u);
    JUNQ_TEST_CHECK_EQ(client_ctx_data.response_count, 2u);
    out_total = 0u;
    for (i = 0u; i < client_ctx_data.response_count; i++) {
        JUNQ_TEST_CHECK_EQ(junq_blind_msg_decode(
                               client_ctx_data.responses[i],
                               client_ctx_data.response_len[i], &msg,
                               &decoded_payload, &decoded_payload_len),
                           JUNQ_OK);
        JUNQ_TEST_CHECK_EQ(msg.op, JUNQ_BLIND_OP_COLUMN_DATA);
        JUNQ_TEST_CHECK_EQ(msg.request_id, 8u);
        JUNQ_TEST_CHECK_EQ(msg.column, col);
        JUNQ_TEST_CHECK_EQ(msg.total_len, BLIND_RECORD_SIZE);
        JUNQ_TEST_CHECK_EQ(msg.chunk_count, 2u);
        JUNQ_TEST_CHECK_EQ(msg.chunk_index, i);
        memcpy(out_records + out_total, decoded_payload,
               decoded_payload_len);
        out_total += decoded_payload_len;
    }
    JUNQ_TEST_CHECK_EQ(out_total, BLIND_RECORD_SIZE);
    JUNQ_TEST_CHECK(memcmp(out_records, record, BLIND_RECORD_SIZE) == 0);
    JUNQ_TEST_CHECK_EQ(junq_storage_record_open(
                           &recipient, out_records, BLIND_RECORD_SIZE,
                           payload_data, sizeof(payload_data), &payload_len,
                           NULL),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(payload_len, sizeof(message) - 1u);
    JUNQ_TEST_CHECK(memcmp(payload_data, message,
                           sizeof(message) - 1u) == 0);
    (void)app_payload;
    (void)app_payload_len;
    (void)bridge_send.failures;
    JUNQ_TEST_CHECK(bridge_send.sends >= 3u);
    JUNQ_TEST_CHECK_EQ(bridge_send.failures, 0u);

    /* Error path over onion: unknown generation ERROR response. */
    client_ctx_data.response_count = 0u;
    memset(&msg, 0, sizeof(msg));
    msg.op = JUNQ_BLIND_OP_GET_COLUMN;
    msg.request_id = 9u;
    msg.column = col;
    msg.generation_version = 99u;
    JUNQ_TEST_CHECK_EQ(send_blind_msg(client, &circuit, &msg, NULL, 0u,
                                      seq++, 2000u),
                       JUNQ_OK);
    pump_rounds(&seed, 2000u, 80u);
    JUNQ_TEST_CHECK_EQ(client_ctx_data.response_count, 1u);
    JUNQ_TEST_CHECK_EQ(junq_blind_msg_decode(
                           client_ctx_data.responses[0],
                           client_ctx_data.response_len[0], &msg,
                           &decoded_payload, &decoded_payload_len),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(msg.op, JUNQ_BLIND_OP_ERROR);
    JUNQ_TEST_CHECK_EQ(msg.result, JUNQ_ERR_NOT_FOUND);

cleanup:
    junq_client_free(client);
    for (i = NODE_COUNT; i-- > 0u;) {
        junq_service_free(services[i]);
        services[i] = NULL;
    }
    junq_blind_service_free(blind);
    junq_proxy_bridge_free(bridge);
    junq_storage_free(storage);
    junq_beacon_free(storage_beacon);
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
    junq_identity_clear(&recipient);
    junq_loopback_net_free(net);
    return junq_test_finish("test_blind_transport");
}
