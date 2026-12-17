#include "junq/beacon.h"
#include "junq/circuit.h"
#include "junq/client.h"
#include "junq/envelope.h"
#include "junq/identity.h"
#include "junq/pow.h"
#include "junq/proxy.h"
#include "junq/proxy_stream.h"
#include "junq/service.h"
#include "junq/transport.h"

#include <string.h>

#include "circuit/circuit_wire.h"
#include "test.h"

#define NODE_COUNT 4u
#define IDX_A 0u
#define IDX_R1 1u
#define IDX_R2 2u
#define IDX_R3 3u

typedef struct seed_net {
    junq_transport *transports[NODE_COUNT];
    junq_node_id ids[NODE_COUNT];
    junq_beacon *beacons[NODE_COUNT];
    size_t count;
    size_t self;
} seed_net;

typedef struct ack_ctx {
    junq_circuit *circuit;
    junq_identity identity;
    unsigned ready_acks;
    uint8_t reverse_frame[JUNQ_PROXY_FRAME_MAX];
    size_t reverse_len;
    unsigned reverse_packets;
    unsigned reverse_bad;
} ack_ctx;

typedef struct proxy_test_ctx {
    junq_proxy_registry registry;
    junq_proxy_session_info session;
    int have_session;
    unsigned bad_frames;
    unsigned opens;
    unsigned data_frames;
    unsigned handler_calls;
    uint32_t last_stream;
    uint64_t last_seq;
    uint8_t data[64];
    size_t data_len;
} proxy_test_ctx;

static junq_node_id make_id(uint8_t tag)
{
    junq_node_id id = {{0u}};

    id.bytes[0] = 0xD1u;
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
    ack_ctx *ack = (ack_ctx *)ctx;
    junq_envelope_info info;
    uint8_t payload[128];
    size_t payload_len = 0u;

    (void)prev_hop;
    if (ack == NULL || ack->circuit == NULL || envelope == NULL) {
        return;
    }
    if (junq_envelope_open(&ack->identity, &ack->identity, envelope, len,
                           now_ms, payload, sizeof(payload), &payload_len,
                           &info) == JUNQ_OK &&
        info.type == JUNQ_ENVELOPE_CONTROL &&
        payload_len == JUNQ_CIRCUIT_ID_SIZE &&
        memcmp(payload, ack->circuit->circuit_id, JUNQ_CIRCUIT_ID_SIZE) ==
            0) {
        ack->circuit->ready = 1;
        ack->ready_acks++;
    }
}

static void on_reverse_circuit(void *ctx, const junq_node_id *prev_hop,
                               const uint8_t *packet, size_t len,
                               uint64_t now_ms)
{
    ack_ctx *ack = (ack_ctx *)ctx;
    uint8_t payload[JUNQ_PROXY_FRAME_MAX];
    size_t payload_len = 0u;

    (void)prev_hop;
    (void)now_ms;
    if (ack == NULL || ack->circuit == NULL || packet == NULL ||
        len == 0u) {
        return;
    }
    if (junq_circuit_reverse_open(ack->circuit, packet, len, payload,
                                  sizeof(payload),
                                  &payload_len) != JUNQ_OK ||
        payload_len > sizeof(ack->reverse_frame)) {
        ack->reverse_bad++;
        return;
    }
    memcpy(ack->reverse_frame, payload, payload_len);
    ack->reverse_len = payload_len;
    ack->reverse_packets++;
}

static junq_status on_origin(void *ctx, const junq_proxy_session_info *session,
                             const junq_proxy_frame *frame, uint64_t now_ms)
{
    proxy_test_ctx *test = (proxy_test_ctx *)ctx;

    (void)now_ms;
    if (test == NULL || session == NULL || frame == NULL) {
        return JUNQ_ERR_INVALID;
    }
    test->handler_calls++;
    test->last_stream = session->stream_id;
    test->last_seq = frame->seq;
    if (frame->type == (uint8_t)JUNQ_PROXY_FRAME_DATA) {
        test->data_frames++;
        test->data_len = frame->payload_len;
        if (frame->payload_len <= sizeof(test->data) &&
            frame->payload_len != 0u) {
            memcpy(test->data, frame->payload, frame->payload_len);
        }
    }
    return JUNQ_OK;
}

static void on_proxy_frame(void *ctx, const junq_node_id *prev_hop,
                           const uint8_t circuit_id[16],
                           const uint8_t *bytes, size_t len,
                           uint64_t now_ms)
{
    proxy_test_ctx *test = (proxy_test_ctx *)ctx;
    junq_proxy_frame frame;
    size_t consumed = 0u;

    (void)prev_hop;
    (void)circuit_id;
    if (test == NULL || bytes == NULL || len == 0u) {
        return;
    }
    if (junq_proxy_frame_decode(bytes, len, &frame, &consumed) != JUNQ_OK) {
        test->bad_frames++;
        return;
    }
    if (frame.type == (uint8_t)JUNQ_PROXY_FRAME_OPEN) {
        if (junq_proxy_open_session(&frame, &test->session) != JUNQ_OK) {
            test->bad_frames++;
            return;
        }
        test->have_session = 1;
        test->opens++;
        (void)junq_proxy_registry_dispatch(&test->registry, &test->session,
                                           &frame, now_ms);
        return;
    }
    if (!test->have_session) {
        test->bad_frames++;
        return;
    }
    if (junq_proxy_registry_dispatch(&test->registry, &test->session, &frame,
                                     now_ms) != JUNQ_OK) {
        test->bad_frames++;
    }
}

typedef struct stream_circuit_ctx {
    junq_client *client;
    junq_circuit *circuit;
    unsigned sends;
} stream_circuit_ctx;

static junq_status stream_send_via_circuit(void *ctx, uint32_t stream_id,
                                           const uint8_t *frame_bytes,
                                           size_t len, uint64_t now_ms)
{
    stream_circuit_ctx *stream = (stream_circuit_ctx *)ctx;

    (void)stream_id;
    if (stream == NULL) {
        return JUNQ_ERR_INVALID;
    }
    stream->sends++;
    return junq_circuit_send_proxy(stream->client, stream->circuit,
                                   frame_bytes, len, now_ms);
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
    ack_ctx ack;
    proxy_test_ctx proxy;
    junq_proxy_target target;
    junq_client *client = NULL;
    junq_circuit circuit;
    junq_proxy_streams *streams = NULL;
    stream_circuit_ctx stream_ctx;
    junq_onion_route route;
    junq_policy policy;
    uint8_t frame_buf[JUNQ_PROXY_FRAME_MAX];
    uint8_t target_buf[JUNQ_PROXY_TARGET_MAX];
    size_t frame_len = 0u;
    size_t target_len = 0u;
    size_t i;
    junq_proxy_frame frame;

    memset(identities, 0, sizeof(identities));
    memset(&seed, 0, sizeof(seed));
    memset(&ack, 0, sizeof(ack));
    memset(&proxy, 0, sizeof(proxy));
    memset(&target, 0, sizeof(target));
    memset(&circuit, 0, sizeof(circuit));
    memset(&stream_ctx, 0, sizeof(stream_ctx));
    memset(&route, 0, sizeof(route));

    JUNQ_TEST_CHECK_EQ(junq_crypto_init(), JUNQ_OK);
    net = junq_loopback_net_new(8u);
    JUNQ_TEST_CHECK(net != NULL);
    if (net == NULL) {
        return junq_test_finish("test_proxy_transport");
    }
    junq_manual_clock_init(&manual, 0u);
    JUNQ_TEST_CHECK_EQ(junq_manual_clock_as_clock(&manual, &clock), JUNQ_OK);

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

    /* Services are created before beacon ticks so control messages arrive. */
    for (i = 0u; i < NODE_COUNT; i++) {
        junq_beacon_config beacon_config;

        JUNQ_TEST_CHECK_EQ(junq_beacon_config_default(&ids[i],
                                                      &beacon_config),
                           JUNQ_OK);
        beacon_config.identity = &identities[i];
        beacon_config.epoch_ms = 1000u;
        beacon_config.threshold = 2u;
        beacon_config.max_participants = NODE_COUNT;
        beacons[i] = junq_beacon_new(&beacon_config, seed_broadcast, &seed);
        JUNQ_TEST_CHECK(beacons[i] != NULL);
        if (beacons[i] == NULL) {
            goto cleanup;
        }
        seed.beacons[i] = beacons[i];
    }

    junq_proxy_registry_init(&proxy.registry);
    target.type = (uint8_t)JUNQ_PROXY_TARGET_BS_LOCAL;
    memset(target.federation_id, 0x42, sizeof(target.federation_id));
    memset(target.target_id, 0x24, sizeof(target.target_id));
    target.capability_len = 3u;
    target.capability[0] = 'b';
    target.capability[1] = 's';
    target.capability[2] = '0';
    JUNQ_TEST_CHECK_EQ(junq_proxy_registry_add(&proxy.registry, &target,
                                               on_origin, &proxy),
                       JUNQ_OK);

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
            config.ctx = &ack;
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
            config.on_proxy_frame = on_proxy_frame;
            config.ctx = &proxy;
        }
        services[i] = junq_service_new(&config);
        JUNQ_TEST_CHECK(services[i] != NULL);
        if (services[i] == NULL) {
            goto cleanup;
        }
    }
    ack.circuit = &circuit;
    ack.identity = identities[IDX_A];

    {
        junq_client_config config;

        memset(&config, 0, sizeof(config));
        config.identity = &identities[IDX_A];
        config.transport = transports[IDX_A];
        config.beacon = beacons[IDX_A];
        junq_policy_default(&config.policy);
        config.pow_params_id = JUNQ_POW_PARAMS_TEST;
        config.ttl_ms = 60000u;
        client = junq_client_new(&config);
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
    JUNQ_TEST_CHECK_EQ(ack.ready_acks, 1u);

    /* OPEN frame through 3-hop onion circuit reaches exit origin. */
    memset(&frame, 0, sizeof(frame));
    frame.type = JUNQ_PROXY_FRAME_OPEN;
    frame.stream_id = 11u;
    frame.seq = 1u;
    JUNQ_TEST_CHECK_EQ(junq_proxy_target_encode(
                           &target, target_buf, sizeof(target_buf),
                           &target_len),
                       JUNQ_OK);
    frame.payload = target_buf;
    frame.payload_len = target_len;
    JUNQ_TEST_CHECK_EQ(junq_proxy_frame_encode(&frame, frame_buf,
                                               sizeof(frame_buf),
                                               &frame_len),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_circuit_send_proxy(client, &circuit, frame_buf,
                                               frame_len, 2000u),
                       JUNQ_OK);
    pump_rounds(&seed, 2000u, 50u);
    JUNQ_TEST_CHECK_EQ(proxy.opens, 1u);
    JUNQ_TEST_CHECK_EQ(proxy.bad_frames, 0u);
    JUNQ_TEST_CHECK_EQ(proxy.session.stream_id, 11u);
    JUNQ_TEST_CHECK_EQ(proxy.session.target.type, target.type);
    JUNQ_TEST_CHECK(memcmp(proxy.session.target.federation_id,
                           target.federation_id,
                           JUNQ_PROXY_FEDERATION_ID_SIZE) == 0);

    /* DATA frame carries opaque application payload. */
    {
        static const uint8_t payload[] = "proxy-payload";
        uint8_t padded[512];

        memset(&frame, 0, sizeof(frame));
        frame.type = JUNQ_PROXY_FRAME_DATA;
        frame.stream_id = 11u;
        frame.seq = 2u;
        frame.ack = 1u;
        frame.window = 64u;
        frame.payload = payload;
        frame.payload_len = sizeof(payload) - 1u;
        JUNQ_TEST_CHECK_EQ(junq_proxy_frame_encode_padded(
                               &frame, padded, sizeof(padded), &frame_len),
                           JUNQ_OK);
        JUNQ_TEST_CHECK_EQ(junq_circuit_send_proxy(client, &circuit, padded,
                                                   frame_len, 2000u),
                           JUNQ_OK);
        pump_rounds(&seed, 2000u, 50u);
        JUNQ_TEST_CHECK_EQ(proxy.bad_frames, 0u);
        JUNQ_TEST_CHECK_EQ(proxy.data_frames, 1u);
        JUNQ_TEST_CHECK_EQ(proxy.last_stream, 11u);
        JUNQ_TEST_CHECK_EQ(proxy.last_seq, 2u);
        JUNQ_TEST_CHECK_EQ(proxy.data_len, sizeof(payload) - 1u);
        JUNQ_TEST_CHECK(memcmp(proxy.data, payload,
                               sizeof(payload) - 1u) == 0);
    }

    /* COVER proxy frame is forwarded as a valid frame and dropped at exit. */
    {
        uint8_t cover[512];
        unsigned calls_before = proxy.handler_calls;
        unsigned data_before = proxy.data_frames;
        const junq_service_stats *r3 = junq_service_stats_get(services[IDX_R3]);

        JUNQ_TEST_CHECK(r3 != NULL);
        JUNQ_TEST_CHECK_EQ(junq_proxy_cover_encode(cover, sizeof(cover),
                                                   &frame_len),
                           JUNQ_OK);
        JUNQ_TEST_CHECK_EQ(junq_circuit_send_proxy(client, &circuit, cover,
                                                   frame_len, 2000u),
                           JUNQ_OK);
        pump_rounds(&seed, 2000u, 50u);
        JUNQ_TEST_CHECK_EQ(proxy.bad_frames, 0u);
        JUNQ_TEST_CHECK_EQ(proxy.handler_calls, calls_before);
        JUNQ_TEST_CHECK_EQ(proxy.data_frames, data_before);
        JUNQ_TEST_CHECK(r3 != NULL && r3->proxy_cover_drops >= 1u);
        JUNQ_TEST_CHECK(r3 != NULL && r3->proxy_frames_rx >= 2u);
    }

    /* Invalid raw payload is rejected before entering the circuit. */
    JUNQ_TEST_CHECK_EQ(junq_circuit_send_proxy(client, &circuit, frame_buf,
                                               3u, 2000u),
                       JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_circuit_send_proxy(client, &circuit, NULL, 0u,
                                               2000u),
                       JUNQ_ERR_INVALID);

    /* Streaming proxy API over the same real circuit. */
    {
        junq_proxy_stream_config sc;
        static const uint8_t stream_payload[] = "stream-api-payload";
        unsigned data_before = proxy.data_frames;

        memset(&sc, 0, sizeof(sc));
        stream_ctx.client = client;
        stream_ctx.circuit = &circuit;
        sc.send = stream_send_via_circuit;
        sc.ctx = &stream_ctx;
        sc.window_frames = 4u;
        sc.retry_ms = 1000u;
        streams = junq_proxy_streams_new(&sc);
        JUNQ_TEST_CHECK(streams != NULL);
        if (streams != NULL) {
            JUNQ_TEST_CHECK_EQ(junq_proxy_stream_connect(
                                   streams, 22u, &target, 2000u),
                               JUNQ_OK);
            pump_rounds(&seed, 2000u, 50u);
            JUNQ_TEST_CHECK_EQ(proxy.opens, 2u);
            JUNQ_TEST_CHECK_EQ(proxy.bad_frames, 0u);
            JUNQ_TEST_CHECK_EQ(junq_proxy_stream_send(
                                   streams, 22u, stream_payload,
                                   sizeof(stream_payload) - 1u, 2000u),
                               JUNQ_OK);
            pump_rounds(&seed, 2000u, 50u);
            JUNQ_TEST_CHECK_EQ(proxy.data_frames, data_before + 1u);
            JUNQ_TEST_CHECK_EQ(proxy.last_stream, 22u);
            JUNQ_TEST_CHECK_EQ(proxy.data_len,
                               sizeof(stream_payload) - 1u);
            JUNQ_TEST_CHECK(memcmp(proxy.data, stream_payload,
                                   sizeof(stream_payload) - 1u) == 0);

            /* Reverse path: exit origin sends a proxy reply back through
             * R3 -> R2 -> R1 -> client with per-hop reverse-key wrapping. */
            {
                static const uint8_t reply[] = "proxy-reply";
                junq_proxy_frame reply_frame;
                junq_proxy_frame decoded_reply;
                uint8_t reply_buf[JUNQ_PROXY_FRAME_MAX];
                size_t reply_len = 0u;
                size_t consumed = 0u;
                uint8_t recv_buf[64];
                size_t recv_len = 0u;

                memset(&reply_frame, 0, sizeof(reply_frame));
                reply_frame.type = JUNQ_PROXY_FRAME_DATA;
                reply_frame.stream_id = 22u;
                reply_frame.seq = 1u;
                reply_frame.payload = reply;
                reply_frame.payload_len = sizeof(reply) - 1u;
                JUNQ_TEST_CHECK_EQ(junq_proxy_frame_encode_padded(
                                       &reply_frame, reply_buf, 512u,
                                       &reply_len),
                                   JUNQ_OK);
                JUNQ_TEST_CHECK_EQ(junq_service_circuit_send_reverse(
                                       services[IDX_R1], circuit.circuit_id,
                                       reply_buf, reply_len, 2000u),
                                   JUNQ_ERR_ROLE);
                JUNQ_TEST_CHECK_EQ(junq_service_circuit_send_reverse(
                                       services[IDX_R3], circuit.circuit_id,
                                       reply_buf, reply_len, 2000u),
                                   JUNQ_OK);
                pump_rounds(&seed, 2000u, 50u);
                JUNQ_TEST_CHECK_EQ(ack.reverse_bad, 0u);
                JUNQ_TEST_CHECK_EQ(ack.reverse_packets, 1u);
                JUNQ_TEST_CHECK_EQ(ack.reverse_len, reply_len);
                JUNQ_TEST_CHECK(memcmp(ack.reverse_frame, reply_buf,
                                       reply_len) == 0);
                JUNQ_TEST_CHECK_EQ(junq_proxy_frame_decode(
                                       ack.reverse_frame, ack.reverse_len,
                                       &decoded_reply, &consumed),
                                   JUNQ_OK);
                JUNQ_TEST_CHECK_EQ(decoded_reply.type,
                                   JUNQ_PROXY_FRAME_DATA);
                JUNQ_TEST_CHECK_EQ(junq_proxy_streams_on_frame(
                                       streams, &decoded_reply, 2000u),
                                   JUNQ_OK);
                JUNQ_TEST_CHECK_EQ(junq_proxy_stream_recv(
                                       streams, 22u, recv_buf,
                                       sizeof(recv_buf), &recv_len),
                                   JUNQ_OK);
                JUNQ_TEST_CHECK_EQ(recv_len, sizeof(reply) - 1u);
                JUNQ_TEST_CHECK(memcmp(recv_buf, reply,
                                       sizeof(reply) - 1u) == 0);
                pump_rounds(&seed, 2000u, 50u);
            }
            JUNQ_TEST_CHECK_EQ(junq_proxy_stream_close(streams, 22u, 2000u),
                               JUNQ_OK);
            pump_rounds(&seed, 2000u, 50u);
            JUNQ_TEST_CHECK_EQ(proxy.bad_frames, 0u);
            JUNQ_TEST_CHECK(stream_ctx.sends >= 4u);
        }
    }

cleanup:
    junq_proxy_streams_free(streams);
    junq_client_free(client);
    for (i = NODE_COUNT; i-- > 0u;) {
        junq_service_free(services[i]);
        services[i] = NULL;
    }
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
    return junq_test_finish("test_proxy_transport");
}
