#include "junq/beacon.h"
#include "junq/proxy.h"
#include "junq/seed_history.h"
#include "junq/seedchain.h"

#include <string.h>

#include "junq/crypto.h"
#include "junq/identity.h"
#include "test.h"

#define RECV_CAP 16384u

typedef struct send_ctx {
    uint8_t response[RECV_CAP];
    size_t response_len;
    unsigned frames;
    unsigned more_flags;
    unsigned bad;
    int overflow;
} send_ctx;

static junq_node_id make_id(uint8_t tag)
{
    junq_node_id id = {{0u}};

    id.bytes[0] = 0xE1u;
    id.bytes[31] = tag;
    return id;
}

static junq_status send_frame(void *ctx, const junq_proxy_session_info *session,
                              const uint8_t *frame_bytes, size_t len,
                              uint64_t now_ms)
{
    send_ctx *send = (send_ctx *)ctx;
    junq_proxy_frame frame;
    size_t consumed = 0u;

    (void)now_ms;
    if (send == NULL || session == NULL || frame_bytes == NULL) {
        return JUNQ_ERR_INVALID;
    }
    if (junq_proxy_frame_decode(frame_bytes, len, &frame, &consumed) !=
            JUNQ_OK ||
        frame.type != (uint8_t)JUNQ_PROXY_FRAME_DATA ||
        frame.stream_id != session->stream_id) {
        send->bad++;
        return JUNQ_ERR_INVALID;
    }
    send->frames++;
    if ((frame.flags & JUNQ_PROXY_FRAME_FLAG_MORE) != 0u) {
        send->more_flags++;
    }
    if (send->response_len + frame.payload_len > sizeof(send->response)) {
        send->overflow = 1;
        return JUNQ_ERR_LIMIT;
    }
    if (frame.payload_len != 0u) {
        memcpy(send->response + send->response_len, frame.payload,
               frame.payload_len);
        send->response_len += frame.payload_len;
    }
    return JUNQ_OK;
}

int main(void)
{
    const uint64_t base_ms = 1700000025000ull;
    const uint64_t epoch_ms = 15000u;
    const uint64_t base_epoch = base_ms / epoch_ms;
    junq_node_id id = make_id(1u);
    junq_identity identity;
    junq_beacon_config beacon_config;
    junq_beacon *beacon = NULL;
    junq_seed_history service;
    junq_seed_history_config service_config;
    junq_proxy_registry registry;
    junq_proxy_session_info session;
    junq_proxy_target target;
    junq_seed_history_request request;
    junq_seed_history_request decoded_request;
    junq_proxy_frame request_frame;
    junq_seedchain_entry entries[10];
    junq_seedchain_entry decoded_entries[10];
    junq_seedchain_checkpoint checkpoint;
    junq_seedchain_allowlist_entry allow[1];
    send_ctx send;
    uint8_t req_bytes[JUNQ_SEED_HISTORY_REQ_SIZE];
    size_t count = 0u;
    uint8_t zero_hash[JUNQ_SEEDCHAIN_HASH_SIZE];
    size_t i;

    memset(&identity, 0, sizeof(identity));
    memset(&service, 0, sizeof(service));
    memset(&registry, 0, sizeof(registry));
    memset(&session, 0, sizeof(session));
    memset(&target, 0, sizeof(target));
    memset(&send, 0, sizeof(send));
    memset(zero_hash, 0, sizeof(zero_hash));
    JUNQ_TEST_CHECK_EQ(junq_crypto_init(), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_identity_generate(&identity), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_beacon_config_default(&id, &beacon_config),
                       JUNQ_OK);
    beacon_config.identity = &identity;
    beacon_config.epoch_ms = epoch_ms;
    beacon_config.threshold = 1u;
    beacon_config.max_participants = 1u;
    beacon = junq_beacon_new(&beacon_config, NULL, NULL);
    JUNQ_TEST_CHECK(beacon != NULL);
    if (beacon == NULL) {
        junq_identity_clear(&identity);
        return junq_test_finish("test_seed_history");
    }
    for (i = 0u; i < 5u; i++) {
        uint64_t start = base_ms + (uint64_t)i * epoch_ms;

        JUNQ_TEST_CHECK_EQ(junq_beacon_tick(beacon, start), JUNQ_OK);
        JUNQ_TEST_CHECK_EQ(junq_beacon_tick(beacon, start + epoch_ms / 2u),
                           JUNQ_OK);
        JUNQ_TEST_CHECK_EQ(junq_beacon_tick(beacon, start + epoch_ms),
                           JUNQ_OK);
    }
    JUNQ_TEST_CHECK_EQ(junq_beacon_history_count(beacon), 5u);

    memset(allow, 0, sizeof(allow));
    allow[0].node_id = id;
    memcpy(allow[0].sign_pk, identity.sign_pk,
           JUNQ_HYBRID_SIGN_PUBLIC_SIZE);

    memset(&service_config, 0, sizeof(service_config));
    service_config.beacon = beacon;
    service_config.identity = &identity;
    service_config.node_id = &id;
    service_config.send = send_frame;
    service_config.ctx = &send;
    JUNQ_TEST_CHECK_EQ(junq_seed_history_init(NULL, &service_config),
                       JUNQ_ERR_INVALID);
    service_config.send = NULL;
    JUNQ_TEST_CHECK_EQ(junq_seed_history_init(&service, &service_config),
                       JUNQ_ERR_INVALID);
    service_config.send = send_frame;
    JUNQ_TEST_CHECK_EQ(junq_seed_history_init(&service, &service_config),
                       JUNQ_OK);

    target.type = (uint8_t)JUNQ_PROXY_TARGET_FEDERATION_SERVICE;
    memset(target.federation_id, 0x33, sizeof(target.federation_id));
    memset(target.target_id, 0x44, sizeof(target.target_id));
    JUNQ_TEST_CHECK_EQ(junq_proxy_registry_add(
                           &registry, &target, junq_seed_history_on_frame,
                           &service),
                       JUNQ_OK);
    session.stream_id = 55u;
    session.target = target;

    /* Full history request -> response split across padded DATA frames. */
    memset(&request, 0, sizeof(request));
    request.from_epoch = 0u;
    JUNQ_TEST_CHECK_EQ(junq_seed_history_request_encode(&request,
                                                        req_bytes),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_seed_history_request_decode(req_bytes,
                                                        &decoded_request),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(decoded_request.from_epoch, 0u);
    memset(&request_frame, 0, sizeof(request_frame));
    request_frame.type = JUNQ_PROXY_FRAME_DATA;
    request_frame.stream_id = 55u;
    request_frame.seq = 10u;
    request_frame.payload = req_bytes;
    request_frame.payload_len = sizeof(req_bytes);
    JUNQ_TEST_CHECK_EQ(junq_proxy_registry_dispatch(
                           &registry, &session, &request_frame, 123u),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(send.bad, 0u);
    JUNQ_TEST_CHECK_EQ(send.overflow, 0);
    JUNQ_TEST_CHECK(send.frames >= 2u);
    JUNQ_TEST_CHECK_EQ(send.more_flags + 1u, send.frames);
    JUNQ_TEST_CHECK_EQ(junq_seed_history_response_decode(
                           send.response, send.response_len, decoded_entries,
                           10u, &count, &checkpoint),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(count, 5u);
    for (i = 0u; i < count; i++) {
        JUNQ_TEST_CHECK_EQ(junq_beacon_history_entry(beacon, i,
                                                     &entries[i]),
                           JUNQ_OK);
        JUNQ_TEST_CHECK_EQ(decoded_entries[i].epoch, base_epoch + i);
        JUNQ_TEST_CHECK_EQ(decoded_entries[i].epoch, entries[i].epoch);
        JUNQ_TEST_CHECK(memcmp(decoded_entries[i].hash, entries[i].hash,
                               JUNQ_SEEDCHAIN_HASH_SIZE) == 0);
    }
    JUNQ_TEST_CHECK_EQ(junq_seedchain_verify_history(
                           decoded_entries, count, 0u, zero_hash, &checkpoint,
                           allow, 1u, 1u),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_seedchain_checkpoint_verify(&checkpoint, allow,
                                                        1u, 1u),
                       JUNQ_OK);

    /* Checkpoint wire codec roundtrip and tamper/length checks. */
    {
        uint8_t cp_wire[JUNQ_SEEDCHAIN_CHECKPOINT_WIRE_MAX];
        size_t cp_len = 0u;
        junq_seedchain_checkpoint decoded_cp;

        JUNQ_TEST_CHECK_EQ(junq_seedchain_checkpoint_encode(
                               &checkpoint, cp_wire, sizeof(cp_wire),
                               &cp_len),
                           JUNQ_OK);
        JUNQ_TEST_CHECK_EQ(junq_seedchain_checkpoint_decode(cp_wire, cp_len,
                                                            &decoded_cp),
                           JUNQ_OK);
        JUNQ_TEST_CHECK_EQ(junq_seedchain_checkpoint_verify(
                               &decoded_cp, allow, 1u, 1u),
                           JUNQ_OK);
        cp_wire[0] = 'X';
        JUNQ_TEST_CHECK_EQ(junq_seedchain_checkpoint_decode(cp_wire, cp_len,
                                                            &decoded_cp),
                           JUNQ_ERR_INVALID);
        cp_wire[0] = 'J';
        JUNQ_TEST_CHECK_EQ(junq_seedchain_checkpoint_decode(cp_wire,
                                                            cp_len - 1u,
                                                            &decoded_cp),
                           JUNQ_ERR_INVALID);
        JUNQ_TEST_CHECK_EQ(junq_seedchain_checkpoint_encode(
                               &checkpoint, cp_wire, 10u, &cp_len),
                           JUNQ_ERR_LIMIT);
    }

    /* Delta request: only epochs after from_epoch. */
    memset(&send, 0, sizeof(send));
    request.flags = JUNQ_SEED_HISTORY_REQ_FLAG_DELTA;
    request.from_epoch = base_epoch + 2u;
    JUNQ_TEST_CHECK_EQ(junq_seed_history_request_encode(&request,
                                                        req_bytes),
                       JUNQ_OK);
    request_frame.payload = req_bytes;
    request_frame.payload_len = sizeof(req_bytes);
    JUNQ_TEST_CHECK_EQ(junq_proxy_registry_dispatch(
                           &registry, &session, &request_frame, 124u),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_seed_history_response_decode(
                           send.response, send.response_len, decoded_entries,
                           10u, &count, &checkpoint),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(count, 2u);
    JUNQ_TEST_CHECK_EQ(decoded_entries[0].epoch, base_epoch + 3u);
    JUNQ_TEST_CHECK_EQ(decoded_entries[1].epoch, base_epoch + 4u);
    JUNQ_TEST_CHECK_EQ(junq_seedchain_verify_history(
                           decoded_entries, count, base_epoch + 2u,
                           entries[2].hash, &checkpoint, allow, 1u, 1u),
                       JUNQ_OK);

    /* Request beyond head gives zero entries and the head checkpoint. */
    memset(&send, 0, sizeof(send));
    request.from_epoch = base_epoch + 100u;
    JUNQ_TEST_CHECK_EQ(junq_seed_history_request_encode(&request,
                                                        req_bytes),
                       JUNQ_OK);
    request_frame.payload = req_bytes;
    request_frame.payload_len = sizeof(req_bytes);
    JUNQ_TEST_CHECK_EQ(junq_proxy_registry_dispatch(
                           &registry, &session, &request_frame, 125u),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_seed_history_response_decode(
                           send.response, send.response_len, decoded_entries,
                           10u, &count, &checkpoint),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(count, 0u);
    JUNQ_TEST_CHECK_EQ(junq_seedchain_verify_history(
                           NULL, 0u, entries[4].epoch, entries[4].hash,
                           &checkpoint, allow, 1u, 1u),
                       JUNQ_OK);

    /* Bad request frame/payload and no-history server errors. */
    request_frame.payload_len = 3u;
    JUNQ_TEST_CHECK_EQ(junq_proxy_registry_dispatch(
                           &registry, &session, &request_frame, 126u),
                       JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_seed_history_request_encode(&request,
                                                        req_bytes),
                       JUNQ_OK);
    req_bytes[0] = 'X';
    JUNQ_TEST_CHECK_EQ(junq_seed_history_request_decode(req_bytes,
                                                        &decoded_request),
                       JUNQ_ERR_INVALID);
    {
        junq_node_id id2 = make_id(2u);
        junq_beacon_config bc2;
        junq_beacon *empty = NULL;
        junq_seed_history empty_service;
        junq_seed_history_config empty_config;

        JUNQ_TEST_CHECK_EQ(junq_beacon_config_default(&id2, &bc2), JUNQ_OK);
        bc2.identity = &identity;
        bc2.epoch_ms = epoch_ms;
        bc2.threshold = 1u;
        bc2.max_participants = 1u;
        empty = junq_beacon_new(&bc2, NULL, NULL);
        JUNQ_TEST_CHECK(empty != NULL);
        if (empty != NULL) {
            memset(&empty_config, 0, sizeof(empty_config));
            empty_config.beacon = empty;
            empty_config.identity = &identity;
            empty_config.node_id = &id2;
            empty_config.send = send_frame;
            empty_config.ctx = &send;
            JUNQ_TEST_CHECK_EQ(junq_seed_history_init(&empty_service,
                                                      &empty_config),
                               JUNQ_OK);
            request.from_epoch = 0u;
            memset(&request_frame, 0, sizeof(request_frame));
            request_frame.type = JUNQ_PROXY_FRAME_DATA;
            request_frame.stream_id = 55u;
            request_frame.payload = req_bytes;
            request_frame.payload_len = sizeof(req_bytes);
            JUNQ_TEST_CHECK_EQ(junq_seed_history_request_encode(
                                   &request, req_bytes),
                               JUNQ_OK);
            JUNQ_TEST_CHECK_EQ(junq_seed_history_on_frame(
                                   &empty_service, &session, &request_frame,
                                   127u),
                               JUNQ_ERR_NOT_FOUND);
            request_frame.payload_len = 3u;
            JUNQ_TEST_CHECK_EQ(junq_seed_history_on_frame(
                                   &empty_service, &session, &request_frame,
                                   127u),
                               JUNQ_ERR_INVALID);
            junq_beacon_free(empty);
        }
    }

    /* COVER frame is a no-op for the handler; bad response decode fails. */
    request_frame.type = JUNQ_PROXY_FRAME_COVER;
    JUNQ_TEST_CHECK_EQ(junq_seed_history_on_frame(&service, &session,
                                                  &request_frame, 128u),
                       JUNQ_OK);
    send.response[0] = 'X';
    JUNQ_TEST_CHECK_EQ(junq_seed_history_response_decode(
                           send.response, send.response_len, decoded_entries,
                           10u, &count, &checkpoint),
                       JUNQ_ERR_INVALID);

    junq_beacon_free(beacon);
    junq_identity_clear(&identity);
    return junq_test_finish("test_seed_history");
}
