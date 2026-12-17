#include "junq/proxy_bridge.h"

#include <string.h>

#include "junq/crypto.h"
#include "test.h"

typedef struct bridge_send_ctx {
    uint8_t circuit_id[16];
    uint8_t frame[JUNQ_PROXY_FRAME_MAX];
    size_t frame_len;
    unsigned count;
} bridge_send_ctx;

typedef struct bridge_origin_ctx {
    junq_proxy_bridge *bridge;
    unsigned calls;
    uint32_t last_stream;
    uint64_t last_seq;
    uint8_t reply_flag;
} bridge_origin_ctx;

static junq_status bridge_send(void *ctx, const uint8_t circuit_id[16],
                               const uint8_t *frame_bytes, size_t len,
                               uint64_t now_ms)
{
    bridge_send_ctx *send = (bridge_send_ctx *)ctx;

    (void)now_ms;
    if (send == NULL || circuit_id == NULL || frame_bytes == NULL ||
        len == 0u || len > sizeof(send->frame)) {
        return JUNQ_ERR_INVALID;
    }
    memcpy(send->circuit_id, circuit_id, 16u);
    memcpy(send->frame, frame_bytes, len);
    send->frame_len = len;
    send->count++;
    return JUNQ_OK;
}

static junq_status bridge_origin(void *ctx,
                                 const junq_proxy_session_info *session,
                                 const junq_proxy_frame *frame,
                                 uint64_t now_ms)
{
    bridge_origin_ctx *origin = (bridge_origin_ctx *)ctx;
    uint8_t payload[8] = "reply";
    uint8_t reply_buf[JUNQ_PROXY_FRAME_MAX];
    junq_proxy_frame reply;
    size_t reply_len = 0u;

    if (origin == NULL || session == NULL || frame == NULL) {
        return JUNQ_ERR_INVALID;
    }
    origin->calls++;
    origin->last_stream = session->stream_id;
    origin->last_seq = frame->seq;
    if (!origin->reply_flag) {
        return JUNQ_OK;
    }
    memset(&reply, 0, sizeof(reply));
    reply.type = JUNQ_PROXY_FRAME_DATA;
    reply.stream_id = session->stream_id;
    reply.seq = frame->seq + 1u;
    reply.payload = payload;
    reply.payload_len = 5u;
    if (junq_proxy_frame_encode_padded(&reply, reply_buf, sizeof(reply_buf),
                                       &reply_len) != JUNQ_OK) {
        return JUNQ_ERR_STATE;
    }
    return junq_proxy_bridge_send_reply(origin->bridge, session, reply_buf,
                                        reply_len, now_ms);
}

static junq_proxy_target make_target(void)
{
    junq_proxy_target target;

    memset(&target, 0, sizeof(target));
    target.type = (uint8_t)JUNQ_PROXY_TARGET_BS_LOCAL;
    memset(target.federation_id, 0x71, sizeof(target.federation_id));
    memset(target.target_id, 0x72, sizeof(target.target_id));
    return target;
}

int main(void)
{
    junq_proxy_bridge_config config;
    junq_proxy_bridge *bridge = NULL;
    junq_proxy_target target = make_target();
    junq_proxy_session_info session;
    junq_proxy_frame frame;
    bridge_send_ctx send;
    bridge_origin_ctx origin;
    uint8_t circuit_id[16];
    uint8_t target_buf[JUNQ_PROXY_TARGET_MAX];
    uint8_t frame_buf[JUNQ_PROXY_FRAME_MAX];
    uint8_t cover_buf[JUNQ_PROXY_FRAME_MAX];
    size_t target_len = 0u;
    size_t frame_len = 0u;
    size_t cover_len = 0u;
    size_t i;

    memset(&send, 0, sizeof(send));
    memset(&origin, 0, sizeof(origin));
    memset(&session, 0, sizeof(session));
    memset(circuit_id, 0xA5, sizeof(circuit_id));
    for (i = 0u; i < sizeof(circuit_id); i++) {
        circuit_id[i] = (uint8_t)(0x90u + i);
    }
    JUNQ_TEST_CHECK_EQ(junq_crypto_init(), JUNQ_OK);

    memset(&config, 0, sizeof(config));
    config.send = bridge_send;
    config.ctx = &send;
    JUNQ_TEST_CHECK(junq_proxy_bridge_new(NULL) == NULL);
    config.send = NULL;
    JUNQ_TEST_CHECK(junq_proxy_bridge_new(&config) == NULL);
    config.send = bridge_send;
    bridge = junq_proxy_bridge_new(&config);
    JUNQ_TEST_CHECK(bridge != NULL);
    if (bridge == NULL) {
        return junq_test_finish("test_proxy_bridge");
    }
    JUNQ_TEST_CHECK(junq_proxy_bridge_registry(NULL) == NULL);
    origin.bridge = bridge;
    origin.reply_flag = 1u;
    JUNQ_TEST_CHECK_EQ(junq_proxy_registry_add(
                           junq_proxy_bridge_registry(bridge), &target,
                           bridge_origin, &origin),
                       JUNQ_OK);

    /* OPEN establishes session; bridge does not dispatch OPEN to origin. */
    JUNQ_TEST_CHECK_EQ(junq_proxy_target_encode(&target, target_buf,
                                                sizeof(target_buf),
                                                &target_len),
                       JUNQ_OK);
    memset(&frame, 0, sizeof(frame));
    frame.type = JUNQ_PROXY_FRAME_OPEN;
    frame.stream_id = 5u;
    frame.payload = target_buf;
    frame.payload_len = target_len;
    JUNQ_TEST_CHECK_EQ(junq_proxy_frame_encode_padded(
                           &frame, frame_buf, sizeof(frame_buf),
                           &frame_len),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_proxy_bridge_on_proxy_frame(
                           bridge, NULL, circuit_id, frame_buf, frame_len,
                           100u),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(origin.calls, 0u);

    /* DATA dispatches to origin; origin reply uses current circuit_id. */
    memset(&frame, 0, sizeof(frame));
    frame.type = JUNQ_PROXY_FRAME_DATA;
    frame.stream_id = 5u;
    frame.seq = 1u;
    frame.payload = (const uint8_t *)"hello";
    frame.payload_len = 5u;
    JUNQ_TEST_CHECK_EQ(junq_proxy_frame_encode_padded(
                           &frame, frame_buf, sizeof(frame_buf),
                           &frame_len),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_proxy_bridge_on_proxy_frame(
                           bridge, NULL, circuit_id, frame_buf, frame_len,
                           101u),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(origin.calls, 1u);
    JUNQ_TEST_CHECK_EQ(origin.last_stream, 5u);
    JUNQ_TEST_CHECK_EQ(origin.last_seq, 1u);
    JUNQ_TEST_CHECK_EQ(send.count, 1u);
    JUNQ_TEST_CHECK(memcmp(send.circuit_id, circuit_id, 16u) == 0);
    JUNQ_TEST_CHECK_EQ(send.frame_len, JUNQ_PROXY_FRAME_MAX);
    {
        junq_proxy_frame reply;
        size_t consumed = 0u;

        JUNQ_TEST_CHECK_EQ(junq_proxy_frame_decode(
                               send.frame, send.frame_len, &reply,
                               &consumed),
                           JUNQ_OK);
        JUNQ_TEST_CHECK_EQ(reply.type, JUNQ_PROXY_FRAME_DATA);
        JUNQ_TEST_CHECK_EQ(reply.stream_id, 5u);
        JUNQ_TEST_CHECK_EQ(reply.seq, 2u);
        JUNQ_TEST_CHECK_EQ(reply.payload_len, 5u);
        JUNQ_TEST_CHECK(memcmp(reply.payload, "reply", 5u) == 0);
    }

    /* COVER frame is accepted without calling the origin. */
    JUNQ_TEST_CHECK_EQ(junq_proxy_cover_encode(cover_buf, 128u, &cover_len),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_proxy_bridge_on_proxy_frame(
                           bridge, NULL, circuit_id, cover_buf, cover_len,
                           102u),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(origin.calls, 1u);
    JUNQ_TEST_CHECK_EQ(send.count, 1u);

    /* DATA before OPEN, wrong stream id, NULL circuit id, bad frame. */
    {
        junq_proxy_bridge *fresh = junq_proxy_bridge_new(&config);
        junq_proxy_frame data;

        JUNQ_TEST_CHECK(fresh != NULL);
        if (fresh != NULL) {
            memset(&data, 0, sizeof(data));
            data.type = JUNQ_PROXY_FRAME_DATA;
            data.stream_id = 5u;
            data.seq = 1u;
            data.payload = (const uint8_t *)"x";
            data.payload_len = 1u;
            JUNQ_TEST_CHECK_EQ(junq_proxy_frame_encode_padded(
                                   &data, frame_buf, sizeof(frame_buf),
                                   &frame_len),
                               JUNQ_OK);
            JUNQ_TEST_CHECK_EQ(junq_proxy_bridge_on_proxy_frame(
                                   fresh, NULL, circuit_id, frame_buf,
                                   frame_len, 1u),
                               JUNQ_ERR_STATE);
            junq_proxy_bridge_free(fresh);
        }
    }
    frame.stream_id = 6u;
    JUNQ_TEST_CHECK_EQ(junq_proxy_frame_encode_padded(
                           &frame, frame_buf, sizeof(frame_buf), &frame_len),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_proxy_bridge_on_proxy_frame(
                           bridge, NULL, circuit_id, frame_buf, frame_len,
                           103u),
                       JUNQ_ERR_STATE);
    frame.stream_id = 5u;
    JUNQ_TEST_CHECK_EQ(junq_proxy_frame_encode_padded(
                           &frame, frame_buf, sizeof(frame_buf), &frame_len),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_proxy_bridge_on_proxy_frame(
                           bridge, NULL, NULL, frame_buf, frame_len, 104u),
                       JUNQ_ERR_STATE);
    JUNQ_TEST_CHECK_EQ(junq_proxy_bridge_on_proxy_frame(
                           bridge, NULL, circuit_id, frame_buf, 5u, 104u),
                       JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_proxy_bridge_on_proxy_frame(
                           NULL, NULL, circuit_id, frame_buf, frame_len,
                           104u),
                       JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_proxy_bridge_send_reply(
                           bridge, &session, frame_buf, frame_len, 105u),
                       JUNQ_ERR_STATE);
    session.stream_id = 5u;
    JUNQ_TEST_CHECK_EQ(junq_proxy_bridge_send_reply(
                           NULL, &session, frame_buf, frame_len, 105u),
                       JUNQ_ERR_STATE);

    junq_proxy_bridge_free(bridge);
    return junq_test_finish("test_proxy_bridge");
}
