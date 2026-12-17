#include "junq/proxy.h"

#include <string.h>

#include "junq/crypto.h"
#include "test.h"

typedef struct origin_ctx {
    unsigned calls;
    uint32_t last_stream;
    uint64_t last_seq;
    uint8_t data[64];
    size_t data_len;
} origin_ctx;

static junq_status origin_handler(void *ctx, const junq_proxy_session_info *session,
                                  const junq_proxy_frame *frame,
                                  uint64_t now_ms)
{
    origin_ctx *origin = (origin_ctx *)ctx;

    (void)now_ms;
    if (origin == NULL || session == NULL || frame == NULL) {
        return JUNQ_ERR_INVALID;
    }
    origin->calls++;
    origin->last_stream = session->stream_id;
    origin->last_seq = frame->seq;
    origin->data_len = frame->payload_len;
    if (frame->payload_len <= sizeof(origin->data) &&
        frame->payload_len != 0u) {
        memcpy(origin->data, frame->payload, frame->payload_len);
    }
    return JUNQ_OK;
}

static junq_proxy_target make_target(void)
{
    junq_proxy_target target;

    memset(&target, 0, sizeof(target));
    target.type = (uint8_t)JUNQ_PROXY_TARGET_BS_LOCAL;
    memset(target.federation_id, 0x11, sizeof(target.federation_id));
    memset(target.target_id, 0x22, sizeof(target.target_id));
    target.capability_len = 4u;
    target.capability[0] = 'c';
    target.capability[1] = 'a';
    target.capability[2] = 'p';
    target.capability[3] = '1';
    return target;
}

static void test_target_and_open(void)
{
    junq_proxy_target target = make_target();
    junq_proxy_target decoded;
    uint8_t encoded[JUNQ_PROXY_TARGET_MAX];
    uint8_t frame_buf[JUNQ_PROXY_FRAME_MAX];
    size_t encoded_len = 0u;
    size_t frame_len = 0u;
    size_t consumed = 0u;
    junq_proxy_frame open_frame;
    junq_proxy_frame decoded_frame;
    junq_proxy_session_info session;

    JUNQ_TEST_CHECK_EQ(junq_proxy_target_encode(&target, encoded,
                                                sizeof(encoded),
                                                &encoded_len),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(encoded_len,
                       4u + JUNQ_PROXY_FEDERATION_ID_SIZE +
                           JUNQ_PROXY_TARGET_ID_SIZE + 4u);
    JUNQ_TEST_CHECK_EQ(junq_proxy_target_decode(encoded, encoded_len,
                                                &decoded),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(decoded.type, target.type);
    JUNQ_TEST_CHECK_EQ(decoded.capability_len, 4u);
    JUNQ_TEST_CHECK(memcmp(decoded.federation_id, target.federation_id,
                           JUNQ_PROXY_FEDERATION_ID_SIZE) == 0);
    JUNQ_TEST_CHECK(memcmp(decoded.capability, "cap1", 4u) == 0);

    /* Bad target type / trailing bytes / truncated target are rejected. */
    encoded[0] = 0u;
    JUNQ_TEST_CHECK_EQ(junq_proxy_target_decode(encoded, encoded_len,
                                                &decoded),
                       JUNQ_ERR_INVALID);
    encoded[0] = (uint8_t)JUNQ_PROXY_TARGET_BS_LOCAL;
    JUNQ_TEST_CHECK_EQ(junq_proxy_target_decode(encoded, encoded_len + 1u,
                                                &decoded),
                       JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_proxy_target_decode(encoded, 10u, &decoded),
                       JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_proxy_target_encode(&target, encoded, 4u,
                                                &encoded_len),
                       JUNQ_ERR_LIMIT);

    memset(&open_frame, 0, sizeof(open_frame));
    open_frame.type = JUNQ_PROXY_FRAME_OPEN;
    open_frame.stream_id = 77u;
    open_frame.seq = 1u;
    open_frame.payload = encoded;
    /* Re-encode target because encoded was modified above. */
    JUNQ_TEST_CHECK_EQ(junq_proxy_target_encode(&target, encoded,
                                                sizeof(encoded),
                                                &encoded_len),
                       JUNQ_OK);
    open_frame.payload_len = encoded_len;
    JUNQ_TEST_CHECK_EQ(junq_proxy_frame_encode(&open_frame, frame_buf,
                                               sizeof(frame_buf),
                                               &frame_len),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(frame_len,
                       JUNQ_PROXY_HEADER_SIZE + encoded_len);
    JUNQ_TEST_CHECK_EQ(junq_proxy_frame_decode(frame_buf, frame_len,
                                               &decoded_frame,
                                               &consumed),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(consumed, frame_len);
    JUNQ_TEST_CHECK_EQ(decoded_frame.type, JUNQ_PROXY_FRAME_OPEN);
    JUNQ_TEST_CHECK_EQ(junq_proxy_open_session(&decoded_frame, &session),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(session.stream_id, 77u);
    JUNQ_TEST_CHECK_EQ(session.target.type, target.type);
    JUNQ_TEST_CHECK(memcmp(session.target.target_id, target.target_id,
                           JUNQ_PROXY_TARGET_ID_SIZE) == 0);
    JUNQ_TEST_CHECK_EQ(junq_proxy_open_session(&decoded_frame, NULL),
                       JUNQ_ERR_INVALID);
}

static void test_frames_padding_and_cover(void)
{
    junq_proxy_frame frame;
    junq_proxy_frame decoded;
    uint8_t payload[32];
    uint8_t buf[JUNQ_PROXY_FRAME_MAX];
    size_t len = 0u;
    size_t consumed = 0u;
    uint8_t cover[JUNQ_PROXY_FRAME_MAX];
    size_t cover_len = 0u;
    size_t i;

    for (i = 0u; i < sizeof(payload); i++) {
        payload[i] = (uint8_t)(0xA0u + i);
    }
    memset(&frame, 0, sizeof(frame));
    frame.type = JUNQ_PROXY_FRAME_DATA;
    frame.flags = JUNQ_PROXY_FRAME_FLAG_MORE;
    frame.stream_id = 0x01020304u;
    frame.seq = 0x1122334455667788ull;
    frame.ack = 0x8877665544332211ull;
    frame.window = 0x01000000u;
    frame.payload = payload;
    frame.payload_len = sizeof(payload);
    JUNQ_TEST_CHECK_EQ(junq_proxy_frame_encode_padded(&frame, buf, 512u,
                                                      &len),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(len, 512u);
    JUNQ_TEST_CHECK_EQ(junq_proxy_frame_decode(buf, 512u, &decoded,
                                               &consumed),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(consumed, JUNQ_PROXY_HEADER_SIZE + sizeof(payload));
    JUNQ_TEST_CHECK_EQ(decoded.type, JUNQ_PROXY_FRAME_DATA);
    JUNQ_TEST_CHECK_EQ(decoded.flags, JUNQ_PROXY_FRAME_FLAG_MORE);
    JUNQ_TEST_CHECK_EQ(decoded.stream_id, 0x01020304u);
    JUNQ_TEST_CHECK_EQ(decoded.seq, 0x1122334455667788ull);
    JUNQ_TEST_CHECK_EQ(decoded.ack, 0x8877665544332211ull);
    JUNQ_TEST_CHECK_EQ(decoded.window, 0x01000000u);
    JUNQ_TEST_CHECK_EQ(decoded.payload_len, sizeof(payload));
    JUNQ_TEST_CHECK(memcmp(decoded.payload, payload,
                           sizeof(payload)) == 0);

    /* Padding too small or above max is rejected. */
    JUNQ_TEST_CHECK_EQ(junq_proxy_frame_encode_padded(
                           &frame, buf, JUNQ_PROXY_HEADER_SIZE + 4u, &len),
                       JUNQ_ERR_LIMIT);
    JUNQ_TEST_CHECK_EQ(junq_proxy_frame_encode(&frame, buf, 8u, &len),
                       JUNQ_ERR_LIMIT);

    /* Corrupted magic/version/type/reserved/truncation are rejected. */
    buf[0] = 'X';
    JUNQ_TEST_CHECK_EQ(junq_proxy_frame_decode(buf, 512u, &decoded,
                                               &consumed),
                       JUNQ_ERR_INVALID);
    buf[0] = 'J';
    buf[4] = 9u;
    JUNQ_TEST_CHECK_EQ(junq_proxy_frame_decode(buf, 512u, &decoded,
                                               &consumed),
                       JUNQ_ERR_INVALID);
    buf[4] = JUNQ_PROXY_VERSION;
    buf[5] = 99u;
    JUNQ_TEST_CHECK_EQ(junq_proxy_frame_decode(buf, 512u, &decoded,
                                               &consumed),
                       JUNQ_ERR_INVALID);
    buf[5] = JUNQ_PROXY_FRAME_DATA;
    buf[7] = 1u;
    JUNQ_TEST_CHECK_EQ(junq_proxy_frame_decode(buf, 512u, &decoded,
                                               &consumed),
                       JUNQ_ERR_INVALID);
    buf[7] = 0u;
    JUNQ_TEST_CHECK_EQ(junq_proxy_frame_decode(buf, 10u, &decoded,
                                               &consumed),
                       JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_proxy_frame_decode(buf, JUNQ_PROXY_HEADER_SIZE,
                                               &decoded, &consumed),
                       JUNQ_ERR_INVALID);

    /* Cover/junk frame looks like a valid padded frame but has type COVER. */
    JUNQ_TEST_CHECK_EQ(junq_proxy_cover_encode(cover, 256u, &cover_len),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(cover_len, 256u);
    JUNQ_TEST_CHECK_EQ(junq_proxy_frame_decode(cover, 256u, &decoded,
                                               &consumed),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(decoded.type, JUNQ_PROXY_FRAME_COVER);
    JUNQ_TEST_CHECK_EQ(decoded.payload_len, 256u - JUNQ_PROXY_HEADER_SIZE);
    JUNQ_TEST_CHECK_EQ(junq_proxy_cover_encode(cover, 4u, &cover_len),
                       JUNQ_ERR_INVALID);
}

static void test_registry_dispatch(void)
{
    junq_proxy_registry registry;
    junq_proxy_target target = make_target();
    junq_proxy_target other;
    junq_proxy_session_info session;
    junq_proxy_frame frame;
    origin_ctx origin;
    origin_ctx other_origin;
    uint8_t data[8] = "payload";
    unsigned i;

    memset(&origin, 0, sizeof(origin));
    memset(&other_origin, 0, sizeof(other_origin));
    memset(&frame, 0, sizeof(frame));
    memset(&session, 0, sizeof(session));
    junq_proxy_registry_init(&registry);
    memset(&other, 0, sizeof(other));
    other.type = (uint8_t)JUNQ_PROXY_TARGET_BS_GLOBAL;
    other.federation_id[0] = 0x11u;
    other.target_id[0] = 0x22u;

    JUNQ_TEST_CHECK_EQ(junq_proxy_registry_add(&registry, &target,
                                               NULL, &origin),
                       JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_proxy_registry_add(&registry, &target,
                                               origin_handler, &origin),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_proxy_registry_add(&registry, &target,
                                               origin_handler, &origin),
                       JUNQ_ERR_STATE);
    JUNQ_TEST_CHECK_EQ(junq_proxy_registry_dispatch(&registry, &session,
                                                    &frame, 0u),
                       JUNQ_ERR_INVALID);

    session.stream_id = 9u;
    session.target = target;
    frame.type = JUNQ_PROXY_FRAME_DATA;
    frame.stream_id = 9u;
    frame.seq = 42u;
    frame.payload = data;
    frame.payload_len = sizeof(data);
    JUNQ_TEST_CHECK_EQ(junq_proxy_registry_dispatch(&registry, &session,
                                                    &frame, 123u),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(origin.calls, 1u);
    JUNQ_TEST_CHECK_EQ(origin.last_stream, 9u);
    JUNQ_TEST_CHECK_EQ(origin.last_seq, 42u);
    JUNQ_TEST_CHECK_EQ(origin.data_len, sizeof(data));

    /* COVER frame is accepted as junk and never calls the origin. */
    frame.type = JUNQ_PROXY_FRAME_COVER;
    JUNQ_TEST_CHECK_EQ(junq_proxy_registry_dispatch(&registry, &session,
                                                    &frame, 124u),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(origin.calls, 1u);

    /* Unknown target is not dispatched. */
    session.target = other;
    frame.type = JUNQ_PROXY_FRAME_DATA;
    JUNQ_TEST_CHECK_EQ(junq_proxy_registry_dispatch(&registry, &session,
                                                    &frame, 125u),
                       JUNQ_ERR_NOT_FOUND);
    JUNQ_TEST_CHECK_EQ(origin.calls, 1u);

    /* Fill registry to capacity and check limit. */
    for (i = 1u; i < JUNQ_PROXY_MAX_ORIGINS; i++) {
        junq_proxy_target extra = target;

        extra.target_id[16] = (uint8_t)i;
        JUNQ_TEST_CHECK_EQ(junq_proxy_registry_add(
                               &registry, &extra, origin_handler,
                               &other_origin),
                           JUNQ_OK);
    }
    {
        junq_proxy_target extra = target;

        extra.target_id[16] = 0xEEu;
        JUNQ_TEST_CHECK_EQ(junq_proxy_registry_add(
                               &registry, &extra, origin_handler,
                               &other_origin),
                           JUNQ_ERR_LIMIT);
    }
    JUNQ_TEST_CHECK_EQ(junq_proxy_registry_remove(&registry, &target),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_proxy_registry_remove(&registry, &target),
                       JUNQ_ERR_NOT_FOUND);
}

typedef struct cover_send_ctx {
    unsigned calls;
    size_t last_len;
    uint8_t last_type;
} cover_send_ctx;

static junq_status cover_send_cb(void *ctx, const uint8_t *frame, size_t len,
                                 uint64_t now_ms)
{
    cover_send_ctx *send = (cover_send_ctx *)ctx;
    junq_proxy_frame decoded;
    size_t consumed = 0u;

    (void)now_ms;
    if (send == NULL || frame == NULL ||
        junq_proxy_frame_decode(frame, len, &decoded, &consumed) !=
            JUNQ_OK) {
        return JUNQ_ERR_INVALID;
    }
    send->calls++;
    send->last_len = len;
    send->last_type = decoded.type;
    return (decoded.type == (uint8_t)JUNQ_PROXY_FRAME_COVER)
               ? JUNQ_OK
               : JUNQ_ERR_INVALID;
}

static void test_cover_scheduler(void)
{
    junq_proxy_cover cover;
    junq_proxy_cover_config config;
    cover_send_ctx send;

    memset(&send, 0, sizeof(send));
    memset(&config, 0, sizeof(config));
    config.send = cover_send_cb;
    config.ctx = &send;
    config.frame_size = 128u;
    config.interval_ms = 100u;
    config.jitter_ms = 0u;
    JUNQ_TEST_CHECK_EQ(junq_proxy_cover_init(NULL, &config),
                       JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_proxy_cover_init(&cover, NULL),
                       JUNQ_ERR_INVALID);
    config.frame_size = 4u;
    JUNQ_TEST_CHECK_EQ(junq_proxy_cover_init(&cover, &config),
                       JUNQ_ERR_INVALID);
    config.frame_size = 128u;
    config.interval_ms = 0u;
    JUNQ_TEST_CHECK_EQ(junq_proxy_cover_init(&cover, &config),
                       JUNQ_ERR_INVALID);
    config.interval_ms = 100u;
    JUNQ_TEST_CHECK_EQ(junq_proxy_cover_init(&cover, &config), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_proxy_cover_sent(&cover), 0u);
    JUNQ_TEST_CHECK_EQ(junq_proxy_cover_tick(&cover, 0u), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(send.calls, 0u);
    JUNQ_TEST_CHECK_EQ(junq_proxy_cover_tick(&cover, 50u), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(send.calls, 0u);
    JUNQ_TEST_CHECK_EQ(junq_proxy_cover_tick(&cover, 100u), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(send.calls, 1u);
    JUNQ_TEST_CHECK_EQ(send.last_len, 128u);
    JUNQ_TEST_CHECK_EQ(send.last_type, JUNQ_PROXY_FRAME_COVER);
    JUNQ_TEST_CHECK_EQ(junq_proxy_cover_sent(&cover), 1u);
    JUNQ_TEST_CHECK_EQ(junq_proxy_cover_tick(&cover, 150u), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(send.calls, 1u);
    JUNQ_TEST_CHECK_EQ(junq_proxy_cover_tick(&cover, 200u), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(send.calls, 2u);
    JUNQ_TEST_CHECK_EQ(junq_proxy_cover_tick(NULL, 0u), JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_proxy_cover_sent(NULL), 0u);
}

int main(void)
{
    JUNQ_TEST_CHECK_EQ(junq_crypto_init(), JUNQ_OK);
    test_target_and_open();
    test_frames_padding_and_cover();
    test_registry_dispatch();
    test_cover_scheduler();
    return junq_test_finish("test_proxy");
}
