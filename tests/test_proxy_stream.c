#include "junq/proxy_stream.h"

#include <string.h>

#include "junq/crypto.h"
#include "test.h"

#define CAPTURE_MAX 32u

typedef struct capture_frame {
    uint32_t stream_id;
    uint8_t type;
    uint8_t flags;
    uint64_t seq;
    uint64_t ack;
    uint32_t window;
    size_t payload_len;
    uint8_t payload[JUNQ_PROXY_MAX_PAYLOAD];
} capture_frame;

typedef struct send_capture {
    capture_frame frames[CAPTURE_MAX];
    unsigned count;
    unsigned failures;
} send_capture;

static junq_status capture_send(void *ctx, uint32_t stream_id,
                                const uint8_t *frame_bytes, size_t len,
                                uint64_t now_ms)
{
    send_capture *capture = (send_capture *)ctx;
    junq_proxy_frame frame;
    size_t consumed = 0u;

    (void)now_ms;
    if (capture == NULL || frame_bytes == NULL ||
        capture->count >= CAPTURE_MAX ||
        junq_proxy_frame_decode(frame_bytes, len, &frame, &consumed) !=
            JUNQ_OK ||
        len != JUNQ_PROXY_FRAME_MAX || frame.stream_id != stream_id) {
        if (capture != NULL) {
            capture->failures++;
        }
        return JUNQ_ERR_INVALID;
    }
    memset(&capture->frames[capture->count], 0,
           sizeof(capture->frames[0]));
    capture->frames[capture->count].stream_id = stream_id;
    capture->frames[capture->count].type = frame.type;
    capture->frames[capture->count].flags = frame.flags;
    capture->frames[capture->count].seq = frame.seq;
    capture->frames[capture->count].ack = frame.ack;
    capture->frames[capture->count].window = frame.window;
    capture->frames[capture->count].payload_len = frame.payload_len;
    if (frame.payload_len != 0u) {
        memcpy(capture->frames[capture->count].payload, frame.payload,
               frame.payload_len);
    }
    capture->count++;
    return JUNQ_OK;
}

static junq_proxy_target make_target(void)
{
    junq_proxy_target target;

    memset(&target, 0, sizeof(target));
    target.type = (uint8_t)JUNQ_PROXY_TARGET_BS_GLOBAL;
    memset(target.federation_id, 0x55, sizeof(target.federation_id));
    memset(target.target_id, 0x66, sizeof(target.target_id));
    target.capability_len = 2u;
    target.capability[0] = 'x';
    target.capability[1] = 'y';
    return target;
}

static void test_connect_send_fragment_ack_retry(void)
{
    send_capture capture;
    junq_proxy_stream_config config;
    junq_proxy_streams *streams;
    junq_proxy_target target = make_target();
    uint8_t payload[5000];
    size_t first_data;
    unsigned count_before;

    memset(&capture, 0, sizeof(capture));
    memset(&config, 0, sizeof(config));
    memset(payload, 0x5Au, sizeof(payload));
    config.send = capture_send;
    config.ctx = &capture;
    config.window_frames = 2u;
    config.retry_ms = 100u;
    JUNQ_TEST_CHECK(junq_proxy_streams_new(NULL) == NULL);
    config.send = NULL;
    JUNQ_TEST_CHECK(junq_proxy_streams_new(&config) == NULL);
    config.send = capture_send;
    config.window_frames = JUNQ_PROXY_STREAM_MAX_WINDOW + 1u;
    JUNQ_TEST_CHECK(junq_proxy_streams_new(&config) == NULL);
    config.window_frames = 2u;
    streams = junq_proxy_streams_new(&config);
    JUNQ_TEST_CHECK(streams != NULL);
    if (streams == NULL) {
        return;
    }

    JUNQ_TEST_CHECK_EQ(junq_proxy_stream_connect(
                           streams, 7u, &target, 100u),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(capture.count, 1u);
    JUNQ_TEST_CHECK_EQ(capture.failures, 0u);
    JUNQ_TEST_CHECK_EQ(capture.frames[0].type, JUNQ_PROXY_FRAME_OPEN);
    JUNQ_TEST_CHECK_EQ(capture.frames[0].stream_id, 7u);
    {
        junq_proxy_target decoded;

        JUNQ_TEST_CHECK_EQ(junq_proxy_target_decode(
                               capture.frames[0].payload,
                               capture.frames[0].payload_len, &decoded),
                           JUNQ_OK);
        JUNQ_TEST_CHECK_EQ(decoded.type, target.type);
        JUNQ_TEST_CHECK(memcmp(decoded.federation_id,
                               target.federation_id,
                               JUNQ_PROXY_FEDERATION_ID_SIZE) == 0);
    }
    JUNQ_TEST_CHECK_EQ(junq_proxy_stream_connect(
                           streams, 7u, &target, 100u),
                       JUNQ_ERR_STATE);

    first_data = capture.count;
    JUNQ_TEST_CHECK_EQ(junq_proxy_stream_send(
                           streams, 7u, payload, sizeof(payload), 110u),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(capture.count - first_data, 2u);
    JUNQ_TEST_CHECK_EQ(capture.frames[first_data].type,
                       JUNQ_PROXY_FRAME_DATA);
    JUNQ_TEST_CHECK_EQ(capture.frames[first_data].seq, 1u);
    JUNQ_TEST_CHECK_EQ(capture.frames[first_data].flags,
                       JUNQ_PROXY_FRAME_FLAG_MORE);
    JUNQ_TEST_CHECK_EQ(capture.frames[first_data].payload_len,
                       JUNQ_PROXY_MAX_PAYLOAD);
    JUNQ_TEST_CHECK_EQ(capture.frames[first_data + 1u].type,
                       JUNQ_PROXY_FRAME_DATA);
    JUNQ_TEST_CHECK_EQ(capture.frames[first_data + 1u].seq, 2u);
    JUNQ_TEST_CHECK_EQ(capture.frames[first_data + 1u].flags, 0u);
    JUNQ_TEST_CHECK_EQ(capture.frames[first_data + 1u].payload_len,
                       sizeof(payload) - JUNQ_PROXY_MAX_PAYLOAD);
    JUNQ_TEST_CHECK(memcmp(capture.frames[first_data].payload, payload,
                           JUNQ_PROXY_MAX_PAYLOAD) == 0);
    JUNQ_TEST_CHECK(memcmp(capture.frames[first_data + 1u].payload,
                           payload + JUNQ_PROXY_MAX_PAYLOAD,
                           sizeof(payload) - JUNQ_PROXY_MAX_PAYLOAD) == 0);

    /* Window of 2 unacked frames is full. */
    JUNQ_TEST_CHECK_EQ(junq_proxy_stream_send(
                           streams, 7u, payload, 10u, 120u),
                       JUNQ_ERR_AGAIN);
    count_before = capture.count;
    JUNQ_TEST_CHECK_EQ(junq_proxy_streams_tick(streams, 150u), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(capture.count, count_before);
    JUNQ_TEST_CHECK_EQ(junq_proxy_streams_tick(streams, 210u), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(capture.count, count_before + 2u);
    JUNQ_TEST_CHECK_EQ(capture.frames[count_before].type,
                       JUNQ_PROXY_FRAME_DATA);
    JUNQ_TEST_CHECK_EQ(capture.frames[count_before].seq, 1u);
    JUNQ_TEST_CHECK_EQ(capture.frames[count_before + 1u].seq, 2u);

    /* Cumulative ACK 3 releases both pending frames. */
    {
        junq_proxy_frame ack;

        memset(&ack, 0, sizeof(ack));
        ack.type = JUNQ_PROXY_FRAME_ACK;
        ack.stream_id = 7u;
        ack.ack = 3u;
        JUNQ_TEST_CHECK_EQ(junq_proxy_streams_on_frame(streams, &ack,
                                                       220u),
                           JUNQ_OK);
    }
    count_before = capture.count;
    JUNQ_TEST_CHECK_EQ(junq_proxy_stream_send(
                           streams, 7u, payload, 10u, 230u),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(capture.count, count_before + 1u);
    JUNQ_TEST_CHECK_EQ(capture.frames[count_before].seq, 3u);
    JUNQ_TEST_CHECK_EQ(capture.frames[count_before].payload_len, 10u);

    junq_proxy_streams_free(streams);
}

static void test_recv_ack_duplicate_out_of_order_reset(void)
{
    send_capture capture;
    junq_proxy_stream_config config;
    junq_proxy_streams *streams;
    junq_proxy_target target = make_target();
    junq_proxy_frame frame;
    uint8_t data[32];
    uint8_t out[32];
    size_t out_len = 0u;
    size_t ack_index;

    memset(&capture, 0, sizeof(capture));
    memset(&config, 0, sizeof(config));
    config.send = capture_send;
    config.ctx = &capture;
    config.window_frames = 4u;
    streams = junq_proxy_streams_new(&config);
    JUNQ_TEST_CHECK(streams != NULL);
    if (streams == NULL) {
        return;
    }
    JUNQ_TEST_CHECK_EQ(junq_proxy_stream_connect(streams, 9u, &target,
                                                 100u),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_proxy_stream_recv(streams, 9u, out, sizeof(out),
                                             &out_len),
                       JUNQ_ERR_AGAIN);
    JUNQ_TEST_CHECK_EQ(out_len, 0u);

    /* Incoming DATA seq 1 is reassembled and ACKed with ack=2. */
    ack_index = capture.count;
    memset(&frame, 0, sizeof(frame));
    frame.type = JUNQ_PROXY_FRAME_DATA;
    frame.stream_id = 9u;
    frame.seq = 1u;
    frame.payload = (const uint8_t *)"hello ";
    frame.payload_len = 6u;
    JUNQ_TEST_CHECK_EQ(junq_proxy_streams_on_frame(streams, &frame, 110u),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(capture.count, ack_index + 1u);
    JUNQ_TEST_CHECK_EQ(capture.frames[ack_index].type,
                       JUNQ_PROXY_FRAME_ACK);
    JUNQ_TEST_CHECK_EQ(capture.frames[ack_index].ack, 2u);
    JUNQ_TEST_CHECK_EQ(junq_proxy_stream_recv(streams, 9u, out, sizeof(out),
                                             &out_len),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(out_len, 6u);
    JUNQ_TEST_CHECK(memcmp(out, "hello ", 6u) == 0);

    /* Duplicate seq 1 is re-ACKed and not appended twice. */
    JUNQ_TEST_CHECK_EQ(junq_proxy_streams_on_frame(streams, &frame, 120u),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(capture.frames[capture.count - 1u].ack, 2u);
    JUNQ_TEST_CHECK_EQ(junq_proxy_stream_recv(streams, 9u, out, sizeof(out),
                                             &out_len),
                       JUNQ_ERR_AGAIN);

    /* Out-of-order seq 3 is ignored until seq 2 arrives. */
    frame.seq = 3u;
    frame.payload = (const uint8_t *)"later";
    frame.payload_len = 5u;
    JUNQ_TEST_CHECK_EQ(junq_proxy_streams_on_frame(streams, &frame, 125u),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_proxy_stream_recv(streams, 9u, out, sizeof(out),
                                             &out_len),
                       JUNQ_ERR_AGAIN);
    frame.seq = 2u;
    frame.payload = (const uint8_t *)"world";
    JUNQ_TEST_CHECK_EQ(junq_proxy_streams_on_frame(streams, &frame, 130u),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_proxy_stream_recv(streams, 9u, out, sizeof(out),
                                             &out_len),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(out_len, 5u);
    JUNQ_TEST_CHECK(memcmp(out, "world", 5u) == 0);

    /* Partial recv drains only requested bytes. */
    frame.seq = 3u;
    frame.payload = (const uint8_t *)"later";
    frame.payload_len = 5u;
    JUNQ_TEST_CHECK_EQ(junq_proxy_streams_on_frame(streams, &frame, 135u),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_proxy_stream_recv(streams, 9u, out, 2u,
                                             &out_len),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(out_len, 2u);
    JUNQ_TEST_CHECK(memcmp(out, "la", 2u) == 0);
    JUNQ_TEST_CHECK_EQ(junq_proxy_stream_recv(streams, 9u, out, sizeof(out),
                                             &out_len),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(out_len, 3u);
    JUNQ_TEST_CHECK(memcmp(out, "ter", 3u) == 0);

    /* CLOSE marks closed and rejects further sends. */
    memset(&frame, 0, sizeof(frame));
    frame.type = JUNQ_PROXY_FRAME_CLOSE;
    frame.stream_id = 9u;
    JUNQ_TEST_CHECK_EQ(junq_proxy_streams_on_frame(streams, &frame, 140u),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_proxy_stream_send(
                           streams, 9u, (const uint8_t *)"x", 1u, 141u),
                       JUNQ_ERR_STATE);
    JUNQ_TEST_CHECK_EQ(junq_proxy_stream_reset(streams, 9u, 142u),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_proxy_stream_close(streams, 9u, 143u),
                       JUNQ_ERR_STATE);
    JUNQ_TEST_CHECK_EQ(junq_proxy_streams_on_frame(
                           streams, &frame, 144u),
                       JUNQ_OK);

    /* Outgoing close/reset frames and unknown stream handling. */
    JUNQ_TEST_CHECK_EQ(junq_proxy_stream_connect(streams, 10u, &target,
                                                 150u),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_proxy_stream_close(streams, 10u, 160u),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(capture.frames[capture.count - 1u].type,
                       JUNQ_PROXY_FRAME_CLOSE);
    JUNQ_TEST_CHECK_EQ(capture.frames[capture.count - 1u].flags,
                       JUNQ_PROXY_FRAME_FLAG_CLOSE);
    JUNQ_TEST_CHECK_EQ(junq_proxy_stream_close(streams, 10u, 161u),
                       JUNQ_ERR_STATE);
    JUNQ_TEST_CHECK_EQ(junq_proxy_stream_send(
                           streams, 10u, (const uint8_t *)"x", 1u, 162u),
                       JUNQ_ERR_STATE);
    memset(&frame, 0, sizeof(frame));
    frame.type = JUNQ_PROXY_FRAME_DATA;
    frame.stream_id = 999u;
    frame.seq = 1u;
    frame.payload = data;
    frame.payload_len = 1u;
    JUNQ_TEST_CHECK_EQ(junq_proxy_streams_on_frame(streams, &frame, 163u),
                       JUNQ_ERR_NOT_FOUND);
    JUNQ_TEST_CHECK_EQ(junq_proxy_stream_recv(streams, 999u, out,
                                             sizeof(out), &out_len),
                       JUNQ_ERR_NOT_FOUND);
    JUNQ_TEST_CHECK_EQ(junq_proxy_stream_reset(streams, 999u, 164u),
                       JUNQ_ERR_NOT_FOUND);
    JUNQ_TEST_CHECK_EQ(junq_proxy_streams_on_frame(streams, NULL, 164u),
                       JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_proxy_stream_send(
                           streams, 10u, NULL, 1u, 164u),
                       JUNQ_ERR_INVALID);

    junq_proxy_streams_free(streams);
}

int main(void)
{
    JUNQ_TEST_CHECK_EQ(junq_crypto_init(), JUNQ_OK);
    test_connect_send_fragment_ack_retry();
    test_recv_ack_duplicate_out_of_order_reset();
    return junq_test_finish("test_proxy_stream");
}
