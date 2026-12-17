#include "junq/proxy_stream.h"

#include <stdlib.h>
#include <string.h>

#include "junq/crypto.h"

typedef struct junq_proxy_pending {
    uint64_t seq;
    uint64_t sent_ms;
    size_t len;
    struct junq_proxy_pending *next;
    uint8_t frame[JUNQ_PROXY_FRAME_MAX];
} junq_proxy_pending;

typedef struct junq_proxy_stream {
    int used;
    int closed;
    uint32_t id;
    junq_proxy_target target;
    uint64_t next_seq;
    uint64_t rx_expected;
    uint32_t remote_window;
    uint8_t rx[JUNQ_PROXY_STREAM_RX_MAX];
    size_t rx_len;
    junq_proxy_pending *pending_head;
    junq_proxy_pending *pending_tail;
    size_t pending_count;
    uint64_t retries;
} junq_proxy_stream;

struct junq_proxy_streams {
    junq_proxy_stream_send_fn send;
    void *ctx;
    uint32_t window_frames;
    uint64_t retry_ms;
    junq_proxy_stream streams[JUNQ_PROXY_STREAM_MAX];
};

static junq_proxy_stream *junq_proxy_stream_find(junq_proxy_streams *streams,
                                                 uint32_t stream_id)
{
    size_t i;

    for (i = 0u; i < JUNQ_PROXY_STREAM_MAX; i++) {
        if (streams->streams[i].used &&
            streams->streams[i].id == stream_id) {
            return &streams->streams[i];
        }
    }
    return NULL;
}

static void junq_proxy_stream_clear_pending(junq_proxy_stream *stream)
{
    junq_proxy_pending *item = stream->pending_head;

    while (item != NULL) {
        junq_proxy_pending *next = item->next;

        junq_secure_zero(item, sizeof(*item));
        free(item);
        item = next;
    }
    stream->pending_head = NULL;
    stream->pending_tail = NULL;
    stream->pending_count = 0u;
}

static junq_status junq_proxy_stream_emit(
    junq_proxy_streams *streams, junq_proxy_stream *stream, uint8_t type,
    uint8_t flags, uint64_t seq, uint64_t ack, uint32_t window,
    const uint8_t *payload, size_t payload_len, uint64_t now_ms,
    junq_proxy_pending **out_pending)
{
    junq_proxy_pending *item;
    junq_proxy_frame frame;
    size_t frame_len = 0u;
    junq_status status;

    if (out_pending != NULL) {
        *out_pending = NULL;
    }
    item = (junq_proxy_pending *)calloc(1u, sizeof(*item));
    if (item == NULL) {
        return JUNQ_ERR_NOMEM;
    }
    memset(&frame, 0, sizeof(frame));
    frame.type = type;
    frame.flags = flags;
    frame.stream_id = stream->id;
    frame.seq = seq;
    frame.ack = ack;
    frame.window = window;
    frame.payload = payload;
    frame.payload_len = payload_len;
    status = junq_proxy_frame_encode_padded(&frame, item->frame,
                                            sizeof(item->frame),
                                            &frame_len);
    if (status != JUNQ_OK) {
        free(item);
        return status;
    }
    item->seq = seq;
    item->sent_ms = now_ms;
    item->len = frame_len;
    status = streams->send(streams->ctx, stream->id, item->frame,
                           item->len, now_ms);
    if (status != JUNQ_OK) {
        junq_secure_zero(item, sizeof(*item));
        free(item);
        return status;
    }
    if (out_pending != NULL) {
        *out_pending = item;
    } else {
        junq_secure_zero(item, sizeof(*item));
        free(item);
    }
    return JUNQ_OK;
}

junq_proxy_streams *junq_proxy_streams_new(
    const junq_proxy_stream_config *config)
{
    junq_proxy_streams *streams;

    if (config == NULL || config->send == NULL ||
        config->window_frames > JUNQ_PROXY_STREAM_MAX_WINDOW) {
        return NULL;
    }
    streams = (junq_proxy_streams *)calloc(1u, sizeof(*streams));
    if (streams == NULL) {
        return NULL;
    }
    streams->send = config->send;
    streams->ctx = config->ctx;
    streams->window_frames = (config->window_frames == 0u)
                                 ? JUNQ_PROXY_STREAM_DEFAULT_WINDOW
                                 : config->window_frames;
    streams->retry_ms = (config->retry_ms == 0u)
                            ? JUNQ_PROXY_STREAM_DEFAULT_RETRY_MS
                            : config->retry_ms;
    return streams;
}

void junq_proxy_streams_free(junq_proxy_streams *streams)
{
    size_t i;

    if (streams == NULL) {
        return;
    }
    for (i = 0u; i < JUNQ_PROXY_STREAM_MAX; i++) {
        junq_proxy_stream_clear_pending(&streams->streams[i]);
    }
    junq_secure_zero(streams, sizeof(*streams));
    free(streams);
}

junq_status junq_proxy_stream_connect(junq_proxy_streams *streams,
                                      uint32_t stream_id,
                                      const junq_proxy_target *target,
                                      uint64_t now_ms)
{
    junq_proxy_stream *stream = NULL;
    junq_proxy_pending *pending = NULL;
    uint8_t target_buf[JUNQ_PROXY_TARGET_MAX];
    size_t target_len = 0u;
    size_t i;
    junq_status status;

    if (streams == NULL || target == NULL) {
        return JUNQ_ERR_INVALID;
    }
    if (junq_proxy_stream_find(streams, stream_id) != NULL) {
        return JUNQ_ERR_STATE;
    }
    for (i = 0u; i < JUNQ_PROXY_STREAM_MAX; i++) {
        if (!streams->streams[i].used) {
            stream = &streams->streams[i];
            break;
        }
    }
    if (stream == NULL) {
        return JUNQ_ERR_LIMIT;
    }
    status = junq_proxy_target_encode(target, target_buf, sizeof(target_buf),
                                      &target_len);
    if (status != JUNQ_OK) {
        return status;
    }
    memset(stream, 0, sizeof(*stream));
    stream->used = 1;
    stream->id = stream_id;
    stream->target = *target;
    stream->next_seq = 1u;
    stream->rx_expected = 1u;
    stream->remote_window = JUNQ_PROXY_STREAM_RX_MAX;
    status = junq_proxy_stream_emit(streams, stream, JUNQ_PROXY_FRAME_OPEN,
                                    0u, 0u, 0u, 0u, target_buf, target_len,
                                    now_ms, &pending);
    if (status != JUNQ_OK) {
        memset(stream, 0, sizeof(*stream));
        return status;
    }
    /* OPEN does not carry flow-controlled data; no pending entry is kept. */
    if (pending != NULL) {
        junq_secure_zero(pending, sizeof(*pending));
        free(pending);
    }
    return JUNQ_OK;
}

junq_status junq_proxy_stream_send(junq_proxy_streams *streams,
                                   uint32_t stream_id, const uint8_t *data,
                                   size_t len, uint64_t now_ms)
{
    junq_proxy_stream *stream;
    size_t chunks;
    size_t offset = 0u;

    if (streams == NULL || data == NULL || len == 0u) {
        return JUNQ_ERR_INVALID;
    }
    stream = junq_proxy_stream_find(streams, stream_id);
    if (stream == NULL) {
        return JUNQ_ERR_NOT_FOUND;
    }
    if (stream->closed) {
        return JUNQ_ERR_STATE;
    }
    chunks = (len + JUNQ_PROXY_MAX_PAYLOAD - 1u) / JUNQ_PROXY_MAX_PAYLOAD;
    if (chunks > (size_t)streams->window_frames ||
        stream->pending_count + chunks > (size_t)streams->window_frames) {
        return JUNQ_ERR_AGAIN;
    }
    while (offset < len) {
        size_t chunk = len - offset;
        junq_proxy_pending *pending = NULL;
        uint8_t flags;
        junq_status status;

        if (chunk > JUNQ_PROXY_MAX_PAYLOAD) {
            chunk = JUNQ_PROXY_MAX_PAYLOAD;
        }
        flags = (offset + chunk < len) ? JUNQ_PROXY_FRAME_FLAG_MORE : 0u;
        status = junq_proxy_stream_emit(
            streams, stream, JUNQ_PROXY_FRAME_DATA, flags,
            stream->next_seq, 0u, 0u, data + offset, chunk, now_ms,
            &pending);
        if (status != JUNQ_OK) {
            return status;
        }
        if (pending != NULL) {
            if (stream->pending_tail != NULL) {
                stream->pending_tail->next = pending;
            } else {
                stream->pending_head = pending;
            }
            stream->pending_tail = pending;
            stream->pending_count++;
        }
        stream->next_seq++;
        offset += chunk;
    }
    return JUNQ_OK;
}

junq_status junq_proxy_stream_recv(junq_proxy_streams *streams,
                                   uint32_t stream_id, uint8_t *out,
                                   size_t cap, size_t *out_len)
{
    junq_proxy_stream *stream;
    size_t take;

    if (streams == NULL || out_len == NULL || (out == NULL && cap != 0u)) {
        return JUNQ_ERR_INVALID;
    }
    *out_len = 0u;
    stream = junq_proxy_stream_find(streams, stream_id);
    if (stream == NULL) {
        return JUNQ_ERR_NOT_FOUND;
    }
    if (stream->rx_len == 0u) {
        return JUNQ_ERR_AGAIN;
    }
    take = stream->rx_len;
    if (take > cap) {
        take = cap;
    }
    if (take != 0u) {
        memcpy(out, stream->rx, take);
        memmove(stream->rx, stream->rx + take, stream->rx_len - take);
        stream->rx_len -= take;
    }
    *out_len = take;
    return JUNQ_OK;
}

junq_status junq_proxy_stream_close(junq_proxy_streams *streams,
                                    uint32_t stream_id, uint64_t now_ms)
{
    junq_proxy_stream *stream;
    junq_status status;

    if (streams == NULL) {
        return JUNQ_ERR_INVALID;
    }
    stream = junq_proxy_stream_find(streams, stream_id);
    if (stream == NULL) {
        return JUNQ_ERR_NOT_FOUND;
    }
    if (stream->closed) {
        return JUNQ_ERR_STATE;
    }
    status = junq_proxy_stream_emit(
        streams, stream, JUNQ_PROXY_FRAME_CLOSE, JUNQ_PROXY_FRAME_FLAG_CLOSE,
        stream->next_seq, 0u, 0u, NULL, 0u, now_ms, NULL);
    if (status == JUNQ_OK) {
        stream->next_seq++;
        stream->closed = 1;
        junq_proxy_stream_clear_pending(stream);
    }
    return status;
}

junq_status junq_proxy_stream_reset(junq_proxy_streams *streams,
                                    uint32_t stream_id, uint64_t now_ms)
{
    junq_proxy_stream *stream;
    junq_status status;

    if (streams == NULL) {
        return JUNQ_ERR_INVALID;
    }
    stream = junq_proxy_stream_find(streams, stream_id);
    if (stream == NULL) {
        return JUNQ_ERR_NOT_FOUND;
    }
    status = junq_proxy_stream_emit(
        streams, stream, JUNQ_PROXY_FRAME_RESET, 0u, stream->next_seq, 0u,
        0u, NULL, 0u, now_ms, NULL);
    if (status == JUNQ_OK) {
        stream->closed = 1;
        stream->rx_len = 0u;
        junq_proxy_stream_clear_pending(stream);
    }
    return status;
}

static void junq_proxy_stream_ack(junq_proxy_stream *stream, uint64_t ack)
{
    while (stream->pending_head != NULL &&
           stream->pending_head->seq < ack) {
        junq_proxy_pending *item = stream->pending_head;

        stream->pending_head = item->next;
        if (stream->pending_head == NULL) {
            stream->pending_tail = NULL;
        }
        stream->pending_count--;
        junq_secure_zero(item, sizeof(*item));
        free(item);
    }
}

static junq_status junq_proxy_stream_send_ack(
    junq_proxy_streams *streams, junq_proxy_stream *stream, uint64_t now_ms)
{
    junq_proxy_pending *pending = NULL;
    uint32_t window = (stream->rx_len >= JUNQ_PROXY_STREAM_RX_MAX)
                          ? 0u
                          : (uint32_t)(JUNQ_PROXY_STREAM_RX_MAX -
                                       stream->rx_len);
    junq_status status = junq_proxy_stream_emit(
        streams, stream, JUNQ_PROXY_FRAME_ACK, JUNQ_PROXY_FRAME_FLAG_ACK, 0u,
        stream->rx_expected, window, NULL, 0u, now_ms, &pending);

    if (pending != NULL) {
        junq_secure_zero(pending, sizeof(*pending));
        free(pending);
    }
    return status;
}

junq_status junq_proxy_streams_on_frame(junq_proxy_streams *streams,
                                        const junq_proxy_frame *frame,
                                        uint64_t now_ms)
{
    junq_proxy_stream *stream;

    if (streams == NULL || frame == NULL ||
        frame->type < (uint8_t)JUNQ_PROXY_FRAME_OPEN ||
        frame->type > (uint8_t)JUNQ_PROXY_FRAME_COVER) {
        return JUNQ_ERR_INVALID;
    }
    if (frame->type == (uint8_t)JUNQ_PROXY_FRAME_COVER) {
        return JUNQ_OK;
    }
    stream = junq_proxy_stream_find(streams, frame->stream_id);
    if (stream == NULL) {
        return JUNQ_ERR_NOT_FOUND;
    }
    switch (frame->type) {
    case JUNQ_PROXY_FRAME_ACK:
        junq_proxy_stream_ack(stream, frame->ack);
        return JUNQ_OK;
    case JUNQ_PROXY_FRAME_WINDOW:
        stream->remote_window = frame->window;
        return JUNQ_OK;
    case JUNQ_PROXY_FRAME_DATA:
        if (stream->closed) {
            return JUNQ_ERR_STATE;
        }
        if (frame->payload == NULL || frame->payload_len == 0u ||
            frame->payload_len > JUNQ_PROXY_MAX_PAYLOAD) {
            return JUNQ_ERR_INVALID;
        }
        if (frame->seq < stream->rx_expected) {
            return junq_proxy_stream_send_ack(streams, stream, now_ms);
        }
        if (frame->seq > stream->rx_expected) {
            return JUNQ_OK; /* out of order; retransmission will fill gap */
        }
        if (stream->rx_len + frame->payload_len >
            JUNQ_PROXY_STREAM_RX_MAX) {
            return JUNQ_ERR_LIMIT;
        }
        memcpy(stream->rx + stream->rx_len, frame->payload,
               frame->payload_len);
        stream->rx_len += frame->payload_len;
        stream->rx_expected++;
        return junq_proxy_stream_send_ack(streams, stream, now_ms);
    case JUNQ_PROXY_FRAME_CLOSE:
        stream->closed = 1;
        junq_proxy_stream_clear_pending(stream);
        return JUNQ_OK;
    case JUNQ_PROXY_FRAME_RESET:
        stream->closed = 1;
        stream->rx_len = 0u;
        junq_proxy_stream_clear_pending(stream);
        return JUNQ_OK;
    default:
        return JUNQ_ERR_UNSUPPORTED;
    }
}

junq_status junq_proxy_streams_tick(junq_proxy_streams *streams,
                                    uint64_t now_ms)
{
    size_t i;

    if (streams == NULL) {
        return JUNQ_ERR_INVALID;
    }
    for (i = 0u; i < JUNQ_PROXY_STREAM_MAX; i++) {
        junq_proxy_stream *stream = &streams->streams[i];
        junq_proxy_pending *item;

        if (!stream->used || stream->closed) {
            continue;
        }
        for (item = stream->pending_head; item != NULL; item = item->next) {
            if (now_ms < item->sent_ms ||
                now_ms - item->sent_ms < streams->retry_ms) {
                continue;
            }
            if (streams->send(streams->ctx, stream->id, item->frame,
                              item->len, now_ms) != JUNQ_OK) {
                return JUNQ_ERR_IO;
            }
            item->sent_ms = now_ms;
            stream->retries++;
        }
    }
    return JUNQ_OK;
}
