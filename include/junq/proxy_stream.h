#ifndef JUNQ_PROXY_STREAM_H
#define JUNQ_PROXY_STREAM_H

#include <stddef.h>
#include <stdint.h>

#include "junq/proxy.h"
#include "junq/status.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Local streaming proxy API over junq_proxy frames:
 * connect(session, target) -> send(opaque stream) -> recv -> close/reset.
 *
 * The API is transport-agnostic: the caller provides a send callback (for
 * example, a wrapper around junq_circuit_send_proxy) and feeds received
 * frames back through junq_proxy_streams_on_frame(). DATA payloads are
 * fragmented into proxy frames <= JUNQ_PROXY_MAX_PAYLOAD, padded to
 * JUNQ_PROXY_FRAME_MAX, acknowledged with cumulative ACK frames, flow
 * controlled by a bounded per-stream window of unacknowledged frames, and
 * retried from junq_proxy_streams_tick() until acknowledged.
 */
#define JUNQ_PROXY_STREAM_MAX 16u
#define JUNQ_PROXY_STREAM_RX_MAX 8192u
#define JUNQ_PROXY_STREAM_DEFAULT_WINDOW 4u
#define JUNQ_PROXY_STREAM_MAX_WINDOW 8u
#define JUNQ_PROXY_STREAM_DEFAULT_RETRY_MS 1000u

typedef junq_status (*junq_proxy_stream_send_fn)(
    void *ctx, uint32_t stream_id, const uint8_t *frame, size_t len,
    uint64_t now_ms);

typedef struct junq_proxy_stream_config {
    junq_proxy_stream_send_fn send;
    void *ctx;
    uint32_t window_frames; /* 0 => default 4; max 8 */
    uint64_t retry_ms;      /* 0 => 1000; retry tick resends unacked DATA */
} junq_proxy_stream_config;

typedef struct junq_proxy_streams junq_proxy_streams;

junq_proxy_streams *junq_proxy_streams_new(
    const junq_proxy_stream_config *config);
void junq_proxy_streams_free(junq_proxy_streams *streams);

/* Sends OPEN for a new stream. Duplicate id/full table returns error. */
junq_status junq_proxy_stream_connect(junq_proxy_streams *streams,
                                      uint32_t stream_id,
                                      const junq_proxy_target *target,
                                      uint64_t now_ms);

/* Fragments data into DATA frames; returns JUNQ_ERR_AGAIN if the window is full. */
junq_status junq_proxy_stream_send(junq_proxy_streams *streams,
                                   uint32_t stream_id, const uint8_t *data,
                                   size_t len, uint64_t now_ms);

/* Copies available reassembled bytes; returns JUNQ_ERR_AGAIN when empty. */
junq_status junq_proxy_stream_recv(junq_proxy_streams *streams,
                                   uint32_t stream_id, uint8_t *out,
                                   size_t cap, size_t *out_len);

junq_status junq_proxy_stream_close(junq_proxy_streams *streams,
                                    uint32_t stream_id, uint64_t now_ms);
junq_status junq_proxy_stream_reset(junq_proxy_streams *streams,
                                    uint32_t stream_id, uint64_t now_ms);

/* Feeds an incoming decoded proxy frame (DATA/ACK/WINDOW/CLOSE/RESET/COVER). */
junq_status junq_proxy_streams_on_frame(junq_proxy_streams *streams,
                                        const junq_proxy_frame *frame,
                                        uint64_t now_ms);

/* Resends unacknowledged DATA frames whose retry timer elapsed. */
junq_status junq_proxy_streams_tick(junq_proxy_streams *streams,
                                    uint64_t now_ms);

#ifdef __cplusplus
}
#endif

#endif /* JUNQ_PROXY_STREAM_H */
