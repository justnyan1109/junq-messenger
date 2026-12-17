#ifndef JUNQ_PROXY_H
#define JUNQ_PROXY_H

#include <stddef.h>
#include <stdint.h>

#include "junq/node_id.h"
#include "junq/status.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Universal onion proxy adjacency layer.
 *
 * Proxy frames are opaque application transport units carried over onion
 * circuits/cells. The proxy layer knows only sessions/streams and logical
 * targets; it does not know BS/messenger/federation commands. Application
 * protocols (BS, seed history, messenger envelopes, service commands) are
 * payloads inside DATA frames.
 *
 * COVER frames are junk/decoy proxy frames. They are valid, padded,
 * indistinguishable from DATA at the framing layer and are dropped by
 * origins/registries without dispatching application data. They are used
 * together with cell/circuit cover traffic to mask activity and paths.
 */
#define JUNQ_PROXY_VERSION 1u
#define JUNQ_PROXY_HEADER_SIZE 36u
#define JUNQ_PROXY_MAX_PAYLOAD 4096u
#define JUNQ_PROXY_FRAME_MAX (JUNQ_PROXY_HEADER_SIZE + JUNQ_PROXY_MAX_PAYLOAD)
#define JUNQ_PROXY_FEDERATION_ID_SIZE 32u
#define JUNQ_PROXY_TARGET_ID_SIZE 32u
#define JUNQ_PROXY_CAPABILITY_MAX 64u
#define JUNQ_PROXY_TARGET_MAX \
    (4u + JUNQ_PROXY_FEDERATION_ID_SIZE + JUNQ_PROXY_TARGET_ID_SIZE + \
     JUNQ_PROXY_CAPABILITY_MAX)
#define JUNQ_PROXY_MAX_ORIGINS 16u

#define JUNQ_PROXY_MAGIC0 'J'
#define JUNQ_PROXY_MAGIC1 'P'
#define JUNQ_PROXY_MAGIC2 'X'
#define JUNQ_PROXY_MAGIC3 '1'

typedef enum junq_proxy_frame_type {
    JUNQ_PROXY_FRAME_OPEN = 1,
    JUNQ_PROXY_FRAME_DATA = 2,
    JUNQ_PROXY_FRAME_ACK = 3,
    JUNQ_PROXY_FRAME_WINDOW = 4,
    JUNQ_PROXY_FRAME_CLOSE = 5,
    JUNQ_PROXY_FRAME_RESET = 6,
    JUNQ_PROXY_FRAME_COVER = 7
} junq_proxy_frame_type;

typedef enum junq_proxy_target_type {
    JUNQ_PROXY_TARGET_CLIENT = 1,
    JUNQ_PROXY_TARGET_BS_LOCAL = 2,
    JUNQ_PROXY_TARGET_BS_GLOBAL = 3,
    JUNQ_PROXY_TARGET_FEDERATION_SERVICE = 4,
    JUNQ_PROXY_TARGET_DIRECTORY = 5,
    JUNQ_PROXY_TARGET_CUSTOM = 255
} junq_proxy_target_type;

#define JUNQ_PROXY_FRAME_FLAG_ACK 0x01u
#define JUNQ_PROXY_FRAME_FLAG_MORE 0x02u
#define JUNQ_PROXY_FRAME_FLAG_CLOSE 0x04u

typedef struct junq_proxy_frame {
    uint8_t type;
    uint8_t flags;
    uint32_t stream_id;
    uint64_t seq;
    uint64_t ack;
    uint32_t window;
    size_t payload_len;
    const uint8_t *payload; /* borrowed; points into decoded buffer or caller */
} junq_proxy_frame;

typedef struct junq_proxy_target {
    uint8_t type;
    uint8_t federation_id[JUNQ_PROXY_FEDERATION_ID_SIZE];
    uint8_t target_id[JUNQ_PROXY_TARGET_ID_SIZE];
    uint16_t capability_len;
    uint8_t capability[JUNQ_PROXY_CAPABILITY_MAX];
} junq_proxy_target;

typedef struct junq_proxy_session_info {
    uint32_t stream_id;
    junq_proxy_target target;
} junq_proxy_session_info;

/*
 * Encodes/decodes one frame. decode reads the frame at the start of data;
 * trailing bytes are treated as padding and ignored (out_consumed reports
 * the encoded frame length). decode rejects truncated frames, bad magic/
 * version/reserved fields, unknown types and oversized payloads.
 */
junq_status junq_proxy_frame_encode(const junq_proxy_frame *frame,
                                    uint8_t *out, size_t cap,
                                    size_t *out_len);
junq_status junq_proxy_frame_decode(const uint8_t *data, size_t len,
                                    junq_proxy_frame *out,
                                    size_t *out_consumed);

/*
 * Fixed-size padded frame: writes header + payload and fills the remaining
 * bytes up to total_size with random padding. total_size must be between
 * header+payload and JUNQ_PROXY_FRAME_MAX. This hides payload size on the
 * proxy layer (onion/circuit cells are fixed-size separately).
 */
junq_status junq_proxy_frame_encode_padded(const junq_proxy_frame *frame,
                                           uint8_t *out, size_t total_size,
                                           size_t *out_len);

/*
 * Junk/cover proxy frame: random-looking valid frame of total_size bytes
 * with type COVER and random payload. It is indistinguishable from padded
 * DATA at the framing layer; origins drop it without dispatching data.
 */
junq_status junq_proxy_cover_encode(uint8_t *out, size_t total_size,
                                    size_t *out_len);

/*
 * Target address codec for OPEN frame payloads:
 * [type u8][reserved u8][capability_len u16][federation_id 32]
 * [target_id 32][capability cap_len].
 */
junq_status junq_proxy_target_encode(const junq_proxy_target *target,
                                     uint8_t *out, size_t cap,
                                     size_t *out_len);
junq_status junq_proxy_target_decode(const uint8_t *data, size_t len,
                                     junq_proxy_target *out);
junq_status junq_proxy_open_session(const junq_proxy_frame *frame,
                                    junq_proxy_session_info *out);

/* Origin handler receives only non-COVER frames for its target. */
typedef junq_status (*junq_proxy_origin_fn)(
    void *ctx, const junq_proxy_session_info *session,
    const junq_proxy_frame *frame, uint64_t now_ms);

typedef struct junq_proxy_origin {
    junq_proxy_target target;
    junq_proxy_origin_fn handler;
    void *ctx;
    int used;
} junq_proxy_origin;

typedef struct junq_proxy_registry {
    junq_proxy_origin origins[JUNQ_PROXY_MAX_ORIGINS];
} junq_proxy_registry;

void junq_proxy_registry_init(junq_proxy_registry *registry);
junq_status junq_proxy_registry_add(junq_proxy_registry *registry,
                                    const junq_proxy_target *target,
                                    junq_proxy_origin_fn handler, void *ctx);
junq_status junq_proxy_registry_remove(junq_proxy_registry *registry,
                                       const junq_proxy_target *target);
/*
 * Dispatches a non-COVER frame to a matching origin. COVER frames succeed
 * as no-ops (junk dropped). Returns JUNQ_ERR_NOT_FOUND when no origin is
 * registered for session->target.
 */
junq_status junq_proxy_registry_dispatch(junq_proxy_registry *registry,
                                         const junq_proxy_session_info *session,
                                         const junq_proxy_frame *frame,
                                         uint64_t now_ms);

/*
 * Periodic junk/cover proxy frame scheduler. It emits a COVER frame of a
 * fixed frame_size through the provided send callback (for example a wrapper
 * around junq_circuit_send_proxy) with interval_ms + random jitter_ms. Call
 * tick from the same loop as transport polling.
 */
typedef junq_status (*junq_proxy_cover_send_fn)(void *ctx,
                                                const uint8_t *frame,
                                                size_t len,
                                                uint64_t now_ms);

typedef struct junq_proxy_cover_config {
    junq_proxy_cover_send_fn send;
    void *ctx;
    uint32_t frame_size; /* JUNQ_PROXY_HEADER_SIZE..JUNQ_PROXY_FRAME_MAX */
    uint64_t interval_ms;
    uint64_t jitter_ms;
} junq_proxy_cover_config;

typedef struct junq_proxy_cover {
    junq_proxy_cover_send_fn send;
    void *ctx;
    uint32_t frame_size;
    uint64_t interval_ms;
    uint64_t jitter_ms;
    uint64_t next_due_ms;
    uint64_t sent;
} junq_proxy_cover;

junq_status junq_proxy_cover_init(junq_proxy_cover *cover,
                                  const junq_proxy_cover_config *config);
junq_status junq_proxy_cover_tick(junq_proxy_cover *cover, uint64_t now_ms);
uint64_t junq_proxy_cover_sent(const junq_proxy_cover *cover);

#ifdef __cplusplus
}
#endif

#endif /* JUNQ_PROXY_H */
