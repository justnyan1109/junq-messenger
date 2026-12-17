#ifndef JUNQ_PROXY_BRIDGE_H
#define JUNQ_PROXY_BRIDGE_H

#include <stddef.h>
#include <stdint.h>

#include "junq/node_id.h"
#include "junq/proxy.h"
#include "junq/status.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Small glue between a junq_service proxy callback (forward circuit data),
 * the origin registry, and an origin's reply callback (reverse circuit path).
 *
 * The bridge decodes padded proxy frames, tracks the current OPEN session
 * (stream_id + target; one active session per bridge in v0), dispatches
 * non-COVER DATA/CLOSE/RESET frames to registered origins, and exposes
 * junq_proxy_bridge_send_reply() as a send callback for origins (blind
 * storage, seed history): it forwards to the caller-provided reverse send
 * callback together with the circuit_id of the currently processed frame.
 */
typedef junq_status (*junq_proxy_bridge_send_fn)(
    void *ctx, const uint8_t circuit_id[16], const uint8_t *frame_bytes,
    size_t len, uint64_t now_ms);

typedef struct junq_proxy_bridge_config {
    junq_proxy_bridge_send_fn send;
    void *ctx;
} junq_proxy_bridge_config;

typedef struct junq_proxy_bridge junq_proxy_bridge;

junq_proxy_bridge *junq_proxy_bridge_new(
    const junq_proxy_bridge_config *config);
void junq_proxy_bridge_free(junq_proxy_bridge *bridge);
junq_proxy_registry *junq_proxy_bridge_registry(junq_proxy_bridge *bridge);

/*
 * Suitable for junq_service_config.on_proxy_frame:
 * ctx=bridge, circuit_id=current circuit id, frame_bytes=raw proxy frame.
 */
junq_status junq_proxy_bridge_on_proxy_frame(
    void *ctx, const junq_node_id *prev_hop,
    const uint8_t circuit_id[16], const uint8_t *frame_bytes, size_t len,
    uint64_t now_ms);

/*
 * Suitable for junq_blind_send_fn / junq_seed_history_send_fn:
 * ctx=bridge, session=origin session, frame_bytes=proxy reply frame.
 */
junq_status junq_proxy_bridge_send_reply(
    void *ctx, const junq_proxy_session_info *session,
    const uint8_t *frame_bytes, size_t len, uint64_t now_ms);

#ifdef __cplusplus
}
#endif

#endif /* JUNQ_PROXY_BRIDGE_H */
