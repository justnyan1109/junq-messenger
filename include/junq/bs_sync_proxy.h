#ifndef JUNQ_BS_SYNC_PROXY_H
#define JUNQ_BS_SYNC_PROXY_H

#include <stddef.h>
#include <stdint.h>

#include "junq/bs_sync_net.h"
#include "junq/proxy.h"
#include "junq/status.h"
#include "junq/storage.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Proxy origin adapter for BS-global replica sync (JSY1):
 * - decodes a proxy DATA frame and feeds its payload (one complete JSY1
 *   message) to junq_bs_sync_responder;
 * - wraps each responder reply into a padded proxy DATA frame with the
 *   current session stream_id and sends it through the configured reply
 *   callback (usually junq_proxy_bridge_send_reply).
 *
 * The responder is stateless per message; one adapter instance serves one
 * junq_storage (normally the federation's BS-global table).
 */
typedef junq_status (*junq_bs_sync_proxy_send_fn)(
    void *ctx, const junq_proxy_session_info *session, const uint8_t *frame,
    size_t len, uint64_t now_ms);

typedef struct junq_bs_sync_proxy_config {
    const junq_storage *storage; /* borrowed */
    junq_bs_sync_proxy_send_fn send;
    void *ctx;
    uint32_t lease_hashes; /* 0 => 32 */
} junq_bs_sync_proxy_config;

typedef struct junq_bs_sync_proxy {
    junq_bs_sync_responder *responder;
    junq_bs_sync_proxy_send_fn send;
    void *ctx;
    const junq_proxy_session_info *current_session;
    uint64_t current_now_ms;
    int in_dispatch;
} junq_bs_sync_proxy;

junq_bs_sync_proxy *junq_bs_sync_proxy_new(
    const junq_bs_sync_proxy_config *config);
void junq_bs_sync_proxy_free(junq_bs_sync_proxy *proxy);

/* Proxy origin handler compatible with junq_proxy_origin_fn. */
junq_status junq_bs_sync_proxy_on_frame(
    void *ctx, const junq_proxy_session_info *session,
    const junq_proxy_frame *frame, uint64_t now_ms);

#ifdef __cplusplus
}
#endif

#endif /* JUNQ_BS_SYNC_PROXY_H */
