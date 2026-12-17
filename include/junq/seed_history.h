#ifndef JUNQ_SEED_HISTORY_H
#define JUNQ_SEED_HISTORY_H

#include <stddef.h>
#include <stdint.h>

#include "junq/beacon.h"
#include "junq/identity.h"
#include "junq/node_id.h"
#include "junq/proxy.h"
#include "junq/seedchain.h"
#include "junq/status.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Seed-history c2f application protocol carried in proxy DATA frames.
 *
 * Request (16 bytes):
 *   magic "JHS1" || flags u8 || reserved[3] || from_epoch u64 BE
 * from_epoch=0 requests the full history; from_epoch>0 returns finalized
 * entries with epoch > from_epoch (delta). Response always carries the
 * checkpoint at the current head.
 *
 * Response bytes (split over one or more DATA frames, MORE flag on all but
 * the last):
 *   magic "JHR1" || flags u8 (=1: has checkpoint) || reserved[3] ||
 *   entry_count u32 BE || checkpoint_len u32 BE ||
 *   entry_count * (epoch u64 BE || seed[32] || prev_hash[32] || hash[32]) ||
 *   checkpoint wire bytes (junq_seedchain_checkpoint encoding).
 *
 * The client verifies the reassembled response with
 * junq_seedchain_verify_history(entries, count, anchor_epoch, anchor_hash,
 * checkpoint, allowlist, allowlist_count, threshold) using one checkpoint
 * signature for the whole history slice.
 */
#define JUNQ_SEED_HISTORY_REQ_SIZE 16u
#define JUNQ_SEED_HISTORY_RESP_HEADER_SIZE 16u
#define JUNQ_SEED_HISTORY_ENTRY_WIRE_SIZE \
    (8u + JUNQ_HASH_SIZE + JUNQ_HASH_SIZE + JUNQ_HASH_SIZE)

#define JUNQ_SEED_HISTORY_REQ_FLAG_DELTA 0x01u
#define JUNQ_SEED_HISTORY_RESP_FLAG_CHECKPOINT 0x01u

typedef struct junq_seed_history_request {
    uint8_t flags;
    uint64_t from_epoch;
} junq_seed_history_request;

junq_status junq_seed_history_request_encode(
    const junq_seed_history_request *request,
    uint8_t out[JUNQ_SEED_HISTORY_REQ_SIZE]);
junq_status junq_seed_history_request_decode(
    const uint8_t data[JUNQ_SEED_HISTORY_REQ_SIZE],
    junq_seed_history_request *out);

junq_status junq_seed_history_response_encode(
    const junq_seedchain_entry *entries, size_t entry_count,
    const junq_seedchain_checkpoint *checkpoint, uint8_t *out, size_t cap,
    size_t *out_len);
junq_status junq_seed_history_response_decode(
    const uint8_t *data, size_t len, junq_seedchain_entry *out_entries,
    size_t entry_cap, size_t *out_count,
    junq_seedchain_checkpoint *out_checkpoint);

/*
 * Callback used by the server to emit each response DATA proxy frame.
 * Usually it calls junq_circuit_send_proxy() on the session's circuit or
 * queues the frame into the proxy return path.
 */
typedef junq_status (*junq_seed_history_send_fn)(
    void *ctx, const junq_proxy_session_info *session, const uint8_t *frame,
    size_t len, uint64_t now_ms);

typedef struct junq_seed_history_config {
    junq_beacon *beacon;          /* borrowed; server reads full history */
    const junq_identity *identity; /* borrowed; signs checkpoint */
    const junq_node_id *node_id;  /* borrowed; checkpoint signer node id */
    junq_seed_history_send_fn send;
    void *ctx;
} junq_seed_history_config;

typedef struct junq_seed_history {
    junq_beacon *beacon;
    const junq_identity *identity;
    junq_node_id node_id;
    junq_seed_history_send_fn send;
    void *ctx;
} junq_seed_history;

junq_status junq_seed_history_init(junq_seed_history *service,
                                   const junq_seed_history_config *config);

/*
 * Proxy origin handler (junq_proxy_origin_fn-compatible): decodes a DATA
 * frame as a history request, builds the response and sends it in padded
 * DATA frames (stream_id of session, MORE on intermediate chunks). COVER
 * frames are accepted as no-ops if called directly.
 */
junq_status junq_seed_history_on_frame(
    void *ctx, const junq_proxy_session_info *session,
    const junq_proxy_frame *frame, uint64_t now_ms);

#ifdef __cplusplus
}
#endif

#endif /* JUNQ_SEED_HISTORY_H */
