#ifndef JUNQ_BS_SYNC_NET_H
#define JUNQ_BS_SYNC_NET_H

#include <stddef.h>
#include <stdint.h>

#include "junq/beacon.h"
#include "junq/bs_sync.h"
#include "junq/proxy.h"
#include "junq/status.h"
#include "junq/storage.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * BS-global replica sync wire protocol (v1) over arbitrary message transport:
 *
 *   JSY1 || op/flags/reserved || request_id || generation_version || column ||
 *   total_len || chunk_index || chunk_count || result || payload chunk
 *
 * ops: DIGEST_REQ(1), DIGEST_RESP(2), RECORD_REQ(3), RECORD_DATA(4),
 * ERROR(5). DIGEST_RESP payload = concatenated 32-byte record hashes split
 * into <=4064-byte chunks; RECORD_REQ payload = up to lease_hashes 32-byte
 * hashes (single message); RECORD_DATA payload = concatenated record bytes
 * split into <=4064-byte chunks. The responder is stateless per message;
 * the client is a small state machine: start_column -> WAIT_DIGEST ->
 * RECORD_REQ -> WAIT_RECORDS -> DONE/FAILED.
 */
#define JUNQ_BS_SYNC_MSG_HEADER_SIZE 32u
#define JUNQ_BS_SYNC_MAX_CHUNK \
    (JUNQ_PROXY_MAX_PAYLOAD - JUNQ_BS_SYNC_MSG_HEADER_SIZE)
#define JUNQ_BS_SYNC_DEFAULT_LEASE_HASHES 32u
#define JUNQ_BS_SYNC_MAX_LEASE_HASHES \
    (JUNQ_BS_SYNC_MAX_CHUNK / JUNQ_HASH_SIZE)
#define JUNQ_BS_SYNC_FLAG_MORE 0x01u

typedef enum junq_bs_sync_op {
    JUNQ_BS_SYNC_OP_DIGEST_REQ = 1,
    JUNQ_BS_SYNC_OP_DIGEST_RESP = 2,
    JUNQ_BS_SYNC_OP_RECORD_REQ = 3,
    JUNQ_BS_SYNC_OP_RECORD_DATA = 4,
    JUNQ_BS_SYNC_OP_ERROR = 5
} junq_bs_sync_op;

typedef enum junq_bs_sync_client_state {
    JUNQ_BS_SYNC_CLIENT_IDLE = 0,
    JUNQ_BS_SYNC_CLIENT_WAIT_DIGEST = 1,
    JUNQ_BS_SYNC_CLIENT_WAIT_RECORDS = 2,
    JUNQ_BS_SYNC_CLIENT_DONE = 3,
    JUNQ_BS_SYNC_CLIENT_FAILED = 4
} junq_bs_sync_client_state;

typedef struct junq_bs_sync_msg {
    uint8_t op;
    uint8_t flags;
    uint32_t request_id;
    uint32_t generation_version;
    uint32_t column;
    uint32_t total_len;
    uint16_t chunk_index;
    uint16_t chunk_count;
    int32_t result;
} junq_bs_sync_msg;

junq_status junq_bs_sync_msg_encode(const junq_bs_sync_msg *msg,
                                    const uint8_t *payload, size_t payload_len,
                                    uint8_t *out, size_t cap, size_t *out_len);
junq_status junq_bs_sync_msg_decode(const uint8_t *data, size_t len,
                                    junq_bs_sync_msg *out_msg,
                                    const uint8_t **out_payload,
                                    size_t *out_payload_len);

typedef junq_status (*junq_bs_sync_send_fn)(void *ctx, const uint8_t *msg,
                                            size_t len, uint64_t now_ms);

typedef struct junq_bs_sync_responder_config {
    const junq_storage *storage;
    junq_bs_sync_send_fn send;
    void *ctx;
    uint32_t lease_hashes; /* 0 => 32; max JUNQ_BS_SYNC_MAX_LEASE_HASHES */
} junq_bs_sync_responder_config;

typedef struct junq_bs_sync_responder junq_bs_sync_responder;

junq_bs_sync_responder *junq_bs_sync_responder_new(
    const junq_bs_sync_responder_config *config);
void junq_bs_sync_responder_free(junq_bs_sync_responder *responder);
junq_status junq_bs_sync_responder_on_message(
    void *ctx, const uint8_t *msg, size_t len, uint64_t now_ms);

typedef struct junq_bs_sync_client_config {
    junq_storage *storage;
    const junq_beacon *beacon; /* local seed history for PoW verification */
    junq_bs_sync_send_fn send;
    void *ctx;
    uint32_t lease_hashes; /* 0 => 32; max JUNQ_BS_SYNC_MAX_LEASE_HASHES */
} junq_bs_sync_client_config;

typedef struct junq_bs_sync_client junq_bs_sync_client;

junq_bs_sync_client *junq_bs_sync_client_new(
    const junq_bs_sync_client_config *config);
void junq_bs_sync_client_free(junq_bs_sync_client *client);

/* Starts a pull (generation_version 0 = latest) for one column. */
junq_status junq_bs_sync_client_start_column(junq_bs_sync_client *client,
                                             uint32_t generation_version,
                                             uint32_t column,
                                             uint64_t now_ms);
/* Feeds one received wire message into the client state machine. */
junq_status junq_bs_sync_client_on_message(junq_bs_sync_client *client,
                                           const uint8_t *msg, size_t len,
                                           uint64_t now_ms);
junq_bs_sync_client_state junq_bs_sync_client_state_get(
    const junq_bs_sync_client *client);
junq_status junq_bs_sync_client_last_error(
    const junq_bs_sync_client *client);
const junq_bs_sync_stats *junq_bs_sync_client_stats_get(
    const junq_bs_sync_client *client);

#ifdef __cplusplus
}
#endif

#endif /* JUNQ_BS_SYNC_NET_H */
