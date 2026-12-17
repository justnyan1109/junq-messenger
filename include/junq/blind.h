#ifndef JUNQ_BLIND_H
#define JUNQ_BLIND_H

#include <stddef.h>
#include <stdint.h>

#include "junq/beacon.h"
#include "junq/proxy.h"
#include "junq/status.h"
#include "junq/storage.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Blind storage c2f application protocol carried in proxy DATA frames.
 * App messages are chunked into <= JUNQ_PROXY_MAX_PAYLOAD frames:
 *   JBS1 || format/op/flags/reserved || request_id || column ||
 *   generation_version || total_len || chunk_index || chunk_count ||
 *   result (int32 status for ACK/ERROR) || payload chunk.
 */
#define JUNQ_BLIND_MSG_HEADER_SIZE 32u
#define JUNQ_BLIND_MAX_CHUNK \
    (JUNQ_PROXY_MAX_PAYLOAD - JUNQ_BLIND_MSG_HEADER_SIZE)
#define JUNQ_BLIND_MAX_PENDING_PUTS 4u
#define JUNQ_BLIND_FIRST_CONTACT_HEADER_SIZE 8u
#define JUNQ_BLIND_FIRST_CONTACT_MAGIC0 'J'
#define JUNQ_BLIND_FIRST_CONTACT_MAGIC1 'F'
#define JUNQ_BLIND_FIRST_CONTACT_MAGIC2 'S'
#define JUNQ_BLIND_FIRST_CONTACT_MAGIC3 '1'

typedef enum junq_blind_op {
    JUNQ_BLIND_OP_PUT = 1,
    JUNQ_BLIND_OP_GET_COLUMN = 2,
    JUNQ_BLIND_OP_PUT_ACK = 3,
    JUNQ_BLIND_OP_COLUMN_DATA = 4,
    JUNQ_BLIND_OP_ERROR = 5
} junq_blind_op;

#define JUNQ_BLIND_FLAG_MORE 0x01u

typedef struct junq_blind_msg {
    uint8_t op;
    uint8_t flags;
    uint32_t request_id;
    uint32_t column;
    uint32_t generation_version;
    uint32_t total_len;
    uint16_t chunk_index;
    uint16_t chunk_count;
    int32_t result;
} junq_blind_msg;

junq_status junq_blind_msg_encode(const junq_blind_msg *msg,
                                  const uint8_t *payload, size_t payload_len,
                                  uint8_t *out, size_t cap, size_t *out_len);
junq_status junq_blind_msg_decode(const uint8_t *data, size_t len,
                                  junq_blind_msg *out_msg,
                                  const uint8_t **out_payload,
                                  size_t *out_payload_len);

/*
 * First-contact service record payload: "JFS1" || salt_len u16 ||
 * reserved[2] || salt (1..JUNQ_STORAGE_SALT_MAX bytes).
 */
junq_status junq_blind_first_contact_encode(
    const uint8_t *salt, size_t salt_len, uint8_t *out, size_t cap,
    size_t *out_len);
junq_status junq_blind_first_contact_decode(
    const uint8_t *data, size_t len, uint8_t *out_salt, size_t cap,
    size_t *out_len);

/*
 * Builds both records for the first-contact flow:
 * - service record (payload = JFS1+salt) is sealed to the unsalted fallback
 *   column derived from recipient_kem_pk;
 * - content record (payload = message) is sealed to the salted column derived
 *   from seed_hour+salt;
 * Both use the same created_at_ms/PoW difficulty. The caller sends both puts
 * simultaneously. out_*_record buffers must be params->record_size.
 */
junq_status junq_blind_first_contact_seal(
    const junq_storage_params *params,
    const uint8_t seed_hour[JUNQ_HASH_SIZE], uint64_t created_at_ms,
    uint8_t pow_difficulty_bits,
    const uint8_t recipient_kem_pk[JUNQ_HYBRID_KEM_PUBLIC_SIZE],
    const uint8_t *salt, size_t salt_len, const uint8_t *message,
    size_t message_len, uint32_t *out_service_column,
    uint8_t *out_service_record, size_t service_cap,
    uint32_t *out_content_column, uint8_t *out_content_record,
    size_t content_cap);

typedef junq_status (*junq_blind_send_fn)(
    void *ctx, const junq_proxy_session_info *session, const uint8_t *frame,
    size_t len, uint64_t now_ms);

typedef struct junq_blind_service_config {
    junq_storage *storage; /* borrowed; local or global BS core */
    junq_beacon *beacon;   /* borrowed; seed history for storage-PoW */
    junq_blind_send_fn send;
    void *ctx;
} junq_blind_service_config;

typedef struct junq_blind_service junq_blind_service;

junq_blind_service *junq_blind_service_new(
    const junq_blind_service_config *config);
void junq_blind_service_free(junq_blind_service *service);

/* Proxy origin handler (junq_proxy_origin_fn-compatible). */
junq_status junq_blind_service_on_frame(
    void *ctx, const junq_proxy_session_info *session,
    const junq_proxy_frame *frame, uint64_t now_ms);

#ifdef __cplusplus
}
#endif

#endif /* JUNQ_BLIND_H */
