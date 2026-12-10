#ifndef JUNQ_ENVELOPE_H
#define JUNQ_ENVELOPE_H

#include <stddef.h>
#include <stdint.h>

#include "junq/crypto.h"
#include "junq/identity.h"
#include "junq/policy.h"
#include "junq/status.h"

#ifdef __cplusplus
extern "C" {
#endif

#define JUNQ_MESSAGE_ID_SIZE 16u
#define JUNQ_ENVELOPE_VERSION 3u
#define JUNQ_ENVELOPE_SENDER_ID_SIZE 8u
#define JUNQ_ENVELOPE_COMMON_SIZE 52u
#define JUNQ_ENVELOPE_MAX_HEADER \
    (JUNQ_ENVELOPE_COMMON_SIZE + JUNQ_HYBRID_KEM_CIPHERTEXT_SIZE)
#define JUNQ_ENVELOPE_MAX_PLAINTEXT 12000u
#define JUNQ_ENVELOPE_MAX_PAYLOAD \
    (JUNQ_ENVELOPE_MAX_PLAINTEXT + JUNQ_ENVELOPE_SENDER_ID_SIZE)
#define JUNQ_ENVELOPE_MAX_SIZE 16384u

typedef enum junq_envelope_type {
    JUNQ_ENVELOPE_DATA = 1,
    JUNQ_ENVELOPE_RECEIPT = 2,
    JUNQ_ENVELOPE_COVER = 3,
    JUNQ_ENVELOPE_CONTROL = 4
} junq_envelope_type;

typedef struct junq_envelope_info {
    junq_envelope_type type;
    junq_kem_alg kem_alg;
    junq_sig_alg sig_alg;
    uint16_t flags;
    uint8_t message_id[JUNQ_MESSAGE_ID_SIZE];
    uint64_t created_at_ms;
    uint64_t expires_at_ms;
} junq_envelope_info;

/*
 * Seals a message using policy->e2e_kem, policy->e2e_sig and
 * policy->plaintext_size. sender and recipient are full hybrid key bundles;
 * suite-specific views are selected from them. The plaintext is padded to
 * policy->plaintext_size, so every envelope of a given policy has the same
 * size. out_len receives the actual envelope size.
 */
junq_status junq_envelope_seal(
    const junq_identity *sender, const junq_identity *recipient,
    const junq_policy *policy, junq_envelope_type type, uint16_t flags,
    const uint8_t *message, size_t message_len, uint64_t created_at_ms,
    uint64_t expires_at_ms,
    const uint8_t message_id[JUNQ_MESSAGE_ID_SIZE], uint8_t *out,
    size_t cap, size_t *out_len);

/*
 * Parses the envelope suite, verifies the signature with sender's key,
 * decrypts and returns the message. sender must be the contact identity of
 * the sender.
 */
junq_status junq_envelope_open(
    const junq_identity *recipient, const junq_identity *sender,
    const uint8_t *envelope, size_t envelope_len, uint64_t now_ms,
    uint8_t *out_message, size_t cap, size_t *out_len,
    junq_envelope_info *out_info);

#define JUNQ_ENVELOPE_TRIAL_MAX 64u

/*
 * Sealed-sender open: tries each contact's signing key against the envelope
 * signature and returns the matching contact index. Only the matching
 * contact reaches KEM decapsulation/AEAD open. Intended for small contact
 * lists; cost is O(contact_count) signature verifications.
 */
junq_status junq_envelope_open_any(
    const junq_identity *recipient, const junq_identity *contacts,
    size_t contact_count, const uint8_t *envelope, size_t envelope_len,
    uint64_t now_ms, uint8_t *out_message, size_t cap, size_t *out_len,
    junq_envelope_info *out_info, size_t *out_sender_index);

/* SHA256(full hybrid sign pk || full hybrid kem pk). */
junq_status junq_identity_user_id(const junq_identity *identity,
                                  uint8_t out[JUNQ_HASH_SIZE]);

#ifdef __cplusplus
}
#endif

#endif /* JUNQ_ENVELOPE_H */
