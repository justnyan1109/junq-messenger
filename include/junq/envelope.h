#ifndef JUNQ_ENVELOPE_H
#define JUNQ_ENVELOPE_H

#include <stddef.h>
#include <stdint.h>

#include "junq/crypto.h"
#include "junq/identity.h"
#include "junq/status.h"

#ifdef __cplusplus
extern "C" {
#endif

#define JUNQ_MESSAGE_ID_SIZE 16u
#define JUNQ_ENVELOPE_VERSION 1u
#define JUNQ_ENVELOPE_PLAINTEXT_SIZE 2048u
#define JUNQ_ENVELOPE_MAX_MESSAGE (JUNQ_ENVELOPE_PLAINTEXT_SIZE - 2u)
#define JUNQ_ENVELOPE_KEM_CT_SIZE JUNQ_HYBRID_KEM_CIPHERTEXT_SIZE
#define JUNQ_ENVELOPE_HEADER_SIZE 1234u
#define JUNQ_ENVELOPE_PAYLOAD_SIZE (JUNQ_ENVELOPE_PLAINTEXT_SIZE + JUNQ_TAG_SIZE)
#define JUNQ_ENVELOPE_SIGNATURE_SIZE JUNQ_HYBRID_SIGNATURE_SIZE
#define JUNQ_ENVELOPE_SIZE \
    (JUNQ_ENVELOPE_HEADER_SIZE + JUNQ_ENVELOPE_PAYLOAD_SIZE + \
     JUNQ_ENVELOPE_SIGNATURE_SIZE)

typedef enum junq_envelope_type {
    JUNQ_ENVELOPE_DATA = 1,
    JUNQ_ENVELOPE_RECEIPT = 2,
    JUNQ_ENVELOPE_COVER = 3,
    JUNQ_ENVELOPE_CONTROL = 4
} junq_envelope_type;

/*
 * sender_user and recipient_user are 32-byte hashes of the hybrid signing
 * key and hybrid KEM key. The full keys live in a contact file; the envelope
 * carries only the ids. out_info returns the ids for contact lookup.
 */
typedef struct junq_envelope_info {
    junq_envelope_type type;
    uint16_t flags;
    uint8_t sender_user[JUNQ_HASH_SIZE];
    uint8_t recipient_user[JUNQ_HASH_SIZE];
    uint8_t message_id[JUNQ_MESSAGE_ID_SIZE];
    uint64_t created_at_ms;
    uint64_t expires_at_ms;
} junq_envelope_info;

/*
 * Seals a message for recipient_kem_pk with X25519+ML-KEM-768 and
 * ChaCha20-Poly1305, then signs the envelope with Ed25519+ML-DSA-65.
 *
 * The plaintext is padded to JUNQ_ENVELOPE_PLAINTEXT_SIZE, so all envelopes
 * have the same wire size. message_id may be NULL to generate a random id.
 * expires_at_ms == 0 means no expiry; otherwise it must be greater than
 * created_at_ms.
 */
junq_status junq_envelope_seal(
    const junq_identity *sender,
    const uint8_t recipient_kem_pk[JUNQ_HYBRID_KEM_PUBLIC_SIZE],
    junq_envelope_type type, uint16_t flags, const uint8_t *message,
    size_t message_len, uint64_t created_at_ms, uint64_t expires_at_ms,
    const uint8_t message_id[JUNQ_MESSAGE_ID_SIZE],
    uint8_t out[JUNQ_ENVELOPE_SIZE]);

/*
 * Verifies the hybrid sender signature, decrypts the payload and checks the
 * recipient id and expiry. sender_sign_pk is the full hybrid public key from
 * the contact file; its hash must match sender_user in the envelope.
 *
 * out_message may be NULL only when cap == 0. Returns JUNQ_ERR_LIMIT if cap
 * is too small; out_len is then set to the required size.
 */
junq_status junq_envelope_open(
    const junq_identity *recipient,
    const uint8_t sender_sign_pk[JUNQ_HYBRID_SIGN_PUBLIC_SIZE],
    const uint8_t envelope[JUNQ_ENVELOPE_SIZE], uint64_t now_ms,
    uint8_t *out_message, size_t cap, size_t *out_len,
    junq_envelope_info *out_info);

/* SHA256(key) used for sender_user/recipient_user. */
junq_status junq_envelope_user_id(const uint8_t *key, size_t key_len,
                                  uint8_t out[JUNQ_HASH_SIZE]);

#ifdef __cplusplus
}
#endif

#endif /* JUNQ_ENVELOPE_H */
