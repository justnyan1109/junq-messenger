#ifndef JUNQ_IDENTITY_H
#define JUNQ_IDENTITY_H

#include <stddef.h>
#include <stdint.h>

#include "junq/crypto.h"
#include "junq/status.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * v0 user identity: Ed25519 signing key + X25519 static key.
 *
 * sender_user in an envelope is the Ed25519 public key; recipient_user is
 * the X25519 public key. A contact file stores both. This is a key bundle,
 * not a new trust mechanism.
 */
typedef struct junq_identity {
    uint8_t sign_pk[JUNQ_HYBRID_SIGN_PUBLIC_SIZE];
    size_t sign_pk_len;
    uint8_t sign_sk[JUNQ_HYBRID_SIGN_SECRET_SIZE];
    size_t sign_sk_len;
    uint8_t kem_pk[JUNQ_HYBRID_KEM_PUBLIC_SIZE];
    size_t kem_pk_len;
    uint8_t kem_sk[JUNQ_HYBRID_KEM_SECRET_SIZE];
    size_t kem_sk_len;
} junq_identity;

/* Generates a fresh Ed25519+ML-DSA-65 and X25519+ML-KEM-768 identity. */
junq_status junq_identity_generate(junq_identity *identity);

/* Zeroizes all key material and lengths. */
void junq_identity_clear(junq_identity *identity);

/* 1 when both public key pairs are present with the expected sizes. */
int junq_identity_has_public(const junq_identity *identity);

/* 1 when both key pairs (public and secret) are present. */
int junq_identity_is_complete(const junq_identity *identity);

junq_status junq_identity_sign(const junq_identity *identity,
                               const uint8_t *msg, size_t msg_len,
                               uint8_t sig[JUNQ_HYBRID_SIGNATURE_SIZE]);

junq_status junq_identity_verify(
    const uint8_t sign_pk[JUNQ_HYBRID_SIGN_PUBLIC_SIZE], const uint8_t *msg,
    size_t msg_len, const uint8_t sig[JUNQ_HYBRID_SIGNATURE_SIZE]);

/*
 * Suite views. Hybrid keys are concatenations, so the EC view is the first
 * 32 bytes (X25519 / Ed25519 component). The returned pointers are borrowed.
 */
const uint8_t *junq_identity_kem_pk_for(const junq_identity *identity,
                                        junq_kem_alg alg, size_t *out_len);
const uint8_t *junq_identity_kem_sk_for(const junq_identity *identity,
                                        junq_kem_alg alg, size_t *out_len);
const uint8_t *junq_identity_sign_pk_for(const junq_identity *identity,
                                         junq_sig_alg alg, size_t *out_len);
const uint8_t *junq_identity_sign_sk_for(const junq_identity *identity,
                                         junq_sig_alg alg, size_t *out_len);

#ifdef __cplusplus
}
#endif

#endif /* JUNQ_IDENTITY_H */
