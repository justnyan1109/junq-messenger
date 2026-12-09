#ifndef JUNQ_CRYPTO_H
#define JUNQ_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

#include "junq/status.h"

#ifdef __cplusplus
extern "C" {
#endif

#define JUNQ_KEY_SIZE 32u
#define JUNQ_NONCE_SIZE 12u
#define JUNQ_TAG_SIZE 16u
#define JUNQ_HASH_SIZE 32u
#define JUNQ_SIGNATURE_SIZE 64u
#define JUNQ_ARGON2_SALT_SIZE 16u

/*
 * Thin wrappers over jnet_crypto_* (OpenSSL). These are primitives, not a
 * new construction. All functions are synchronous and non-blocking except
 * Argon2id, which is intentionally expensive.
 */
junq_status junq_crypto_init(void);

junq_status junq_random(uint8_t *out, size_t len);

junq_status junq_sha256(const uint8_t *data, size_t len,
                       uint8_t out[JUNQ_HASH_SIZE]);

junq_status junq_hkdf_sha256(const uint8_t *salt, size_t salt_len,
                            const uint8_t *ikm, size_t ikm_len,
                            const uint8_t *info, size_t info_len,
                            uint8_t out[JUNQ_KEY_SIZE]);

/*
 * AEAD ChaCha20-Poly1305. ciphertext receives plaintext_len + 16 bytes
 * (ciphertext || tag). ciphertext_len is in/out.
 */
junq_status junq_aead_seal(const uint8_t key[JUNQ_KEY_SIZE],
                           const uint8_t nonce[JUNQ_NONCE_SIZE],
                           const uint8_t *aad, size_t aad_len,
                           const uint8_t *plaintext, size_t plaintext_len,
                           uint8_t *ciphertext, size_t *ciphertext_len);

junq_status junq_aead_open(const uint8_t key[JUNQ_KEY_SIZE],
                           const uint8_t nonce[JUNQ_NONCE_SIZE],
                           const uint8_t *aad, size_t aad_len,
                           const uint8_t *ciphertext, size_t ciphertext_len,
                           uint8_t *plaintext, size_t *plaintext_len);

junq_status junq_x25519_keypair(uint8_t pk[JUNQ_KEY_SIZE],
                                uint8_t sk[JUNQ_KEY_SIZE]);

/*
 * Encapsulation for X25519 is ECDH: eph_pub is the sender's ephemeral
 * public key and shared is the 32-byte shared secret.
 */
junq_status junq_x25519_encaps(const uint8_t recipient_pk[JUNQ_KEY_SIZE],
                               uint8_t eph_pub[JUNQ_KEY_SIZE],
                               uint8_t shared[JUNQ_KEY_SIZE]);
junq_status junq_x25519_decaps(const uint8_t recipient_sk[JUNQ_KEY_SIZE],
                               const uint8_t eph_pub[JUNQ_KEY_SIZE],
                               uint8_t shared[JUNQ_KEY_SIZE]);

junq_status junq_ed25519_keypair(uint8_t pk[JUNQ_KEY_SIZE],
                                 uint8_t sk[JUNQ_KEY_SIZE]);
junq_status junq_ed25519_sign(const uint8_t sk[JUNQ_KEY_SIZE],
                              const uint8_t *msg, size_t msg_len,
                              uint8_t sig[JUNQ_SIGNATURE_SIZE]);
junq_status junq_ed25519_verify(const uint8_t pk[JUNQ_KEY_SIZE],
                                const uint8_t *msg, size_t msg_len,
                                const uint8_t sig[JUNQ_SIGNATURE_SIZE]);

junq_status junq_argon2id(const uint8_t *password, size_t password_len,
                          const uint8_t *salt, size_t salt_len,
                          uint32_t iterations, uint32_t memory_kib,
                          uint32_t lanes, uint8_t *out, size_t out_len);

/* 1 when equal, 0 otherwise; does not short-circuit. */
int junq_ct_equal(const void *a, const void *b, size_t len);

/* Best-effort zeroization that the compiler cannot elide. */
void junq_secure_zero(void *ptr, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* JUNQ_CRYPTO_H */
