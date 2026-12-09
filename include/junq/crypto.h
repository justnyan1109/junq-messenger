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
 * Post-quantum v0 profile: Ed25519 + ML-DSA-65 signatures and
 * X25519 + ML-KEM-768 KEM. The sizes are the fixed NIST sizes; jnet returns
 * the same lengths. Hybrid values are concatenations:
 *   sign pk = Ed25519 pk || ML-DSA pk
 *   sign sk = Ed25519 sk || ML-DSA sk
 *   sig     = Ed25519 sig || ML-DSA sig
 *   kem pk  = X25519 pk || ML-KEM pk
 *   kem sk  = X25519 sk || ML-KEM sk
 *   kem ct  = X25519 ct || ML-KEM ct (composed jnet algorithm)
 */
#define JUNQ_PQ_SIGN_PUBLIC_SIZE 1952u
#define JUNQ_PQ_SIGN_SECRET_SIZE 4032u
#define JUNQ_PQ_SIGNATURE_SIZE 3309u
#define JUNQ_PQ_KEM_PUBLIC_SIZE 1184u
#define JUNQ_PQ_KEM_SECRET_SIZE 2400u
#define JUNQ_PQ_KEM_CIPHERTEXT_SIZE 1088u

#define JUNQ_HYBRID_SIGN_PUBLIC_SIZE \
    (JUNQ_KEY_SIZE + JUNQ_PQ_SIGN_PUBLIC_SIZE)
#define JUNQ_HYBRID_SIGN_SECRET_SIZE \
    (JUNQ_KEY_SIZE + JUNQ_PQ_SIGN_SECRET_SIZE)
#define JUNQ_HYBRID_SIGNATURE_SIZE \
    (JUNQ_SIGNATURE_SIZE + JUNQ_PQ_SIGNATURE_SIZE)
#define JUNQ_HYBRID_KEM_PUBLIC_SIZE (JUNQ_KEY_SIZE + JUNQ_PQ_KEM_PUBLIC_SIZE)
#define JUNQ_HYBRID_KEM_SECRET_SIZE (JUNQ_KEY_SIZE + JUNQ_PQ_KEM_SECRET_SIZE)
#define JUNQ_HYBRID_KEM_CIPHERTEXT_SIZE \
    (JUNQ_KEY_SIZE + JUNQ_PQ_KEM_CIPHERTEXT_SIZE)

typedef enum junq_kem_alg {
    JUNQ_KEM_X25519 = 1,
    JUNQ_KEM_X25519_MLKEM768 = 2
} junq_kem_alg;

typedef enum junq_sig_alg {
    JUNQ_SIG_ED25519 = 1,
    JUNQ_SIG_ED25519_MLDSA65 = 2
} junq_sig_alg;

size_t junq_kem_public_size(junq_kem_alg alg);
size_t junq_kem_secret_size(junq_kem_alg alg);
size_t junq_kem_ciphertext_size(junq_kem_alg alg);
size_t junq_sig_public_size(junq_sig_alg alg);
size_t junq_sig_secret_size(junq_sig_alg alg);
size_t junq_signature_size(junq_sig_alg alg);

junq_status junq_kem_keypair_alg(junq_kem_alg alg, uint8_t *pk, uint8_t *sk);
junq_status junq_kem_encaps_alg(junq_kem_alg alg,
                                const uint8_t *recipient_pk,
                                uint8_t *ciphertext, uint8_t *shared);
junq_status junq_kem_decaps_alg(junq_kem_alg alg, const uint8_t *recipient_sk,
                                const uint8_t *ciphertext, uint8_t *shared);
junq_status junq_sign_alg(junq_sig_alg alg, const uint8_t *sk,
                          const uint8_t *msg, size_t msg_len, uint8_t *sig);
junq_status junq_verify_alg(junq_sig_alg alg, const uint8_t *pk,
                            const uint8_t *msg, size_t msg_len,
                            const uint8_t *sig);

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

/* 1 when ML-DSA-65 and composed X25519+ML-KEM-768 are available. */
int junq_hybrid_crypto_available(void);

junq_status junq_hybrid_sign_keypair(
    uint8_t pk[JUNQ_HYBRID_SIGN_PUBLIC_SIZE],
    uint8_t sk[JUNQ_HYBRID_SIGN_SECRET_SIZE]);
junq_status junq_hybrid_sign(
    const uint8_t sk[JUNQ_HYBRID_SIGN_SECRET_SIZE], const uint8_t *msg,
    size_t msg_len, uint8_t sig[JUNQ_HYBRID_SIGNATURE_SIZE]);
junq_status junq_hybrid_verify(
    const uint8_t pk[JUNQ_HYBRID_SIGN_PUBLIC_SIZE], const uint8_t *msg,
    size_t msg_len, const uint8_t sig[JUNQ_HYBRID_SIGNATURE_SIZE]);

junq_status junq_hybrid_kem_keypair(
    uint8_t pk[JUNQ_HYBRID_KEM_PUBLIC_SIZE],
    uint8_t sk[JUNQ_HYBRID_KEM_SECRET_SIZE]);
junq_status junq_hybrid_kem_encaps(
    const uint8_t recipient_pk[JUNQ_HYBRID_KEM_PUBLIC_SIZE],
    uint8_t ciphertext[JUNQ_HYBRID_KEM_CIPHERTEXT_SIZE],
    uint8_t shared[JUNQ_KEY_SIZE]);
junq_status junq_hybrid_kem_decaps(
    const uint8_t recipient_sk[JUNQ_HYBRID_KEM_SECRET_SIZE],
    const uint8_t ciphertext[JUNQ_HYBRID_KEM_CIPHERTEXT_SIZE],
    uint8_t shared[JUNQ_KEY_SIZE]);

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
