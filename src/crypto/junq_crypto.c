#include "junq/crypto.h"

#include <string.h>

#include <jnet/crypto.h>
#include <jnet/status.h>

static junq_status junq_crypto_map(jnet_status status)
{
    switch (status) {
    case JNET_OK:
        return JUNQ_OK;
    case JNET_ERR_INVALID:
        return JUNQ_ERR_INVALID;
    case JNET_ERR_NOMEM:
        return JUNQ_ERR_NOMEM;
    case JNET_ERR_UNSUPPORTED:
        return JUNQ_ERR_UNSUPPORTED;
    case JNET_ERR_LIMIT:
        return JUNQ_ERR_LIMIT;
    case JNET_ERR_AUTH:
        return JUNQ_ERR_CRYPTO;
    case JNET_ERR_PROTOCOL:
        return JUNQ_ERR_CRYPTO;
    default:
        return JUNQ_ERR_CRYPTO;
    }
}

junq_status junq_crypto_init(void)
{
    return junq_crypto_map(jnet_crypto_init());
}

junq_status junq_random(uint8_t *out, size_t len)
{
    if (out == NULL) {
        return JUNQ_ERR_INVALID;
    }
    return junq_crypto_map(jnet_crypto_random(out, len));
}

junq_status junq_sha256(const uint8_t *data, size_t len,
                       uint8_t out[JUNQ_HASH_SIZE])
{
    size_t out_len = JUNQ_HASH_SIZE;

    if (out == NULL || (data == NULL && len != 0u)) {
        return JUNQ_ERR_INVALID;
    }
    return junq_crypto_map(jnet_crypto_hash(JNET_ALG_HASH_SHA256, data, len,
                                            out, &out_len));
}

junq_status junq_hkdf_sha256(const uint8_t *salt, size_t salt_len,
                            const uint8_t *ikm, size_t ikm_len,
                            const uint8_t *info, size_t info_len,
                            uint8_t out[JUNQ_KEY_SIZE])
{
    size_t out_len = JUNQ_KEY_SIZE;

    if (out == NULL || (ikm == NULL && ikm_len != 0u) ||
        (salt == NULL && salt_len != 0u) ||
        (info == NULL && info_len != 0u)) {
        return JUNQ_ERR_INVALID;
    }
    return junq_crypto_map(jnet_crypto_hkdf(
        JNET_ALG_KDF_HKDF_SHA256, salt, salt_len, ikm, ikm_len, info, info_len,
        out, &out_len));
}

junq_status junq_aead_seal(const uint8_t key[JUNQ_KEY_SIZE],
                           const uint8_t nonce[JUNQ_NONCE_SIZE],
                           const uint8_t *aad, size_t aad_len,
                           const uint8_t *plaintext, size_t plaintext_len,
                           uint8_t *ciphertext, size_t *ciphertext_len)
{
    if (key == NULL || nonce == NULL || ciphertext == NULL ||
        ciphertext_len == NULL || (plaintext == NULL && plaintext_len != 0u) ||
        (aad == NULL && aad_len != 0u)) {
        return JUNQ_ERR_INVALID;
    }
    return junq_crypto_map(jnet_crypto_aead_seal(
        JNET_ALG_AEAD_CHACHA20_POLY1305, key, JUNQ_KEY_SIZE, nonce,
        JUNQ_NONCE_SIZE, aad, aad_len, plaintext, plaintext_len, ciphertext,
        ciphertext_len));
}

junq_status junq_aead_open(const uint8_t key[JUNQ_KEY_SIZE],
                           const uint8_t nonce[JUNQ_NONCE_SIZE],
                           const uint8_t *aad, size_t aad_len,
                           const uint8_t *ciphertext, size_t ciphertext_len,
                           uint8_t *plaintext, size_t *plaintext_len)
{
    if (key == NULL || nonce == NULL || ciphertext == NULL ||
        plaintext == NULL || plaintext_len == NULL ||
        (aad == NULL && aad_len != 0u)) {
        return JUNQ_ERR_INVALID;
    }
    return junq_crypto_map(jnet_crypto_aead_open(
        JNET_ALG_AEAD_CHACHA20_POLY1305, key, JUNQ_KEY_SIZE, nonce,
        JUNQ_NONCE_SIZE, aad, aad_len, ciphertext, ciphertext_len, plaintext,
        plaintext_len));
}

junq_status junq_x25519_keypair(uint8_t pk[JUNQ_KEY_SIZE],
                                uint8_t sk[JUNQ_KEY_SIZE])
{
    size_t pk_len = JUNQ_KEY_SIZE;
    size_t sk_len = JUNQ_KEY_SIZE;

    if (pk == NULL || sk == NULL) {
        return JUNQ_ERR_INVALID;
    }
    return junq_crypto_map(jnet_crypto_kem_keypair(
        JNET_ALG_KEM_X25519, pk, &pk_len, sk, &sk_len));
}

junq_status junq_x25519_encaps(const uint8_t recipient_pk[JUNQ_KEY_SIZE],
                               uint8_t eph_pub[JUNQ_KEY_SIZE],
                               uint8_t shared[JUNQ_KEY_SIZE])
{
    size_t ct_len = JUNQ_KEY_SIZE;
    size_t ss_len = JUNQ_KEY_SIZE;

    if (recipient_pk == NULL || eph_pub == NULL || shared == NULL) {
        return JUNQ_ERR_INVALID;
    }
    return junq_crypto_map(jnet_crypto_kem_encaps(
        JNET_ALG_KEM_X25519, recipient_pk, JUNQ_KEY_SIZE, eph_pub, &ct_len,
        shared, &ss_len));
}

junq_status junq_x25519_decaps(const uint8_t recipient_sk[JUNQ_KEY_SIZE],
                               const uint8_t eph_pub[JUNQ_KEY_SIZE],
                               uint8_t shared[JUNQ_KEY_SIZE])
{
    size_t ss_len = JUNQ_KEY_SIZE;

    if (recipient_sk == NULL || eph_pub == NULL || shared == NULL) {
        return JUNQ_ERR_INVALID;
    }
    return junq_crypto_map(jnet_crypto_kem_decaps(
        JNET_ALG_KEM_X25519, recipient_sk, JUNQ_KEY_SIZE, eph_pub,
        JUNQ_KEY_SIZE, shared, &ss_len));
}

junq_status junq_ed25519_keypair(uint8_t pk[JUNQ_KEY_SIZE],
                                 uint8_t sk[JUNQ_KEY_SIZE])
{
    size_t pk_len = JUNQ_KEY_SIZE;
    size_t sk_len = JUNQ_KEY_SIZE;

    if (pk == NULL || sk == NULL) {
        return JUNQ_ERR_INVALID;
    }
    return junq_crypto_map(jnet_crypto_sig_keypair(
        JNET_ALG_SIG_ED25519, pk, &pk_len, sk, &sk_len));
}

junq_status junq_ed25519_sign(const uint8_t sk[JUNQ_KEY_SIZE],
                              const uint8_t *msg, size_t msg_len,
                              uint8_t sig[JUNQ_SIGNATURE_SIZE])
{
    size_t sig_len = JUNQ_SIGNATURE_SIZE;

    if (sk == NULL || sig == NULL || (msg == NULL && msg_len != 0u)) {
        return JUNQ_ERR_INVALID;
    }
    return junq_crypto_map(jnet_crypto_sign(
        JNET_ALG_SIG_ED25519, sk, JUNQ_KEY_SIZE, msg, msg_len, sig, &sig_len));
}

junq_status junq_ed25519_verify(const uint8_t pk[JUNQ_KEY_SIZE],
                                const uint8_t *msg, size_t msg_len,
                                const uint8_t sig[JUNQ_SIGNATURE_SIZE])
{
    if (pk == NULL || sig == NULL || (msg == NULL && msg_len != 0u)) {
        return JUNQ_ERR_INVALID;
    }
    return junq_crypto_map(jnet_crypto_verify(
        JNET_ALG_SIG_ED25519, pk, JUNQ_KEY_SIZE, msg, msg_len, sig,
        JUNQ_SIGNATURE_SIZE));
}

int junq_hybrid_crypto_available(void)
{
    if (jnet_crypto_init() != JNET_OK) {
        return 0;
    }
    return jnet_crypto_supports(JNET_ALG_SIG_MLDSA65) &&
           jnet_crypto_supports(JNET_ALG_KEM_X25519_MLKEM768_COMPOSED);
}

junq_status junq_hybrid_sign_keypair(
    uint8_t pk[JUNQ_HYBRID_SIGN_PUBLIC_SIZE],
    uint8_t sk[JUNQ_HYBRID_SIGN_SECRET_SIZE])
{
    size_t ed_pk_len = JUNQ_KEY_SIZE;
    size_t ed_sk_len = JUNQ_KEY_SIZE;
    size_t pq_pk_len = JUNQ_PQ_SIGN_PUBLIC_SIZE;
    size_t pq_sk_len = JUNQ_PQ_SIGN_SECRET_SIZE;
    junq_status status;

    if (pk == NULL || sk == NULL) {
        return JUNQ_ERR_INVALID;
    }
    if (!junq_hybrid_crypto_available()) {
        return JUNQ_ERR_UNSUPPORTED;
    }
    status = junq_crypto_map(jnet_crypto_sig_keypair(
        JNET_ALG_SIG_ED25519, pk, &ed_pk_len, sk, &ed_sk_len));
    if (status != JUNQ_OK) {
        return status;
    }
    status = junq_crypto_map(jnet_crypto_sig_keypair(
        JNET_ALG_SIG_MLDSA65, pk + JUNQ_KEY_SIZE, &pq_pk_len,
        sk + JUNQ_KEY_SIZE, &pq_sk_len));
    if (status != JUNQ_OK) {
        junq_secure_zero(sk, JUNQ_HYBRID_SIGN_SECRET_SIZE);
        return status;
    }
    if (ed_pk_len != JUNQ_KEY_SIZE || ed_sk_len != JUNQ_KEY_SIZE ||
        pq_pk_len != JUNQ_PQ_SIGN_PUBLIC_SIZE ||
        pq_sk_len != JUNQ_PQ_SIGN_SECRET_SIZE) {
        junq_secure_zero(sk, JUNQ_HYBRID_SIGN_SECRET_SIZE);
        return JUNQ_ERR_UNSUPPORTED;
    }
    return JUNQ_OK;
}

junq_status junq_hybrid_sign(
    const uint8_t sk[JUNQ_HYBRID_SIGN_SECRET_SIZE], const uint8_t *msg,
    size_t msg_len, uint8_t sig[JUNQ_HYBRID_SIGNATURE_SIZE])
{
    size_t ed_sig_len = JUNQ_SIGNATURE_SIZE;
    size_t pq_sig_len = JUNQ_PQ_SIGNATURE_SIZE;
    junq_status status;

    if (sk == NULL || sig == NULL || (msg == NULL && msg_len != 0u)) {
        return JUNQ_ERR_INVALID;
    }
    status = junq_crypto_map(jnet_crypto_sign(
        JNET_ALG_SIG_ED25519, sk, JUNQ_KEY_SIZE, msg, msg_len, sig,
        &ed_sig_len));
    if (status != JUNQ_OK) {
        return status;
    }
    status = junq_crypto_map(jnet_crypto_sign(
        JNET_ALG_SIG_MLDSA65, sk + JUNQ_KEY_SIZE, JUNQ_PQ_SIGN_SECRET_SIZE, msg,
        msg_len, sig + JUNQ_SIGNATURE_SIZE, &pq_sig_len));
    if (status != JUNQ_OK) {
        return status;
    }
    if (ed_sig_len != JUNQ_SIGNATURE_SIZE ||
        pq_sig_len != JUNQ_PQ_SIGNATURE_SIZE) {
        return JUNQ_ERR_UNSUPPORTED;
    }
    return JUNQ_OK;
}

junq_status junq_hybrid_verify(
    const uint8_t pk[JUNQ_HYBRID_SIGN_PUBLIC_SIZE], const uint8_t *msg,
    size_t msg_len, const uint8_t sig[JUNQ_HYBRID_SIGNATURE_SIZE])
{
    junq_status ed_status;
    junq_status pq_status;

    if (pk == NULL || sig == NULL || (msg == NULL && msg_len != 0u)) {
        return JUNQ_ERR_INVALID;
    }
    ed_status = junq_crypto_map(jnet_crypto_verify(
        JNET_ALG_SIG_ED25519, pk, JUNQ_KEY_SIZE, msg, msg_len, sig,
        JUNQ_SIGNATURE_SIZE));
    pq_status = junq_crypto_map(jnet_crypto_verify(
        JNET_ALG_SIG_MLDSA65, pk + JUNQ_KEY_SIZE, JUNQ_PQ_SIGN_PUBLIC_SIZE, msg,
        msg_len, sig + JUNQ_SIGNATURE_SIZE, JUNQ_PQ_SIGNATURE_SIZE));
    if (ed_status != JUNQ_OK || pq_status != JUNQ_OK) {
        return JUNQ_ERR_CRYPTO;
    }
    return JUNQ_OK;
}

junq_status junq_hybrid_kem_keypair(
    uint8_t pk[JUNQ_HYBRID_KEM_PUBLIC_SIZE],
    uint8_t sk[JUNQ_HYBRID_KEM_SECRET_SIZE])
{
    size_t pk_len = JUNQ_HYBRID_KEM_PUBLIC_SIZE;
    size_t sk_len = JUNQ_HYBRID_KEM_SECRET_SIZE;
    junq_status status;

    if (pk == NULL || sk == NULL) {
        return JUNQ_ERR_INVALID;
    }
    if (!junq_hybrid_crypto_available()) {
        return JUNQ_ERR_UNSUPPORTED;
    }
    status = junq_crypto_map(jnet_crypto_kem_keypair(
        JNET_ALG_KEM_X25519_MLKEM768_COMPOSED, pk, &pk_len, sk, &sk_len));
    if (status != JUNQ_OK) {
        return status;
    }
    if (pk_len != JUNQ_HYBRID_KEM_PUBLIC_SIZE ||
        sk_len != JUNQ_HYBRID_KEM_SECRET_SIZE) {
        junq_secure_zero(sk, JUNQ_HYBRID_KEM_SECRET_SIZE);
        return JUNQ_ERR_UNSUPPORTED;
    }
    return JUNQ_OK;
}

junq_status junq_hybrid_kem_encaps(
    const uint8_t recipient_pk[JUNQ_HYBRID_KEM_PUBLIC_SIZE],
    uint8_t ciphertext[JUNQ_HYBRID_KEM_CIPHERTEXT_SIZE],
    uint8_t shared[JUNQ_KEY_SIZE])
{
    size_t ct_len = JUNQ_HYBRID_KEM_CIPHERTEXT_SIZE;
    size_t ss_len = JUNQ_KEY_SIZE;

    if (recipient_pk == NULL || ciphertext == NULL || shared == NULL) {
        return JUNQ_ERR_INVALID;
    }
    return junq_crypto_map(jnet_crypto_kem_encaps(
        JNET_ALG_KEM_X25519_MLKEM768_COMPOSED, recipient_pk,
        JUNQ_HYBRID_KEM_PUBLIC_SIZE, ciphertext, &ct_len, shared, &ss_len));
}

junq_status junq_hybrid_kem_decaps(
    const uint8_t recipient_sk[JUNQ_HYBRID_KEM_SECRET_SIZE],
    const uint8_t ciphertext[JUNQ_HYBRID_KEM_CIPHERTEXT_SIZE],
    uint8_t shared[JUNQ_KEY_SIZE])
{
    size_t ss_len = JUNQ_KEY_SIZE;

    if (recipient_sk == NULL || ciphertext == NULL || shared == NULL) {
        return JUNQ_ERR_INVALID;
    }
    return junq_crypto_map(jnet_crypto_kem_decaps(
        JNET_ALG_KEM_X25519_MLKEM768_COMPOSED, recipient_sk,
        JUNQ_HYBRID_KEM_SECRET_SIZE, ciphertext,
        JUNQ_HYBRID_KEM_CIPHERTEXT_SIZE, shared, &ss_len));
}

size_t junq_kem_public_size(junq_kem_alg alg)
{
    switch (alg) {
    case JUNQ_KEM_X25519:
        return JUNQ_KEY_SIZE;
    case JUNQ_KEM_X25519_MLKEM768:
        return JUNQ_HYBRID_KEM_PUBLIC_SIZE;
    default:
        return 0u;
    }
}

size_t junq_kem_secret_size(junq_kem_alg alg)
{
    switch (alg) {
    case JUNQ_KEM_X25519:
        return JUNQ_KEY_SIZE;
    case JUNQ_KEM_X25519_MLKEM768:
        return JUNQ_HYBRID_KEM_SECRET_SIZE;
    default:
        return 0u;
    }
}

size_t junq_kem_ciphertext_size(junq_kem_alg alg)
{
    switch (alg) {
    case JUNQ_KEM_X25519:
        return JUNQ_KEY_SIZE;
    case JUNQ_KEM_X25519_MLKEM768:
        return JUNQ_HYBRID_KEM_CIPHERTEXT_SIZE;
    default:
        return 0u;
    }
}

size_t junq_sig_public_size(junq_sig_alg alg)
{
    switch (alg) {
    case JUNQ_SIG_ED25519:
        return JUNQ_KEY_SIZE;
    case JUNQ_SIG_ED25519_MLDSA65:
        return JUNQ_HYBRID_SIGN_PUBLIC_SIZE;
    default:
        return 0u;
    }
}

size_t junq_sig_secret_size(junq_sig_alg alg)
{
    switch (alg) {
    case JUNQ_SIG_ED25519:
        return JUNQ_KEY_SIZE;
    case JUNQ_SIG_ED25519_MLDSA65:
        return JUNQ_HYBRID_SIGN_SECRET_SIZE;
    default:
        return 0u;
    }
}

size_t junq_signature_size(junq_sig_alg alg)
{
    switch (alg) {
    case JUNQ_SIG_ED25519:
        return JUNQ_SIGNATURE_SIZE;
    case JUNQ_SIG_ED25519_MLDSA65:
        return JUNQ_HYBRID_SIGNATURE_SIZE;
    default:
        return 0u;
    }
}

junq_status junq_kem_keypair_alg(junq_kem_alg alg, uint8_t *pk, uint8_t *sk)
{
    switch (alg) {
    case JUNQ_KEM_X25519:
        return junq_x25519_keypair(pk, sk);
    case JUNQ_KEM_X25519_MLKEM768:
        return junq_hybrid_kem_keypair(pk, sk);
    default:
        return JUNQ_ERR_UNSUPPORTED;
    }
}

junq_status junq_kem_encaps_alg(junq_kem_alg alg,
                                const uint8_t *recipient_pk,
                                uint8_t *ciphertext, uint8_t *shared)
{
    switch (alg) {
    case JUNQ_KEM_X25519:
        return junq_x25519_encaps(recipient_pk, ciphertext, shared);
    case JUNQ_KEM_X25519_MLKEM768:
        return junq_hybrid_kem_encaps(recipient_pk, ciphertext, shared);
    default:
        return JUNQ_ERR_UNSUPPORTED;
    }
}

junq_status junq_kem_decaps_alg(junq_kem_alg alg, const uint8_t *recipient_sk,
                                const uint8_t *ciphertext, uint8_t *shared)
{
    switch (alg) {
    case JUNQ_KEM_X25519:
        return junq_x25519_decaps(recipient_sk, ciphertext, shared);
    case JUNQ_KEM_X25519_MLKEM768:
        return junq_hybrid_kem_decaps(recipient_sk, ciphertext, shared);
    default:
        return JUNQ_ERR_UNSUPPORTED;
    }
}

junq_status junq_sign_alg(junq_sig_alg alg, const uint8_t *sk,
                          const uint8_t *msg, size_t msg_len, uint8_t *sig)
{
    switch (alg) {
    case JUNQ_SIG_ED25519:
        return junq_ed25519_sign(sk, msg, msg_len, sig);
    case JUNQ_SIG_ED25519_MLDSA65:
        return junq_hybrid_sign(sk, msg, msg_len, sig);
    default:
        return JUNQ_ERR_UNSUPPORTED;
    }
}

junq_status junq_verify_alg(junq_sig_alg alg, const uint8_t *pk,
                            const uint8_t *msg, size_t msg_len,
                            const uint8_t *sig)
{
    switch (alg) {
    case JUNQ_SIG_ED25519:
        return junq_ed25519_verify(pk, msg, msg_len, sig);
    case JUNQ_SIG_ED25519_MLDSA65:
        return junq_hybrid_verify(pk, msg, msg_len, sig);
    default:
        return JUNQ_ERR_UNSUPPORTED;
    }
}

junq_status junq_argon2id(const uint8_t *password, size_t password_len,
                          const uint8_t *salt, size_t salt_len,
                          uint32_t iterations, uint32_t memory_kib,
                          uint32_t lanes, uint8_t *out, size_t out_len)
{
    if ((password == NULL && password_len != 0u) || salt == NULL ||
        out == NULL || iterations == 0u || memory_kib == 0u || lanes == 0u) {
        return JUNQ_ERR_INVALID;
    }
    return junq_crypto_map(jnet_crypto_argon2id(
        password, password_len, salt, salt_len, iterations, memory_kib, lanes,
        out, out_len));
}

int junq_ct_equal(const void *a, const void *b, size_t len)
{
    const uint8_t *pa = (const uint8_t *)a;
    const uint8_t *pb = (const uint8_t *)b;
    uint8_t diff = 0u;
    size_t i;

    if (a == NULL || b == NULL) {
        return 0;
    }
    for (i = 0u; i < len; i++) {
        diff |= (uint8_t)(pa[i] ^ pb[i]);
    }
    return diff == 0u;
}

void junq_secure_zero(void *ptr, size_t len)
{
    if (ptr != NULL && len != 0u) {
        jnet_secure_zero(ptr, len);
    }
}
