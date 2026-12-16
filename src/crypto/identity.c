#include "junq/identity.h"

#include <string.h>

junq_status junq_identity_generate(junq_identity *identity)
{
    junq_status status;

    if (identity == NULL) {
        return JUNQ_ERR_INVALID;
    }
    memset(identity, 0, sizeof(*identity));
    status = junq_crypto_init();
    if (status != JUNQ_OK) {
        return status;
    }
    status = junq_hybrid_sign_keypair(identity->sign_pk, identity->sign_sk);
    if (status != JUNQ_OK) {
        junq_identity_clear(identity);
        return status;
    }
    identity->sign_pk_len = JUNQ_HYBRID_SIGN_PUBLIC_SIZE;
    identity->sign_sk_len = JUNQ_HYBRID_SIGN_SECRET_SIZE;

    status = junq_hybrid_kem_keypair(identity->kem_pk, identity->kem_sk);
    if (status != JUNQ_OK) {
        junq_identity_clear(identity);
        return status;
    }
    identity->kem_pk_len = JUNQ_HYBRID_KEM_PUBLIC_SIZE;
    identity->kem_sk_len = JUNQ_HYBRID_KEM_SECRET_SIZE;
    return JUNQ_OK;
}

void junq_identity_clear(junq_identity *identity)
{
    if (identity != NULL) {
        junq_secure_zero(identity, sizeof(*identity));
    }
}

int junq_identity_has_public(const junq_identity *identity)
{
    return identity != NULL &&
           identity->sign_pk_len == JUNQ_HYBRID_SIGN_PUBLIC_SIZE &&
           identity->kem_pk_len == JUNQ_HYBRID_KEM_PUBLIC_SIZE;
}

int junq_identity_is_complete(const junq_identity *identity)
{
    return junq_identity_has_public(identity) &&
           identity->sign_sk_len == JUNQ_HYBRID_SIGN_SECRET_SIZE &&
           identity->kem_sk_len == JUNQ_HYBRID_KEM_SECRET_SIZE;
}

junq_status junq_identity_sign(const junq_identity *identity,
                               const uint8_t *msg, size_t msg_len,
                               uint8_t sig[JUNQ_HYBRID_SIGNATURE_SIZE])
{
    if (!junq_identity_is_complete(identity)) {
        return JUNQ_ERR_STATE;
    }
    return junq_hybrid_sign(identity->sign_sk, msg, msg_len, sig);
}

junq_status junq_identity_verify(
    const uint8_t sign_pk[JUNQ_HYBRID_SIGN_PUBLIC_SIZE], const uint8_t *msg,
    size_t msg_len, const uint8_t sig[JUNQ_HYBRID_SIGNATURE_SIZE])
{
    return junq_hybrid_verify(sign_pk, msg, msg_len, sig);
}

const uint8_t *junq_identity_kem_pk_for(const junq_identity *identity,
                                        junq_kem_alg alg, size_t *out_len)
{
    if (identity == NULL || out_len == NULL ||
        !junq_identity_has_public(identity)) {
        return NULL;
    }
    switch (alg) {
    case JUNQ_KEM_X25519:
        *out_len = JUNQ_KEY_SIZE;
        return identity->kem_pk;
    case JUNQ_KEM_X25519_MLKEM768:
        *out_len = identity->kem_pk_len;
        return identity->kem_pk;
    default:
        return NULL;
    }
}

const uint8_t *junq_identity_kem_sk_for(const junq_identity *identity,
                                        junq_kem_alg alg, size_t *out_len)
{
    if (identity == NULL || out_len == NULL || !junq_identity_is_complete(identity)) {
        return NULL;
    }
    switch (alg) {
    case JUNQ_KEM_X25519:
        *out_len = JUNQ_KEY_SIZE;
        return identity->kem_sk;
    case JUNQ_KEM_X25519_MLKEM768:
        *out_len = identity->kem_sk_len;
        return identity->kem_sk;
    default:
        return NULL;
    }
}

const uint8_t *junq_identity_sign_pk_for(const junq_identity *identity,
                                         junq_sig_alg alg, size_t *out_len)
{
    if (identity == NULL || out_len == NULL ||
        !junq_identity_has_public(identity)) {
        return NULL;
    }
    switch (alg) {
    case JUNQ_SIG_ED25519:
        *out_len = JUNQ_KEY_SIZE;
        return identity->sign_pk;
    case JUNQ_SIG_ED25519_MLDSA65:
        *out_len = identity->sign_pk_len;
        return identity->sign_pk;
    default:
        return NULL;
    }
}

const uint8_t *junq_identity_sign_sk_for(const junq_identity *identity,
                                         junq_sig_alg alg, size_t *out_len)
{
    if (identity == NULL || out_len == NULL || !junq_identity_is_complete(identity)) {
        return NULL;
    }
    switch (alg) {
    case JUNQ_SIG_ED25519:
        *out_len = JUNQ_KEY_SIZE;
        return identity->sign_sk;
    case JUNQ_SIG_ED25519_MLDSA65:
        *out_len = identity->sign_sk_len;
        return identity->sign_sk;
    default:
        return NULL;
    }
}
