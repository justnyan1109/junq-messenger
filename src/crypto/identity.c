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
    status = junq_ed25519_keypair(identity->sign_pk, identity->sign_sk);
    if (status != JUNQ_OK) {
        junq_identity_clear(identity);
        return status;
    }
    identity->sign_pk_len = JUNQ_KEY_SIZE;
    identity->sign_sk_len = JUNQ_KEY_SIZE;

    status = junq_x25519_keypair(identity->kem_pk, identity->kem_sk);
    if (status != JUNQ_OK) {
        junq_identity_clear(identity);
        return status;
    }
    identity->kem_pk_len = JUNQ_KEY_SIZE;
    identity->kem_sk_len = JUNQ_KEY_SIZE;
    return JUNQ_OK;
}

void junq_identity_clear(junq_identity *identity)
{
    if (identity != NULL) {
        junq_secure_zero(identity, sizeof(*identity));
    }
}

int junq_identity_is_complete(const junq_identity *identity)
{
    if (identity == NULL) {
        return 0;
    }
    return identity->sign_pk_len == JUNQ_KEY_SIZE &&
           identity->sign_sk_len == JUNQ_KEY_SIZE &&
           identity->kem_pk_len == JUNQ_KEY_SIZE &&
           identity->kem_sk_len == JUNQ_KEY_SIZE;
}

junq_status junq_identity_sign(const junq_identity *identity,
                               const uint8_t *msg, size_t msg_len,
                               uint8_t sig[JUNQ_SIGNATURE_SIZE])
{
    if (!junq_identity_is_complete(identity)) {
        return JUNQ_ERR_STATE;
    }
    return junq_ed25519_sign(identity->sign_sk, msg, msg_len, sig);
}

junq_status junq_identity_verify(const uint8_t sign_pk[JUNQ_KEY_SIZE],
                                 const uint8_t *msg, size_t msg_len,
                                 const uint8_t sig[JUNQ_SIGNATURE_SIZE])
{
    return junq_ed25519_verify(sign_pk, msg, msg_len, sig);
}
