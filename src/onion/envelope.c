#include "junq/envelope.h"

#include <string.h>

#define JUNQ_ENV_OFF_VERSION 0u
#define JUNQ_ENV_OFF_TYPE 1u
#define JUNQ_ENV_OFF_FLAGS 2u
#define JUNQ_ENV_OFF_SENDER 4u
#define JUNQ_ENV_OFF_RECIPIENT 36u
#define JUNQ_ENV_OFF_MESSAGE_ID 68u
#define JUNQ_ENV_OFF_CREATED 84u
#define JUNQ_ENV_OFF_EXPIRES 92u
#define JUNQ_ENV_OFF_KEM_CT 100u
#define JUNQ_ENV_OFF_NONCE 1220u
#define JUNQ_ENV_OFF_PAYLOAD_LEN 1232u
#define JUNQ_ENV_OFF_PAYLOAD JUNQ_ENVELOPE_HEADER_SIZE
#define JUNQ_ENV_OFF_SIGNATURE \
    (JUNQ_ENVELOPE_HEADER_SIZE + JUNQ_ENVELOPE_PAYLOAD_SIZE)
#define JUNQ_ENV_SIGNED_SIZE JUNQ_ENV_OFF_SIGNATURE
#define JUNQ_ENV_MAX_REAL_MESSAGE (JUNQ_ENVELOPE_PLAINTEXT_SIZE - 2u)

static void junq_env_wr16(uint8_t *out, uint16_t value)
{
    out[0] = (uint8_t)(value >> 8);
    out[1] = (uint8_t)value;
}

static void junq_env_wr64(uint8_t *out, uint64_t value)
{
    out[0] = (uint8_t)(value >> 56);
    out[1] = (uint8_t)(value >> 48);
    out[2] = (uint8_t)(value >> 40);
    out[3] = (uint8_t)(value >> 32);
    out[4] = (uint8_t)(value >> 24);
    out[5] = (uint8_t)(value >> 16);
    out[6] = (uint8_t)(value >> 8);
    out[7] = (uint8_t)value;
}

static uint16_t junq_env_rd16(const uint8_t *in)
{
    return (uint16_t)(((uint16_t)in[0] << 8) | (uint16_t)in[1]);
}

static uint64_t junq_env_rd64(const uint8_t *in)
{
    return ((uint64_t)in[0] << 56) | ((uint64_t)in[1] << 48) |
           ((uint64_t)in[2] << 40) | ((uint64_t)in[3] << 32) |
           ((uint64_t)in[4] << 24) | ((uint64_t)in[5] << 16) |
           ((uint64_t)in[6] << 8) | (uint64_t)in[7];
}

junq_status junq_envelope_user_id(const uint8_t *key, size_t key_len,
                                  uint8_t out[JUNQ_HASH_SIZE])
{
    if (key == NULL || out == NULL) {
        return JUNQ_ERR_INVALID;
    }
    return junq_sha256(key, key_len, out);
}

static junq_status junq_env_derive_key(
    const uint8_t kem_ct[JUNQ_ENVELOPE_KEM_CT_SIZE],
    const uint8_t shared[JUNQ_KEY_SIZE],
    uint8_t key[JUNQ_KEY_SIZE])
{
    static const uint8_t info[] = "junq-envelope-aead-v1";
    uint8_t salt[JUNQ_HASH_SIZE];
    junq_status status;

    status = junq_sha256(kem_ct, JUNQ_ENVELOPE_KEM_CT_SIZE, salt);
    if (status != JUNQ_OK) {
        return status;
    }
    return junq_hkdf_sha256(salt, sizeof(salt), shared, JUNQ_KEY_SIZE, info,
                           sizeof(info) - 1u, key);
}

junq_status junq_envelope_seal(
    const junq_identity *sender,
    const uint8_t recipient_kem_pk[JUNQ_HYBRID_KEM_PUBLIC_SIZE],
    junq_envelope_type type, uint16_t flags, const uint8_t *message,
    size_t message_len, uint64_t created_at_ms, uint64_t expires_at_ms,
    const uint8_t message_id[JUNQ_MESSAGE_ID_SIZE],
    uint8_t out[JUNQ_ENVELOPE_SIZE])
{
    uint8_t plaintext[JUNQ_ENVELOPE_PLAINTEXT_SIZE];
    uint8_t shared[JUNQ_KEY_SIZE];
    uint8_t key[JUNQ_KEY_SIZE];
    uint8_t kem_ct[JUNQ_ENVELOPE_KEM_CT_SIZE];
    size_t cipher_len = JUNQ_ENVELOPE_PAYLOAD_SIZE;
    junq_status status;

    if (sender == NULL || !junq_identity_is_complete(sender) ||
        recipient_kem_pk == NULL || out == NULL ||
        (message == NULL && message_len != 0u) ||
        message_len > JUNQ_ENV_MAX_REAL_MESSAGE ||
        (type != JUNQ_ENVELOPE_DATA && type != JUNQ_ENVELOPE_RECEIPT &&
         type != JUNQ_ENVELOPE_COVER && type != JUNQ_ENVELOPE_CONTROL)) {
        return JUNQ_ERR_INVALID;
    }
    if (expires_at_ms != 0u && expires_at_ms <= created_at_ms) {
        return JUNQ_ERR_INVALID;
    }

    memset(plaintext, 0, sizeof(plaintext));
    junq_env_wr16(plaintext, (uint16_t)message_len);
    if (message_len != 0u) {
        memcpy(plaintext + 2u, message, message_len);
    }
    status = junq_random(plaintext + 2u + message_len,
                         sizeof(plaintext) - 2u - message_len);
    if (status != JUNQ_OK) {
        return status;
    }

    status = junq_hybrid_kem_encaps(recipient_kem_pk, kem_ct, shared);
    if (status != JUNQ_OK) {
        return status;
    }
    status = junq_env_derive_key(kem_ct, shared, key);
    if (status != JUNQ_OK) {
        junq_secure_zero(shared, sizeof(shared));
        return status;
    }

    memset(out, 0, JUNQ_ENVELOPE_SIZE);
    out[JUNQ_ENV_OFF_VERSION] = JUNQ_ENVELOPE_VERSION;
    out[JUNQ_ENV_OFF_TYPE] = (uint8_t)type;
    junq_env_wr16(out + JUNQ_ENV_OFF_FLAGS, flags);
    status = junq_envelope_user_id(sender->sign_pk, sender->sign_pk_len,
                                   out + JUNQ_ENV_OFF_SENDER);
    if (status == JUNQ_OK) {
        status = junq_envelope_user_id(recipient_kem_pk,
                                       JUNQ_HYBRID_KEM_PUBLIC_SIZE,
                                       out + JUNQ_ENV_OFF_RECIPIENT);
    }
    if (status != JUNQ_OK) {
        junq_secure_zero(shared, sizeof(shared));
        junq_secure_zero(key, sizeof(key));
        return status;
    }
    if (message_id != NULL) {
        memcpy(out + JUNQ_ENV_OFF_MESSAGE_ID, message_id,
               JUNQ_MESSAGE_ID_SIZE);
    } else {
        status = junq_random(out + JUNQ_ENV_OFF_MESSAGE_ID,
                             JUNQ_MESSAGE_ID_SIZE);
        if (status != JUNQ_OK) {
            junq_secure_zero(shared, sizeof(shared));
            junq_secure_zero(key, sizeof(key));
            return status;
        }
    }
    junq_env_wr64(out + JUNQ_ENV_OFF_CREATED, created_at_ms);
    junq_env_wr64(out + JUNQ_ENV_OFF_EXPIRES, expires_at_ms);
    memcpy(out + JUNQ_ENV_OFF_KEM_CT, kem_ct, sizeof(kem_ct));
    status = junq_random(out + JUNQ_ENV_OFF_NONCE, JUNQ_NONCE_SIZE);
    if (status != JUNQ_OK) {
        junq_secure_zero(shared, sizeof(shared));
        junq_secure_zero(key, sizeof(key));
        return status;
    }
    junq_env_wr16(out + JUNQ_ENV_OFF_PAYLOAD_LEN, JUNQ_ENVELOPE_PAYLOAD_SIZE);

    status = junq_aead_seal(key, out + JUNQ_ENV_OFF_NONCE, out,
                            JUNQ_ENVELOPE_HEADER_SIZE, plaintext,
                            sizeof(plaintext),
                            out + JUNQ_ENV_OFF_PAYLOAD, &cipher_len);
    if (status != JUNQ_OK || cipher_len != JUNQ_ENVELOPE_PAYLOAD_SIZE) {
        junq_secure_zero(shared, sizeof(shared));
        junq_secure_zero(key, sizeof(key));
        junq_secure_zero(plaintext, sizeof(plaintext));
        return (status != JUNQ_OK) ? status : JUNQ_ERR_STATE;
    }

    status = junq_identity_sign(sender, out, JUNQ_ENV_SIGNED_SIZE,
                                out + JUNQ_ENV_OFF_SIGNATURE);
    junq_secure_zero(shared, sizeof(shared));
    junq_secure_zero(key, sizeof(key));
    junq_secure_zero(plaintext, sizeof(plaintext));
    return status;
}

junq_status junq_envelope_open(
    const junq_identity *recipient,
    const uint8_t sender_sign_pk[JUNQ_HYBRID_SIGN_PUBLIC_SIZE],
    const uint8_t envelope[JUNQ_ENVELOPE_SIZE], uint64_t now_ms,
    uint8_t *out_message, size_t cap, size_t *out_len,
    junq_envelope_info *out_info)
{
    uint8_t plaintext[JUNQ_ENVELOPE_PLAINTEXT_SIZE];
    uint8_t shared[JUNQ_KEY_SIZE];
    uint8_t key[JUNQ_KEY_SIZE];
    uint8_t expected_id[JUNQ_HASH_SIZE];
    uint8_t sender_hash[JUNQ_HASH_SIZE];
    uint16_t payload_len;
    uint16_t real_len;
    size_t opened_len = sizeof(plaintext);
    junq_envelope_type type;
    junq_status status;

    if (recipient == NULL || !junq_identity_is_complete(recipient) ||
        sender_sign_pk == NULL || envelope == NULL || out_len == NULL ||
        (out_message == NULL && cap != 0u)) {
        return JUNQ_ERR_INVALID;
    }

    if (envelope[JUNQ_ENV_OFF_VERSION] != JUNQ_ENVELOPE_VERSION) {
        return JUNQ_ERR_INVALID;
    }
    type = (junq_envelope_type)envelope[JUNQ_ENV_OFF_TYPE];
    if (type != JUNQ_ENVELOPE_DATA && type != JUNQ_ENVELOPE_RECEIPT &&
        type != JUNQ_ENVELOPE_COVER && type != JUNQ_ENVELOPE_CONTROL) {
        return JUNQ_ERR_INVALID;
    }
    payload_len = junq_env_rd16(envelope + JUNQ_ENV_OFF_PAYLOAD_LEN);
    if (payload_len != JUNQ_ENVELOPE_PAYLOAD_SIZE) {
        return JUNQ_ERR_INVALID;
    }

    status = junq_envelope_user_id(recipient->kem_pk, recipient->kem_pk_len,
                                   expected_id);
    if (status != JUNQ_OK) {
        return status;
    }
    if (!junq_ct_equal(expected_id, envelope + JUNQ_ENV_OFF_RECIPIENT,
                       JUNQ_HASH_SIZE)) {
        return JUNQ_ERR_INVALID;
    }
    status = junq_envelope_user_id(sender_sign_pk,
                                   JUNQ_HYBRID_SIGN_PUBLIC_SIZE, sender_hash);
    if (status != JUNQ_OK) {
        return status;
    }
    if (!junq_ct_equal(sender_hash, envelope + JUNQ_ENV_OFF_SENDER,
                       JUNQ_HASH_SIZE)) {
        return JUNQ_ERR_CRYPTO;
    }

    if (junq_env_rd64(envelope + JUNQ_ENV_OFF_EXPIRES) != 0u &&
        now_ms >= junq_env_rd64(envelope + JUNQ_ENV_OFF_EXPIRES)) {
        return JUNQ_ERR_TTL;
    }

    status = junq_identity_verify(sender_sign_pk, envelope,
                                  JUNQ_ENV_SIGNED_SIZE,
                                  envelope + JUNQ_ENV_OFF_SIGNATURE);
    if (status != JUNQ_OK) {
        return status;
    }

    status = junq_hybrid_kem_decaps(recipient->kem_sk,
                                    envelope + JUNQ_ENV_OFF_KEM_CT, shared);
    if (status != JUNQ_OK) {
        return status;
    }
    status = junq_env_derive_key(envelope + JUNQ_ENV_OFF_KEM_CT, shared, key);
    junq_secure_zero(shared, sizeof(shared));
    if (status != JUNQ_OK) {
        return status;
    }

    status = junq_aead_open(key, envelope + JUNQ_ENV_OFF_NONCE, envelope,
                            JUNQ_ENVELOPE_HEADER_SIZE,
                            envelope + JUNQ_ENV_OFF_PAYLOAD, payload_len,
                            plaintext, &opened_len);
    junq_secure_zero(key, sizeof(key));
    if (status != JUNQ_OK || opened_len != sizeof(plaintext)) {
        junq_secure_zero(plaintext, sizeof(plaintext));
        return (status != JUNQ_OK) ? status : JUNQ_ERR_INVALID;
    }

    real_len = junq_env_rd16(plaintext);
    if (real_len > JUNQ_ENV_MAX_REAL_MESSAGE) {
        junq_secure_zero(plaintext, sizeof(plaintext));
        return JUNQ_ERR_INVALID;
    }
    if ((size_t)real_len > cap) {
        *out_len = (size_t)real_len;
        junq_secure_zero(plaintext, sizeof(plaintext));
        return JUNQ_ERR_LIMIT;
    }
    if (real_len != 0u) {
        memcpy(out_message, plaintext + 2u, real_len);
    }
    *out_len = (size_t)real_len;

    if (out_info != NULL) {
        memset(out_info, 0, sizeof(*out_info));
        out_info->type = type;
        out_info->flags = junq_env_rd16(envelope + JUNQ_ENV_OFF_FLAGS);
        memcpy(out_info->sender_user, envelope + JUNQ_ENV_OFF_SENDER,
               JUNQ_HASH_SIZE);
        memcpy(out_info->recipient_user, envelope + JUNQ_ENV_OFF_RECIPIENT,
               JUNQ_HASH_SIZE);
        memcpy(out_info->message_id, envelope + JUNQ_ENV_OFF_MESSAGE_ID,
               JUNQ_MESSAGE_ID_SIZE);
        out_info->created_at_ms = junq_env_rd64(envelope +
                                                JUNQ_ENV_OFF_CREATED);
        out_info->expires_at_ms = junq_env_rd64(envelope +
                                                JUNQ_ENV_OFF_EXPIRES);
    }
    junq_secure_zero(plaintext, sizeof(plaintext));
    return JUNQ_OK;
}
