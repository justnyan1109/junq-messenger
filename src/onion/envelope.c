#include "junq/envelope.h"

#include <string.h>

#define JUNQ_ENV_OFF_VERSION 0u
#define JUNQ_ENV_OFF_KEM 1u
#define JUNQ_ENV_OFF_SIG 2u
#define JUNQ_ENV_OFF_TYPE 3u
#define JUNQ_ENV_OFF_FLAGS 4u
#define JUNQ_ENV_OFF_MESSAGE_ID 6u
#define JUNQ_ENV_OFF_CREATED 22u
#define JUNQ_ENV_OFF_EXPIRES 30u
#define JUNQ_ENV_OFF_KEM_CT 38u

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

junq_status junq_identity_user_id(const junq_identity *identity,
                                  uint8_t out[JUNQ_HASH_SIZE])
{
    uint8_t input[JUNQ_HYBRID_SIGN_PUBLIC_SIZE +
                  JUNQ_HYBRID_KEM_PUBLIC_SIZE];

    if (identity == NULL || out == NULL ||
        !junq_identity_is_complete(identity)) {
        return JUNQ_ERR_INVALID;
    }
    memcpy(input, identity->sign_pk, identity->sign_pk_len);
    memcpy(input + identity->sign_pk_len, identity->kem_pk,
           identity->kem_pk_len);
    return junq_sha256(input, identity->sign_pk_len + identity->kem_pk_len,
                       out);
}

static junq_status junq_env_derive_key(
    const uint8_t *kem_ct, size_t kem_ct_len,
    const uint8_t shared[JUNQ_KEY_SIZE], uint8_t key[JUNQ_KEY_SIZE])
{
    static const uint8_t info[] = "junq-envelope-aead-v1";
    uint8_t salt[JUNQ_HASH_SIZE];
    junq_status status;

    status = junq_sha256(kem_ct, kem_ct_len, salt);
    if (status != JUNQ_OK) {
        return status;
    }
    return junq_hkdf_sha256(salt, sizeof(salt), shared, JUNQ_KEY_SIZE, info,
                           sizeof(info) - 1u, key);
}

static junq_status junq_env_sender_id(const junq_identity *identity,
                                      junq_sig_alg alg,
                                      uint8_t out[JUNQ_ENVELOPE_SENDER_ID_SIZE])
{
    static const uint8_t info[] = "junq-sender-key-id-v1";
    uint8_t input[sizeof(info) - 1u + JUNQ_HYBRID_SIGN_PUBLIC_SIZE];
    uint8_t hash[JUNQ_HASH_SIZE];
    const uint8_t *pk;
    size_t pk_len = 0u;
    junq_status status;

    if (identity == NULL || out == NULL) {
        return JUNQ_ERR_INVALID;
    }
    pk = junq_identity_sign_pk_for(identity, alg, &pk_len);
    if (pk == NULL || pk_len == 0u || pk_len > JUNQ_HYBRID_SIGN_PUBLIC_SIZE) {
        return JUNQ_ERR_UNSUPPORTED;
    }
    memcpy(input, info, sizeof(info) - 1u);
    memcpy(input + sizeof(info) - 1u, pk, pk_len);
    status = junq_sha256(input, sizeof(info) - 1u + pk_len, hash);
    if (status == JUNQ_OK) {
        memcpy(out, hash, JUNQ_ENVELOPE_SENDER_ID_SIZE);
    }
    junq_secure_zero(hash, sizeof(hash));
    return status;
}

junq_status junq_envelope_seal(
    const junq_identity *sender, const junq_identity *recipient,
    const junq_policy *policy, junq_envelope_type type, uint16_t flags,
    const uint8_t *message, size_t message_len, uint64_t created_at_ms,
    uint64_t expires_at_ms,
    const uint8_t message_id[JUNQ_MESSAGE_ID_SIZE], uint8_t *out,
    size_t cap, size_t *out_len)
{
    uint8_t plaintext[JUNQ_ENVELOPE_MAX_PAYLOAD];
    uint8_t shared[JUNQ_KEY_SIZE];
    uint8_t key[JUNQ_KEY_SIZE];
    uint8_t sender_id[JUNQ_ENVELOPE_SENDER_ID_SIZE];
    const uint8_t *recipient_pk;
    const uint8_t *sender_sk;
    const uint8_t *sender_pk;
    size_t recipient_pk_len = 0u;
    size_t sender_sk_len = 0u;
    size_t sender_pk_len = 0u;
    size_t kem_ct_len;
    size_t sig_len;
    size_t plaintext_size;
    size_t header_size;
    size_t payload_len;
    size_t total;
    size_t sealed_len;
    junq_status status;

    if (sender == NULL || recipient == NULL || policy == NULL || out == NULL ||
        out_len == NULL || !junq_identity_is_complete(sender) ||
        !junq_identity_is_complete(recipient) ||
        (message == NULL && message_len != 0u) ||
        (type != JUNQ_ENVELOPE_DATA && type != JUNQ_ENVELOPE_RECEIPT &&
         type != JUNQ_ENVELOPE_COVER && type != JUNQ_ENVELOPE_CONTROL)) {
        return JUNQ_ERR_INVALID;
    }
    if (expires_at_ms != 0u && expires_at_ms <= created_at_ms) {
        return JUNQ_ERR_INVALID;
    }
    status = junq_policy_validate(policy);
    if (status != JUNQ_OK) {
        return status;
    }
    plaintext_size = policy->plaintext_size;
    if (plaintext_size < 2u ||
        plaintext_size > JUNQ_ENVELOPE_MAX_PLAINTEXT ||
        message_len > plaintext_size - 2u) {
        return JUNQ_ERR_LIMIT;
    }

    recipient_pk = junq_identity_kem_pk_for(recipient, policy->e2e_kem,
                                            &recipient_pk_len);
    sender_sk = junq_identity_sign_sk_for(sender, policy->e2e_sig,
                                          &sender_sk_len);
    sender_pk = junq_identity_sign_pk_for(sender, policy->e2e_sig,
                                          &sender_pk_len);
    kem_ct_len = junq_kem_ciphertext_size(policy->e2e_kem);
    sig_len = junq_signature_size(policy->e2e_sig);
    if (recipient_pk == NULL || sender_sk == NULL || sender_pk == NULL ||
        kem_ct_len == 0u || sig_len == 0u) {
        return JUNQ_ERR_UNSUPPORTED;
    }
    status = junq_env_sender_id(sender, policy->e2e_sig, sender_id);
    if (status != JUNQ_OK) {
        return status;
    }
    header_size = JUNQ_ENVELOPE_COMMON_SIZE + kem_ct_len;
    payload_len = JUNQ_ENVELOPE_SENDER_ID_SIZE + plaintext_size +
                  JUNQ_TAG_SIZE;
    total = header_size + payload_len + sig_len;
    if (total > JUNQ_ENVELOPE_MAX_SIZE) {
        return JUNQ_ERR_LIMIT;
    }
    if (cap < total) {
        *out_len = total;
        return JUNQ_ERR_LIMIT;
    }

    memset(plaintext, 0, JUNQ_ENVELOPE_SENDER_ID_SIZE + plaintext_size);
    memcpy(plaintext, sender_id, JUNQ_ENVELOPE_SENDER_ID_SIZE);
    junq_env_wr16(plaintext + JUNQ_ENVELOPE_SENDER_ID_SIZE,
                  (uint16_t)message_len);
    if (message_len != 0u) {
        memcpy(plaintext + JUNQ_ENVELOPE_SENDER_ID_SIZE + 2u, message,
               message_len);
    }
    status = junq_random(
        plaintext + JUNQ_ENVELOPE_SENDER_ID_SIZE + 2u + message_len,
        plaintext_size - 2u - message_len);
    if (status != JUNQ_OK) {
        return status;
    }

    memset(out, 0, total);
    out[JUNQ_ENV_OFF_VERSION] = JUNQ_ENVELOPE_VERSION;
    out[JUNQ_ENV_OFF_KEM] = (uint8_t)policy->e2e_kem;
    out[JUNQ_ENV_OFF_SIG] = (uint8_t)policy->e2e_sig;
    out[JUNQ_ENV_OFF_TYPE] = (uint8_t)type;
    junq_env_wr16(out + JUNQ_ENV_OFF_FLAGS, flags);
    if (message_id != NULL) {
        memcpy(out + JUNQ_ENV_OFF_MESSAGE_ID, message_id,
               JUNQ_MESSAGE_ID_SIZE);
    } else {
        status = junq_random(out + JUNQ_ENV_OFF_MESSAGE_ID,
                             JUNQ_MESSAGE_ID_SIZE);
        if (status != JUNQ_OK) {
            return status;
        }
    }
    junq_env_wr64(out + JUNQ_ENV_OFF_CREATED, created_at_ms);
    junq_env_wr64(out + JUNQ_ENV_OFF_EXPIRES, expires_at_ms);
    status = junq_kem_encaps_alg(policy->e2e_kem, recipient_pk,
                                 out + JUNQ_ENV_OFF_KEM_CT, shared);
    if (status != JUNQ_OK) {
        return status;
    }
    status = junq_env_derive_key(out + JUNQ_ENV_OFF_KEM_CT, kem_ct_len,
                                 shared, key);
    if (status != JUNQ_OK) {
        junq_secure_zero(shared, sizeof(shared));
        return status;
    }
    {
        uint8_t *nonce = out + JUNQ_ENV_OFF_KEM_CT + kem_ct_len;
        uint8_t *payload_len_ptr = nonce + JUNQ_NONCE_SIZE;
        uint16_t wire_payload_len = (uint16_t)payload_len;

        status = junq_random(nonce, JUNQ_NONCE_SIZE);
        if (status != JUNQ_OK) {
            junq_secure_zero(shared, sizeof(shared));
            junq_secure_zero(key, sizeof(key));
            return status;
        }
        junq_env_wr16(payload_len_ptr, wire_payload_len);
        sealed_len = payload_len;
        status = junq_aead_seal(key, nonce, out, (size_t)header_size,
                                plaintext,
                                JUNQ_ENVELOPE_SENDER_ID_SIZE + plaintext_size,
                                out + header_size, &sealed_len);
        if (status != JUNQ_OK || sealed_len != payload_len) {
            junq_secure_zero(shared, sizeof(shared));
            junq_secure_zero(key, sizeof(key));
            junq_secure_zero(plaintext, sizeof(plaintext));
            return (status != JUNQ_OK) ? status : JUNQ_ERR_STATE;
        }
    }
    status = junq_sign_alg(policy->e2e_sig, sender_sk, out,
                           header_size + payload_len,
                           out + header_size + payload_len);
    *out_len = total;
    junq_secure_zero(shared, sizeof(shared));
    junq_secure_zero(key, sizeof(key));
    junq_secure_zero(plaintext, sizeof(plaintext));
    return status;
}

static junq_status junq_env_open_common(
    const junq_identity *recipient, const junq_identity *expected_sender,
    const junq_identity *contacts, size_t contact_count,
    const uint8_t *envelope, size_t envelope_len, uint64_t now_ms,
    uint8_t *out_message, size_t cap, size_t *out_len,
    junq_envelope_info *out_info, size_t *out_sender_index)
{
    uint8_t plaintext[JUNQ_ENVELOPE_MAX_PAYLOAD];
    uint8_t shared[JUNQ_KEY_SIZE];
    uint8_t key[JUNQ_KEY_SIZE];
    uint8_t sender_id[JUNQ_ENVELOPE_SENDER_ID_SIZE];
    uint8_t expected_id[JUNQ_ENVELOPE_SENDER_ID_SIZE];
    const uint8_t *recipient_sk;
    const uint8_t *sign_pk = NULL;
    size_t recipient_sk_len = 0u;
    size_t sign_pk_len = 0u;
    size_t kem_ct_len;
    size_t sig_len;
    size_t header_size;
    size_t plaintext_len;
    uint16_t payload_len;
    uint16_t real_len;
    junq_kem_alg kem_alg;
    junq_sig_alg sig_alg;
    junq_envelope_type type;
    junq_status status;
    size_t i;

    if (recipient == NULL || envelope == NULL || out_len == NULL ||
        !junq_identity_is_complete(recipient) ||
        (out_message == NULL && cap != 0u) ||
        (contacts == NULL && contact_count != 0u) ||
        envelope_len < JUNQ_ENVELOPE_COMMON_SIZE) {
        return JUNQ_ERR_INVALID;
    }
    if (expected_sender != NULL &&
        !junq_identity_is_complete(expected_sender)) {
        return JUNQ_ERR_INVALID;
    }
    if (envelope[JUNQ_ENV_OFF_VERSION] != JUNQ_ENVELOPE_VERSION) {
        return JUNQ_ERR_INVALID;
    }
    kem_alg = (junq_kem_alg)envelope[JUNQ_ENV_OFF_KEM];
    sig_alg = (junq_sig_alg)envelope[JUNQ_ENV_OFF_SIG];
    kem_ct_len = junq_kem_ciphertext_size(kem_alg);
    sig_len = junq_signature_size(sig_alg);
    if (kem_ct_len == 0u || sig_len == 0u) {
        return JUNQ_ERR_UNSUPPORTED;
    }
    type = (junq_envelope_type)envelope[JUNQ_ENV_OFF_TYPE];
    if (type != JUNQ_ENVELOPE_DATA && type != JUNQ_ENVELOPE_RECEIPT &&
        type != JUNQ_ENVELOPE_COVER && type != JUNQ_ENVELOPE_CONTROL) {
        return JUNQ_ERR_INVALID;
    }
    header_size = JUNQ_ENVELOPE_COMMON_SIZE + kem_ct_len;
    if (envelope_len < header_size + JUNQ_TAG_SIZE +
                           JUNQ_ENVELOPE_SENDER_ID_SIZE + 2u + sig_len) {
        return JUNQ_ERR_INVALID;
    }
    payload_len = junq_env_rd16(envelope + header_size - 2u);
    if (payload_len < JUNQ_TAG_SIZE + JUNQ_ENVELOPE_SENDER_ID_SIZE + 2u ||
        (size_t)payload_len - JUNQ_TAG_SIZE > sizeof(plaintext) ||
        header_size + (size_t)payload_len + sig_len != envelope_len) {
        return JUNQ_ERR_INVALID;
    }

    if (junq_env_rd64(envelope + JUNQ_ENV_OFF_EXPIRES) != 0u &&
        now_ms >= junq_env_rd64(envelope + JUNQ_ENV_OFF_EXPIRES)) {
        return JUNQ_ERR_TTL;
    }

    recipient_sk = junq_identity_kem_sk_for(recipient, kem_alg,
                                            &recipient_sk_len);
    if (recipient_sk == NULL ||
        recipient_sk_len != junq_kem_secret_size(kem_alg)) {
        return JUNQ_ERR_UNSUPPORTED;
    }
    status = junq_kem_decaps_alg(kem_alg, recipient_sk,
                                 envelope + JUNQ_ENV_OFF_KEM_CT, shared);
    if (status != JUNQ_OK) {
        return status;
    }
    status = junq_env_derive_key(envelope + JUNQ_ENV_OFF_KEM_CT, kem_ct_len,
                                 shared, key);
    junq_secure_zero(shared, sizeof(shared));
    if (status != JUNQ_OK) {
        return status;
    }
    plaintext_len = sizeof(plaintext);
    status = junq_aead_open(
        key, envelope + JUNQ_ENV_OFF_KEM_CT + kem_ct_len, envelope,
        header_size, envelope + header_size, payload_len, plaintext,
        &plaintext_len);
    junq_secure_zero(key, sizeof(key));
    if (status != JUNQ_OK ||
        plaintext_len < JUNQ_ENVELOPE_SENDER_ID_SIZE + 2u) {
        junq_secure_zero(plaintext, sizeof(plaintext));
        return (status != JUNQ_OK) ? status : JUNQ_ERR_INVALID;
    }
    memcpy(sender_id, plaintext, JUNQ_ENVELOPE_SENDER_ID_SIZE);

    if (expected_sender != NULL) {
        status = junq_env_sender_id(expected_sender, sig_alg, expected_id);
        if (status != JUNQ_OK) {
            junq_secure_zero(plaintext, sizeof(plaintext));
            return status;
        }
        if (memcmp(expected_id, sender_id,
                   JUNQ_ENVELOPE_SENDER_ID_SIZE) != 0) {
            junq_secure_zero(plaintext, sizeof(plaintext));
            return JUNQ_ERR_CRYPTO;
        }
        sign_pk = junq_identity_sign_pk_for(expected_sender, sig_alg,
                                            &sign_pk_len);
        if (sign_pk == NULL ||
            sign_pk_len != junq_sig_public_size(sig_alg)) {
            junq_secure_zero(plaintext, sizeof(plaintext));
            return JUNQ_ERR_UNSUPPORTED;
        }
    } else {
        for (i = 0u; i < contact_count; i++) {
            if (!junq_identity_is_complete(&contacts[i])) {
                junq_secure_zero(plaintext, sizeof(plaintext));
                return JUNQ_ERR_INVALID;
            }
            status = junq_env_sender_id(&contacts[i], sig_alg, expected_id);
            if (status != JUNQ_OK) {
                junq_secure_zero(plaintext, sizeof(plaintext));
                return status;
            }
            if (memcmp(expected_id, sender_id,
                       JUNQ_ENVELOPE_SENDER_ID_SIZE) != 0) {
                continue;
            }
            sign_pk = junq_identity_sign_pk_for(&contacts[i], sig_alg,
                                                &sign_pk_len);
            if (sign_pk == NULL ||
                sign_pk_len != junq_sig_public_size(sig_alg)) {
                junq_secure_zero(plaintext, sizeof(plaintext));
                return JUNQ_ERR_UNSUPPORTED;
            }
            if (out_sender_index != NULL) {
                *out_sender_index = i;
            }
            break;
        }
        if (sign_pk == NULL) {
            junq_secure_zero(plaintext, sizeof(plaintext));
            return JUNQ_ERR_NOT_FOUND;
        }
    }
    status = junq_verify_alg(sig_alg, sign_pk, envelope,
                             header_size + payload_len,
                             envelope + header_size + payload_len);
    if (status != JUNQ_OK) {
        junq_secure_zero(plaintext, sizeof(plaintext));
        return status;
    }

    real_len = junq_env_rd16(plaintext + JUNQ_ENVELOPE_SENDER_ID_SIZE);
    if ((size_t)real_len >
        plaintext_len - JUNQ_ENVELOPE_SENDER_ID_SIZE - 2u) {
        junq_secure_zero(plaintext, sizeof(plaintext));
        return JUNQ_ERR_INVALID;
    }
    if ((size_t)real_len > cap) {
        *out_len = (size_t)real_len;
        junq_secure_zero(plaintext, sizeof(plaintext));
        return JUNQ_ERR_LIMIT;
    }
    if (real_len != 0u) {
        memcpy(out_message,
               plaintext + JUNQ_ENVELOPE_SENDER_ID_SIZE + 2u, real_len);
    }
    *out_len = (size_t)real_len;
    if (out_info != NULL) {
        memset(out_info, 0, sizeof(*out_info));
        out_info->type = type;
        out_info->kem_alg = kem_alg;
        out_info->sig_alg = sig_alg;
        out_info->flags = junq_env_rd16(envelope + JUNQ_ENV_OFF_FLAGS);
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

junq_status junq_envelope_open(
    const junq_identity *recipient, const junq_identity *sender,
    const uint8_t *envelope, size_t envelope_len, uint64_t now_ms,
    uint8_t *out_message, size_t cap, size_t *out_len,
    junq_envelope_info *out_info)
{
    return junq_env_open_common(recipient, sender, NULL, 0u, envelope,
                                envelope_len, now_ms, out_message, cap,
                                out_len, out_info, NULL);
}

junq_status junq_envelope_open_any(
    const junq_identity *recipient, const junq_identity *contacts,
    size_t contact_count, const uint8_t *envelope, size_t envelope_len,
    uint64_t now_ms, uint8_t *out_message, size_t cap, size_t *out_len,
    junq_envelope_info *out_info, size_t *out_sender_index)
{
    if (contact_count > JUNQ_ENVELOPE_TRIAL_MAX) {
        return JUNQ_ERR_LIMIT;
    }
    return junq_env_open_common(recipient, NULL, contacts, contact_count,
                                envelope, envelope_len, now_ms, out_message,
                                cap, out_len, out_info, out_sender_index);
}
