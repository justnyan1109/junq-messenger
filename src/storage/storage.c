#include "junq/storage.h"

#include <stdlib.h>
#include <string.h>

#define JUNQ_STORAGE_AAD_SIZE JUNQ_STORAGE_RECORD_OFF_POW_NONCE
#define JUNQ_STORAGE_PLAINTEXT_BUF_SIZE \
    (JUNQ_STORAGE_RECORD_MAX_SIZE - JUNQ_STORAGE_RECORD_HEADER_SIZE - \
     JUNQ_HYBRID_KEM_CIPHERTEXT_SIZE)
#define JUNQ_STORAGE_EXPORT_HEADER 12u
#define JUNQ_STORAGE_EXPORT_GEN_HEADER 60u
#define JUNQ_STORAGE_EXPORT_FORMAT_VERSION 1u

typedef struct junq_storage_slot {
    int used;
    junq_storage_record_info info;
    uint64_t priority;
    uint8_t hash[JUNQ_HASH_SIZE];
    uint8_t *record;
} junq_storage_slot;

typedef struct junq_storage_column {
    junq_storage_slot *slots;
    size_t used;
} junq_storage_column;

typedef struct junq_storage_generation {
    int used;
    junq_storage_params params;
    junq_storage_column *columns;
} junq_storage_generation;

struct junq_storage {
    junq_storage_generation generations[JUNQ_STORAGE_MAX_GENERATIONS];
    size_t latest;
    junq_storage_stats stats;
};

static void junq_storage_wr16(uint8_t *out, uint16_t value)
{
    out[0] = (uint8_t)(value >> 8);
    out[1] = (uint8_t)value;
}

static uint16_t junq_storage_rd16(const uint8_t *in)
{
    return (uint16_t)(((uint16_t)in[0] << 8) | (uint16_t)in[1]);
}

static void junq_storage_wr32(uint8_t *out, uint32_t value)
{
    out[0] = (uint8_t)(value >> 24);
    out[1] = (uint8_t)(value >> 16);
    out[2] = (uint8_t)(value >> 8);
    out[3] = (uint8_t)value;
}

static uint32_t junq_storage_rd32(const uint8_t *in)
{
    return ((uint32_t)in[0] << 24) | ((uint32_t)in[1] << 16) |
           ((uint32_t)in[2] << 8) | (uint32_t)in[3];
}

static void junq_storage_wr64(uint8_t *out, uint64_t value)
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

static uint64_t junq_storage_rd64(const uint8_t *in)
{
    return ((uint64_t)in[0] << 56) | ((uint64_t)in[1] << 48) |
           ((uint64_t)in[2] << 40) | ((uint64_t)in[3] << 32) |
           ((uint64_t)in[4] << 24) | ((uint64_t)in[5] << 16) |
           ((uint64_t)in[6] << 8) | (uint64_t)in[7];
}

void junq_storage_params_default(junq_storage_params *params)
{
    if (params == NULL) {
        return;
    }
    memset(params, 0, sizeof(*params));
    params->version = 1u;
    params->column_count = 256u;
    params->rows_per_column = 64u;
    params->record_size = JUNQ_STORAGE_RECORD_DEFAULT_SIZE;
    params->epoch_ms = 15000u;
    params->pow_params_id = JUNQ_POW_PARAMS_V0;
    params->min_pow_difficulty = 0u;
    params->max_pow_difficulty = 4u;
    params->max_age_ms = JUNQ_STORAGE_DEFAULT_MAX_AGE_MS;
    params->future_skew_ms = JUNQ_STORAGE_DEFAULT_FUTURE_SKEW_MS;
    params->value_decay_ms = JUNQ_STORAGE_DEFAULT_VALUE_DECAY_MS;
    params->value_scale = 1024u;
}

junq_status junq_storage_params_validate(const junq_storage_params *params)
{
    if (params == NULL || params->version == 0u ||
        params->column_count == 0u ||
        params->column_count > JUNQ_STORAGE_MAX_COLUMNS ||
        params->rows_per_column == 0u ||
        params->rows_per_column > JUNQ_STORAGE_MAX_ROWS_PER_COLUMN ||
        params->record_size < JUNQ_STORAGE_RECORD_MIN_SIZE ||
        params->record_size > JUNQ_STORAGE_RECORD_MAX_SIZE ||
        params->epoch_ms == 0u || 3600000u % params->epoch_ms != 0u ||
        junq_pow_params_get(params->pow_params_id) == NULL ||
        params->min_pow_difficulty > params->max_pow_difficulty ||
        params->max_pow_difficulty > JUNQ_POW_ANTISYBIL_MAX_BITS ||
        params->max_age_ms == 0u || params->value_decay_ms == 0u ||
        params->value_scale == 0u) {
        return JUNQ_ERR_INVALID;
    }
    if (params->record_size <
        JUNQ_STORAGE_RECORD_HEADER_SIZE +
            JUNQ_HYBRID_KEM_CIPHERTEXT_SIZE + JUNQ_TAG_SIZE + 2u) {
        return JUNQ_ERR_INVALID;
    }
    return JUNQ_OK;
}

static junq_status junq_storage_column_kdf(
    const junq_storage_params *params, const char *domain, size_t domain_len,
    const uint8_t seed_hour[JUNQ_HASH_SIZE], const uint8_t *value,
    size_t value_len, uint32_t *out_column)
{
    uint8_t input[64u + JUNQ_HASH_SIZE + 4u + JUNQ_HYBRID_KEM_PUBLIC_SIZE];
    uint8_t digest[JUNQ_HASH_SIZE];
    size_t pos = 0u;
    junq_status status;

    if (domain_len > 64u ||
        domain_len + JUNQ_HASH_SIZE + 4u + value_len > sizeof(input)) {
        return JUNQ_ERR_LIMIT;
    }
    memcpy(input + pos, domain, domain_len);
    pos += domain_len;
    memcpy(input + pos, seed_hour, JUNQ_HASH_SIZE);
    pos += JUNQ_HASH_SIZE;
    junq_storage_wr32(input + pos, params->column_count);
    pos += 4u;
    memcpy(input + pos, value, value_len);
    pos += value_len;
    status = junq_sha256(input, pos, digest);
    if (status != JUNQ_OK) {
        return status;
    }
    *out_column = junq_storage_rd32(digest) % params->column_count;
    return JUNQ_OK;
}

junq_status junq_storage_column_for_salt(
    const junq_storage_params *params,
    const uint8_t seed_hour[JUNQ_HASH_SIZE], const uint8_t *salt,
    size_t salt_len, uint32_t *out_column)
{
    static const char domain[] = "junq-storage-col-salt-v1";

    if (junq_storage_params_validate(params) != JUNQ_OK ||
        seed_hour == NULL || salt == NULL || salt_len == 0u ||
        salt_len > JUNQ_STORAGE_SALT_MAX || out_column == NULL) {
        return JUNQ_ERR_INVALID;
    }
    return junq_storage_column_kdf(params, domain, sizeof(domain) - 1u,
                                   seed_hour, salt, salt_len, out_column);
}

junq_status junq_storage_column_for_pk(
    const junq_storage_params *params,
    const uint8_t seed_hour[JUNQ_HASH_SIZE],
    const uint8_t recipient_kem_pk[JUNQ_HYBRID_KEM_PUBLIC_SIZE],
    uint32_t *out_column)
{
    static const char domain[] = "junq-storage-col-pk-v1";

    if (junq_storage_params_validate(params) != JUNQ_OK ||
        seed_hour == NULL || recipient_kem_pk == NULL ||
        out_column == NULL) {
        return JUNQ_ERR_INVALID;
    }
    return junq_storage_column_kdf(params, domain, sizeof(domain) - 1u,
                                   seed_hour, recipient_kem_pk,
                                   JUNQ_HYBRID_KEM_PUBLIC_SIZE, out_column);
}

junq_status junq_storage_hour_seed_epoch(
    const junq_storage_params *params, uint64_t created_at_ms,
    uint64_t *out_seed_epoch)
{
    uint64_t hour_start_ms;

    if (params == NULL || out_seed_epoch == NULL || params->epoch_ms == 0u ||
        3600000u % params->epoch_ms != 0u) {
        return JUNQ_ERR_INVALID;
    }
    hour_start_ms = (created_at_ms / 3600000ull) * 3600000ull;
    *out_seed_epoch = hour_start_ms / (uint64_t)params->epoch_ms;
    return JUNQ_OK;
}

static junq_status junq_storage_record_key(
    const uint8_t kem_ct[JUNQ_HYBRID_KEM_CIPHERTEXT_SIZE],
    const uint8_t shared[JUNQ_KEY_SIZE], uint8_t key[JUNQ_KEY_SIZE],
    uint8_t nonce[JUNQ_NONCE_SIZE])
{
    static const uint8_t info[] = "junq-storage-record-v1";
    static const uint8_t nonce_info[] = "junq-storage-nonce-v1";
    uint8_t salt[JUNQ_HASH_SIZE];
    uint8_t nonce_input[sizeof(nonce_info) - 1u +
                        JUNQ_HYBRID_KEM_CIPHERTEXT_SIZE];
    uint8_t nonce_hash[JUNQ_HASH_SIZE];
    junq_status status;

    status = junq_sha256(kem_ct, JUNQ_HYBRID_KEM_CIPHERTEXT_SIZE, salt);
    if (status != JUNQ_OK) {
        return status;
    }
    status = junq_hkdf_sha256(salt, sizeof(salt), shared, JUNQ_KEY_SIZE,
                              info, sizeof(info) - 1u, key);
    if (status != JUNQ_OK) {
        return status;
    }
    memcpy(nonce_input, nonce_info, sizeof(nonce_info) - 1u);
    memcpy(nonce_input + sizeof(nonce_info) - 1u, kem_ct,
           JUNQ_HYBRID_KEM_CIPHERTEXT_SIZE);
    status = junq_sha256(nonce_input, sizeof(nonce_input), nonce_hash);
    if (status == JUNQ_OK) {
        memcpy(nonce, nonce_hash, JUNQ_NONCE_SIZE);
    }
    junq_secure_zero(nonce_hash, sizeof(nonce_hash));
    return status;
}

junq_status junq_storage_record_seal(
    const junq_storage_params *params,
    const uint8_t seed_hour[JUNQ_HASH_SIZE], uint64_t created_at_ms,
    uint8_t pow_difficulty_bits, uint8_t flags,
    const uint8_t recipient_kem_pk[JUNQ_HYBRID_KEM_PUBLIC_SIZE],
    const uint8_t *payload, size_t payload_len, uint8_t *out_record,
    size_t out_cap, size_t *out_len)
{
    uint8_t plaintext[JUNQ_STORAGE_PLAINTEXT_BUF_SIZE];
    uint8_t shared[JUNQ_KEY_SIZE];
    uint8_t key[JUNQ_KEY_SIZE];
    uint8_t nonce[JUNQ_NONCE_SIZE];
    uint8_t subject[JUNQ_HASH_SIZE];
    uint8_t pow_nonce[JUNQ_STORAGE_POW_NONCE_SIZE];
    uint8_t pow_ticket[JUNQ_STORAGE_POW_TICKET_SIZE];
    size_t plaintext_len;
    size_t cipher_len;
    size_t record_size;
    uint64_t seed_epoch = 0u;
    junq_status status;

    if (junq_storage_params_validate(params) != JUNQ_OK ||
        seed_hour == NULL || recipient_kem_pk == NULL || out_record == NULL ||
        out_len == NULL || (payload == NULL && payload_len != 0u) ||
        pow_difficulty_bits > JUNQ_POW_ANTISYBIL_MAX_BITS ||
        (flags & ~JUNQ_STORAGE_RECORD_FLAG_UNSALTED) != 0u) {
        return JUNQ_ERR_INVALID;
    }
    record_size = params->record_size;
    if (out_cap < record_size) {
        return JUNQ_ERR_LIMIT;
    }
    plaintext_len = record_size - JUNQ_STORAGE_RECORD_HEADER_SIZE -
                    JUNQ_HYBRID_KEM_CIPHERTEXT_SIZE - JUNQ_TAG_SIZE;
    if (plaintext_len < 2u || payload_len > plaintext_len - 2u) {
        return JUNQ_ERR_LIMIT;
    }
    status = junq_storage_hour_seed_epoch(params, created_at_ms,
                                          &seed_epoch);
    if (status != JUNQ_OK) {
        return status;
    }
    status = junq_crypto_init();
    if (status != JUNQ_OK) {
        return status;
    }
    memset(out_record, 0, record_size);
    out_record[0] = (uint8_t)JUNQ_STORAGE_RECORD_MAGIC0;
    out_record[1] = (uint8_t)JUNQ_STORAGE_RECORD_MAGIC1;
    out_record[2] = (uint8_t)JUNQ_STORAGE_RECORD_MAGIC2;
    out_record[3] = (uint8_t)JUNQ_STORAGE_RECORD_MAGIC3;
    out_record[JUNQ_STORAGE_RECORD_OFF_VERSION] =
        JUNQ_STORAGE_RECORD_VERSION;
    out_record[JUNQ_STORAGE_RECORD_OFF_POW_PARAMS] = params->pow_params_id;
    out_record[JUNQ_STORAGE_RECORD_OFF_POW_DIFF] = pow_difficulty_bits;
    out_record[JUNQ_STORAGE_RECORD_OFF_FLAGS] = flags;
    junq_storage_wr64(out_record + JUNQ_STORAGE_RECORD_OFF_POW_EPOCH,
                      seed_epoch);
    junq_storage_wr64(out_record + JUNQ_STORAGE_RECORD_OFF_CREATED,
                      created_at_ms);

    status = junq_hybrid_kem_encaps(
        recipient_kem_pk, out_record + JUNQ_STORAGE_RECORD_OFF_KEM_CT,
        shared);
    if (status != JUNQ_OK) {
        goto cleanup;
    }
    status = junq_storage_record_key(
        out_record + JUNQ_STORAGE_RECORD_OFF_KEM_CT, shared, key, nonce);
    if (status != JUNQ_OK) {
        goto cleanup;
    }
    memset(plaintext, 0, plaintext_len);
    junq_storage_wr16(plaintext, (uint16_t)payload_len);
    if (payload_len != 0u) {
        memcpy(plaintext + 2u, payload, payload_len);
    }
    cipher_len = plaintext_len + JUNQ_TAG_SIZE;
    status = junq_aead_seal(
        key, nonce, out_record, JUNQ_STORAGE_AAD_SIZE, plaintext,
        plaintext_len,
        out_record + JUNQ_STORAGE_RECORD_HEADER_SIZE +
            JUNQ_HYBRID_KEM_CIPHERTEXT_SIZE,
        &cipher_len);
    if (status != JUNQ_OK) {
        goto cleanup;
    }
    status = junq_storage_record_subject(out_record, record_size, subject);
    if (status != JUNQ_OK) {
        goto cleanup;
    }
    status = junq_random(pow_nonce, sizeof(pow_nonce));
    if (status != JUNQ_OK) {
        goto cleanup;
    }
    status = junq_pow_antisysbil_mint(
        params->pow_params_id, JUNQ_POW_SCOPE_STORAGE, seed_hour, subject,
        pow_difficulty_bits, pow_nonce, pow_ticket);
    if (status != JUNQ_OK) {
        goto cleanup;
    }
    memcpy(out_record + JUNQ_STORAGE_RECORD_OFF_POW_NONCE, pow_nonce,
           sizeof(pow_nonce));
    memcpy(out_record + JUNQ_STORAGE_RECORD_OFF_POW_TICKET, pow_ticket,
           sizeof(pow_ticket));
    *out_len = record_size;

cleanup:
    junq_secure_zero(shared, sizeof(shared));
    junq_secure_zero(key, sizeof(key));
    junq_secure_zero(nonce, sizeof(nonce));
    junq_secure_zero(plaintext, sizeof(plaintext));
    junq_secure_zero(subject, sizeof(subject));
    junq_secure_zero(pow_nonce, sizeof(pow_nonce));
    junq_secure_zero(pow_ticket, sizeof(pow_ticket));
    return status;
}

junq_status junq_storage_record_inspect(
    const uint8_t *record, size_t record_len,
    junq_storage_record_info *out_info)
{
    if (record == NULL || out_info == NULL ||
        record_len < JUNQ_STORAGE_RECORD_HEADER_SIZE +
                         JUNQ_HYBRID_KEM_CIPHERTEXT_SIZE + JUNQ_TAG_SIZE +
                         2u) {
        return JUNQ_ERR_INVALID;
    }
    if (record[0] != (uint8_t)JUNQ_STORAGE_RECORD_MAGIC0 ||
        record[1] != (uint8_t)JUNQ_STORAGE_RECORD_MAGIC1 ||
        record[2] != (uint8_t)JUNQ_STORAGE_RECORD_MAGIC2 ||
        record[3] != (uint8_t)JUNQ_STORAGE_RECORD_MAGIC3 ||
        record[JUNQ_STORAGE_RECORD_OFF_VERSION] !=
            JUNQ_STORAGE_RECORD_VERSION ||
        record[JUNQ_STORAGE_RECORD_OFF_POW_DIFF] >
            JUNQ_POW_ANTISYBIL_MAX_BITS ||
        (record[JUNQ_STORAGE_RECORD_OFF_FLAGS] &
         ~JUNQ_STORAGE_RECORD_FLAG_UNSALTED) != 0u ||
        junq_pow_params_get(record[JUNQ_STORAGE_RECORD_OFF_POW_PARAMS]) ==
            NULL) {
        return JUNQ_ERR_INVALID;
    }
    memset(out_info, 0, sizeof(*out_info));
    out_info->pow_params_id = record[JUNQ_STORAGE_RECORD_OFF_POW_PARAMS];
    out_info->pow_difficulty_bits =
        record[JUNQ_STORAGE_RECORD_OFF_POW_DIFF];
    out_info->flags = record[JUNQ_STORAGE_RECORD_OFF_FLAGS];
    out_info->pow_seed_epoch =
        junq_storage_rd64(record + JUNQ_STORAGE_RECORD_OFF_POW_EPOCH);
    out_info->created_at_ms =
        junq_storage_rd64(record + JUNQ_STORAGE_RECORD_OFF_CREATED);
    memcpy(out_info->pow_nonce,
           record + JUNQ_STORAGE_RECORD_OFF_POW_NONCE,
           JUNQ_STORAGE_POW_NONCE_SIZE);
    memcpy(out_info->pow_ticket,
           record + JUNQ_STORAGE_RECORD_OFF_POW_TICKET,
           JUNQ_STORAGE_POW_TICKET_SIZE);
    return JUNQ_OK;
}

junq_status junq_storage_record_open(
    const junq_identity *recipient, const uint8_t *record, size_t record_len,
    uint8_t *out_payload, size_t cap, size_t *out_len,
    junq_storage_record_info *out_info)
{
    junq_storage_record_info info;
    uint8_t shared[JUNQ_KEY_SIZE];
    uint8_t key[JUNQ_KEY_SIZE];
    uint8_t nonce[JUNQ_NONCE_SIZE];
    uint8_t plaintext[JUNQ_STORAGE_PLAINTEXT_BUF_SIZE];
    size_t cipher_len;
    size_t plaintext_len;
    size_t payload_len;
    const uint8_t *kem_sk;
    size_t kem_sk_len = 0u;
    junq_status status;

    if (recipient == NULL || record == NULL || out_len == NULL ||
        (out_payload == NULL && cap != 0u) ||
        !junq_identity_is_complete(recipient)) {
        return JUNQ_ERR_INVALID;
    }
    status = junq_storage_record_inspect(record, record_len, &info);
    if (status != JUNQ_OK) {
        return status;
    }
    if (record_len > JUNQ_STORAGE_RECORD_MAX_SIZE) {
        return JUNQ_ERR_LIMIT;
    }
    cipher_len = record_len - JUNQ_STORAGE_RECORD_HEADER_SIZE -
                 JUNQ_HYBRID_KEM_CIPHERTEXT_SIZE;
    if (cipher_len <= JUNQ_TAG_SIZE) {
        return JUNQ_ERR_INVALID;
    }
    plaintext_len = cipher_len - JUNQ_TAG_SIZE;
    if (plaintext_len > sizeof(plaintext)) {
        return JUNQ_ERR_LIMIT;
    }
    kem_sk = junq_identity_kem_sk_for(recipient, JUNQ_KEM_X25519_MLKEM768,
                                      &kem_sk_len);
    if (kem_sk == NULL || kem_sk_len != JUNQ_HYBRID_KEM_SECRET_SIZE) {
        return JUNQ_ERR_STATE;
    }
    status = junq_crypto_init();
    if (status != JUNQ_OK) {
        return status;
    }
    status = junq_hybrid_kem_decaps(
        kem_sk, record + JUNQ_STORAGE_RECORD_OFF_KEM_CT, shared);
    if (status != JUNQ_OK) {
        goto cleanup;
    }
    status = junq_storage_record_key(
        record + JUNQ_STORAGE_RECORD_OFF_KEM_CT, shared, key, nonce);
    if (status != JUNQ_OK) {
        goto cleanup;
    }
    status = junq_aead_open(
        key, nonce, record, JUNQ_STORAGE_AAD_SIZE,
        record + JUNQ_STORAGE_RECORD_HEADER_SIZE +
            JUNQ_HYBRID_KEM_CIPHERTEXT_SIZE,
        cipher_len, plaintext, &plaintext_len);
    if (status != JUNQ_OK) {
        goto cleanup;
    }
    if (plaintext_len < 2u) {
        status = JUNQ_ERR_INVALID;
        goto cleanup;
    }
    payload_len = junq_storage_rd16(plaintext);
    if (payload_len > plaintext_len - 2u) {
        status = JUNQ_ERR_INVALID;
        goto cleanup;
    }
    if (payload_len > cap) {
        status = JUNQ_ERR_LIMIT;
        goto cleanup;
    }
    if (payload_len != 0u) {
        memcpy(out_payload, plaintext + 2u, payload_len);
    }
    *out_len = payload_len;
    if (out_info != NULL) {
        *out_info = info;
    }
    status = JUNQ_OK;

cleanup:
    junq_secure_zero(shared, sizeof(shared));
    junq_secure_zero(key, sizeof(key));
    junq_secure_zero(nonce, sizeof(nonce));
    junq_secure_zero(plaintext, sizeof(plaintext));
    return status;
}

junq_status junq_storage_record_subject(
    const uint8_t *record, size_t record_len,
    uint8_t out_subject[JUNQ_HASH_SIZE])
{
    uint8_t copy[JUNQ_STORAGE_RECORD_MAX_SIZE];
    junq_status status;

    if (record == NULL || out_subject == NULL ||
        record_len < JUNQ_STORAGE_RECORD_HEADER_SIZE ||
        record_len > sizeof(copy)) {
        return JUNQ_ERR_INVALID;
    }
    memcpy(copy, record, record_len);
    memset(copy + JUNQ_STORAGE_RECORD_OFF_POW_NONCE, 0,
           JUNQ_STORAGE_POW_NONCE_SIZE + JUNQ_STORAGE_POW_TICKET_SIZE);
    status = junq_sha256(copy, record_len, out_subject);
    memcpy(copy, record, record_len);
    junq_secure_zero(copy, sizeof(copy));
    return status;
}

junq_status junq_storage_record_verify_pow(
    const uint8_t *record, size_t record_len,
    const uint8_t seed_hour[JUNQ_HASH_SIZE])
{
    junq_storage_record_info info;
    uint8_t subject[JUNQ_HASH_SIZE];
    junq_status status;

    if (seed_hour == NULL) {
        return JUNQ_ERR_INVALID;
    }
    status = junq_storage_record_inspect(record, record_len, &info);
    if (status != JUNQ_OK) {
        return status;
    }
    status = junq_storage_record_subject(record, record_len, subject);
    if (status != JUNQ_OK) {
        return status;
    }
    status = junq_pow_antisysbil_verify(
        info.pow_params_id, JUNQ_POW_SCOPE_STORAGE, seed_hour, subject,
        info.pow_difficulty_bits, info.pow_nonce, info.pow_ticket);
    junq_secure_zero(subject, sizeof(subject));
    return status;
}

junq_status junq_storage_record_hash(const uint8_t *record, size_t record_len,
                                     uint8_t out_hash[JUNQ_HASH_SIZE])
{
    if (record == NULL || out_hash == NULL || record_len == 0u) {
        return JUNQ_ERR_INVALID;
    }
    return junq_sha256(record, record_len, out_hash);
}

junq_status junq_storage_record_priority(
    const junq_storage_params *params, const junq_storage_record_info *info,
    uint64_t now_ms, uint64_t *out_priority)
{
    uint64_t diff;
    uint64_t weight;
    uint64_t scaled;
    uint64_t age_ms;
    uint64_t denominator;

    if (params == NULL || info == NULL || out_priority == NULL ||
        params->value_decay_ms == 0u || params->value_scale == 0u) {
        return JUNQ_ERR_INVALID;
    }
    diff = info->pow_difficulty_bits;
    if (diff > params->max_pow_difficulty) {
        diff = params->max_pow_difficulty;
    }
    if (diff >= 63u) {
        return JUNQ_ERR_INVALID;
    }
    /*
     * Calibrated v1 weight: diff 0 is one Argon2 hash (~1.5s on V0) and
     * weight 1; higher difficulty bits keep exponential work scaling plus a
     * linear factor so diff 4 (~24s on V0) has weight 64x diff 0, matching
     * the ~1 day vs ~1-2 months retention target.
     */
    weight = (diff == 0u) ? 1ull : ((1ull << diff) * diff);
    if (weight > UINT64_MAX / params->value_scale) {
        scaled = UINT64_MAX;
    } else {
        scaled = weight * params->value_scale;
    }
    age_ms = (now_ms > info->created_at_ms)
                 ? now_ms - info->created_at_ms
                 : 0u;
    denominator = 1u + age_ms / params->value_decay_ms;
    *out_priority = scaled / denominator;
    return JUNQ_OK;
}

static junq_storage_generation *junq_storage_latest_gen(
    junq_storage *storage)
{
    if (storage == NULL ||
        storage->latest >= JUNQ_STORAGE_MAX_GENERATIONS ||
        !storage->generations[storage->latest].used) {
        return NULL;
    }
    return &storage->generations[storage->latest];
}

static const junq_storage_generation *junq_storage_find_gen(
    const junq_storage *storage, uint32_t generation_version)
{
    size_t i;

    if (storage == NULL) {
        return NULL;
    }
    if (generation_version == 0u) {
        if (storage->latest >= JUNQ_STORAGE_MAX_GENERATIONS) {
            return NULL;
        }
        return storage->generations[storage->latest].used
                   ? &storage->generations[storage->latest]
                   : NULL;
    }
    for (i = 0u; i < JUNQ_STORAGE_MAX_GENERATIONS; i++) {
        if (storage->generations[i].used &&
            storage->generations[i].params.version == generation_version) {
            return &storage->generations[i];
        }
    }
    return NULL;
}

static void junq_storage_clear_generation(junq_storage_generation *gen)
{
    uint32_t c;
    uint32_t s;

    if (gen == NULL) {
        return;
    }
    if (gen->columns != NULL) {
        for (c = 0u; c < gen->params.column_count; c++) {
            junq_storage_column *col = &gen->columns[c];

            if (col->slots != NULL) {
                for (s = 0u; s < gen->params.rows_per_column; s++) {
                    if (col->slots[s].record != NULL) {
                        junq_secure_zero(col->slots[s].record,
                                         gen->params.record_size);
                        free(col->slots[s].record);
                    }
                }
                free(col->slots);
            }
        }
        free(gen->columns);
    }
    memset(gen, 0, sizeof(*gen));
}

static junq_status junq_storage_init_generation(
    junq_storage_generation *gen, const junq_storage_params *params)
{
    junq_status status;
    junq_storage_params copy;

    if (gen == NULL || params == NULL) {
        return JUNQ_ERR_INVALID;
    }
    status = junq_storage_params_validate(params);
    if (status != JUNQ_OK) {
        return status;
    }
    copy = *params;
    memset(gen, 0, sizeof(*gen));
    gen->columns = (junq_storage_column *)calloc(
        copy.column_count, sizeof(*gen->columns));
    if (gen->columns == NULL) {
        return JUNQ_ERR_NOMEM;
    }
    gen->params = copy;
    gen->used = 1;
    return JUNQ_OK;
}

junq_storage *junq_storage_new(const junq_storage_params *params)
{
    junq_storage *storage;
    junq_status status;

    if (junq_storage_params_validate(params) != JUNQ_OK) {
        return NULL;
    }
    storage = (junq_storage *)calloc(1u, sizeof(*storage));
    if (storage == NULL) {
        return NULL;
    }
    status = junq_storage_init_generation(&storage->generations[0], params);
    if (status != JUNQ_OK) {
        free(storage);
        return NULL;
    }
    storage->latest = 0u;
    return storage;
}

void junq_storage_free(junq_storage *storage)
{
    size_t i;

    if (storage == NULL) {
        return;
    }
    for (i = 0u; i < JUNQ_STORAGE_MAX_GENERATIONS; i++) {
        if (storage->generations[i].used) {
            junq_storage_clear_generation(&storage->generations[i]);
        }
    }
    free(storage);
}

junq_status junq_storage_add_generation(junq_storage *storage,
                                        const junq_storage_params *params)
{
    junq_status status;
    size_t i;
    size_t slot = JUNQ_STORAGE_MAX_GENERATIONS;

    if (storage == NULL || params == NULL) {
        return JUNQ_ERR_INVALID;
    }
    status = junq_storage_params_validate(params);
    if (status != JUNQ_OK) {
        return status;
    }
    for (i = 0u; i < JUNQ_STORAGE_MAX_GENERATIONS; i++) {
        if (storage->generations[i].used) {
            if (storage->generations[i].params.version == params->version) {
                return JUNQ_ERR_STATE;
            }
        } else if (slot == JUNQ_STORAGE_MAX_GENERATIONS) {
            slot = i;
        }
    }
    if (slot == JUNQ_STORAGE_MAX_GENERATIONS) {
        return JUNQ_ERR_LIMIT;
    }
    status = junq_storage_init_generation(&storage->generations[slot],
                                          params);
    if (status != JUNQ_OK) {
        return status;
    }
    storage->latest = slot;
    return JUNQ_OK;
}

static junq_storage_slot *junq_storage_column_slots(junq_storage_generation *gen,
                                                    uint32_t column)
{
    junq_storage_column *col = &gen->columns[column];

    if (col->slots == NULL) {
        col->slots = (junq_storage_slot *)calloc(
            gen->params.rows_per_column, sizeof(*col->slots));
        if (col->slots == NULL) {
            return NULL;
        }
    }
    return col->slots;
}

static void junq_storage_slot_clear(junq_storage *storage,
                                    junq_storage_generation *gen,
                                    junq_storage_slot *slot)
{
    if (!slot->used) {
        return;
    }
    if (slot->record != NULL) {
        junq_secure_zero(slot->record, gen->params.record_size);
        free(slot->record);
    }
    memset(slot, 0, sizeof(*slot));
    if (storage->stats.live_records > 0u) {
        storage->stats.live_records--;
    }
}

junq_status junq_storage_put(junq_storage *storage, uint32_t column,
                             const uint8_t *record, size_t record_len,
                             const uint8_t seed_hour[JUNQ_HASH_SIZE],
                             uint64_t now_ms)
{
    junq_storage_generation *gen;
    junq_storage_column *col;
    junq_storage_slot *slots;
    junq_storage_record_info info;
    uint8_t hash[JUNQ_HASH_SIZE];
    uint64_t priority;
    uint64_t hour_epoch;
    size_t i;
    size_t free_slot = 0u;
    size_t worst_slot = 0u;
    int have_free = 0;
    int have_worst = 0;
    uint64_t worst_priority = 0u;
    uint8_t worst_hash[JUNQ_HASH_SIZE];
    uint8_t *copy;
    junq_status status;

    if (storage == NULL || record == NULL || seed_hour == NULL) {
        return JUNQ_ERR_INVALID;
    }
    gen = junq_storage_latest_gen(storage);
    if (gen == NULL) {
        return JUNQ_ERR_STATE;
    }
    if (column >= gen->params.column_count ||
        record_len != gen->params.record_size) {
        return JUNQ_ERR_INVALID;
    }
    status = junq_storage_record_inspect(record, record_len, &info);
    if (status != JUNQ_OK) {
        return status;
    }
    if (info.pow_params_id != gen->params.pow_params_id ||
        info.pow_difficulty_bits < gen->params.min_pow_difficulty) {
        storage->stats.put_rejected_policy++;
        return JUNQ_ERR_POW;
    }
    status = junq_storage_hour_seed_epoch(&gen->params,
                                          info.created_at_ms, &hour_epoch);
    if (status != JUNQ_OK || info.pow_seed_epoch != hour_epoch) {
        storage->stats.put_rejected_policy++;
        return JUNQ_ERR_POW;
    }
    if ((info.created_at_ms > now_ms &&
         info.created_at_ms - now_ms > gen->params.future_skew_ms) ||
        (now_ms > info.created_at_ms &&
         now_ms - info.created_at_ms > gen->params.max_age_ms)) {
        storage->stats.put_rejected_policy++;
        return JUNQ_ERR_TTL;
    }
    status = junq_storage_record_verify_pow(record, record_len, seed_hour);
    if (status != JUNQ_OK) {
        storage->stats.put_rejected_pow++;
        return JUNQ_ERR_POW;
    }
    status = junq_storage_record_hash(record, record_len, hash);
    if (status != JUNQ_OK) {
        return status;
    }
    status = junq_storage_record_priority(&gen->params, &info, now_ms,
                                          &priority);
    if (status != JUNQ_OK) {
        return status;
    }
    col = &gen->columns[column];
    slots = junq_storage_column_slots(gen, column);
    if (slots == NULL) {
        return JUNQ_ERR_NOMEM;
    }
    for (i = 0u; i < gen->params.rows_per_column; i++) {
        if (slots[i].used) {
            uint64_t p = 0u;

            if (memcmp(slots[i].hash, hash, JUNQ_HASH_SIZE) == 0) {
                storage->stats.duplicates++;
                return JUNQ_OK;
            }
            if (junq_storage_record_priority(&gen->params, &slots[i].info,
                                             now_ms, &p) != JUNQ_OK) {
                p = slots[i].priority;
            }
            if (!have_worst || p < worst_priority ||
                (p == worst_priority &&
                 memcmp(slots[i].hash, worst_hash, JUNQ_HASH_SIZE) > 0)) {
                have_worst = 1;
                worst_slot = i;
                worst_priority = p;
                memcpy(worst_hash, slots[i].hash, JUNQ_HASH_SIZE);
            }
        } else if (!have_free) {
            have_free = 1;
            free_slot = i;
        }
    }
    if (!have_free) {
        int better = priority > worst_priority ||
                     (priority == worst_priority &&
                      memcmp(hash, worst_hash, JUNQ_HASH_SIZE) < 0);

        if (!have_worst || !better) {
            storage->stats.put_rejected_full++;
            return JUNQ_ERR_LIMIT;
        }
        junq_storage_slot_clear(storage, gen, &slots[worst_slot]);
        storage->stats.evicted++;
        free_slot = worst_slot;
    }
    copy = (uint8_t *)malloc(gen->params.record_size);
    if (copy == NULL) {
        return JUNQ_ERR_NOMEM;
    }
    memcpy(copy, record, gen->params.record_size);
    memset(&slots[free_slot], 0, sizeof(slots[free_slot]));
    slots[free_slot].used = 1;
    slots[free_slot].info = info;
    slots[free_slot].priority = priority;
    memcpy(slots[free_slot].hash, hash, JUNQ_HASH_SIZE);
    slots[free_slot].record = copy;
    col->used++;
    storage->stats.puts++;
    storage->stats.live_records++;
    return JUNQ_OK;
}

junq_status junq_storage_get_column(const junq_storage *storage,
                                    uint32_t generation_version,
                                    uint32_t column, uint8_t *out,
                                    size_t cap, size_t *out_count,
                                    size_t *out_record_size)
{
    const junq_storage_generation *gen;
    const junq_storage_column *col;
    size_t i;
    size_t count = 0u;
    size_t pos = 0u;

    if (storage == NULL || out_count == NULL || out_record_size == NULL) {
        return JUNQ_ERR_INVALID;
    }
    *out_count = 0u;
    gen = junq_storage_find_gen(storage, generation_version);
    if (gen == NULL) {
        return JUNQ_ERR_NOT_FOUND;
    }
    *out_record_size = gen->params.record_size;
    if (column >= gen->params.column_count) {
        return JUNQ_ERR_INVALID;
    }
    col = &gen->columns[column];
    if (col->slots == NULL) {
        return JUNQ_OK;
    }
    for (i = 0u; i < gen->params.rows_per_column; i++) {
        if (col->slots[i].used) {
            count++;
        }
    }
    if (count == 0u) {
        return JUNQ_OK;
    }
    if (out == NULL || cap / gen->params.record_size < count) {
        return JUNQ_ERR_LIMIT;
    }
    for (i = 0u; i < gen->params.rows_per_column; i++) {
        if (col->slots[i].used) {
            memcpy(out + pos, col->slots[i].record,
                   gen->params.record_size);
            pos += gen->params.record_size;
        }
    }
    *out_count = count;
    return JUNQ_OK;
}

size_t junq_storage_column_count(const junq_storage *storage,
                                 uint32_t generation_version, uint32_t column)
{
    const junq_storage_generation *gen;
    const junq_storage_column *col;
    size_t i;
    size_t count = 0u;

    gen = junq_storage_find_gen(storage, generation_version);
    if (gen == NULL || column >= gen->params.column_count) {
        return 0u;
    }
    col = &gen->columns[column];
    if (col->slots == NULL) {
        return 0u;
    }
    for (i = 0u; i < gen->params.rows_per_column; i++) {
        if (col->slots[i].used) {
            count++;
        }
    }
    return count;
}

junq_status junq_storage_record_get(const junq_storage *storage,
                                    uint32_t generation_version,
                                    uint32_t column, size_t index,
                                    uint8_t *out, size_t cap,
                                    size_t *out_len)
{
    const junq_storage_generation *gen;
    const junq_storage_column *col;
    size_t i;
    size_t seen = 0u;

    if (storage == NULL || out == NULL || out_len == NULL) {
        return JUNQ_ERR_INVALID;
    }
    gen = junq_storage_find_gen(storage, generation_version);
    if (gen == NULL) {
        return JUNQ_ERR_NOT_FOUND;
    }
    if (column >= gen->params.column_count) {
        return JUNQ_ERR_INVALID;
    }
    if (cap < gen->params.record_size) {
        return JUNQ_ERR_LIMIT;
    }
    col = &gen->columns[column];
    if (col->slots == NULL) {
        return JUNQ_ERR_NOT_FOUND;
    }
    for (i = 0u; i < gen->params.rows_per_column; i++) {
        if (!col->slots[i].used) {
            continue;
        }
        if (seen == index) {
            memcpy(out, col->slots[i].record, gen->params.record_size);
            *out_len = gen->params.record_size;
            return JUNQ_OK;
        }
        seen++;
    }
    return JUNQ_ERR_NOT_FOUND;
}

junq_status junq_storage_generation_params(
    const junq_storage *storage, uint32_t generation_version,
    junq_storage_params *out_params)
{
    const junq_storage_generation *gen;

    if (storage == NULL || out_params == NULL) {
        return JUNQ_ERR_INVALID;
    }
    gen = junq_storage_find_gen(storage, generation_version);
    if (gen == NULL) {
        return JUNQ_ERR_NOT_FOUND;
    }
    *out_params = gen->params;
    return JUNQ_OK;
}

junq_status junq_storage_cleanup(junq_storage *storage, uint64_t now_ms)
{
    size_t g;
    uint32_t c;
    uint32_t s;

    if (storage == NULL) {
        return JUNQ_ERR_INVALID;
    }
    for (g = 0u; g < JUNQ_STORAGE_MAX_GENERATIONS; g++) {
        junq_storage_generation *gen = &storage->generations[g];

        if (!gen->used || gen->columns == NULL) {
            continue;
        }
        for (c = 0u; c < gen->params.column_count; c++) {
            junq_storage_column *col = &gen->columns[c];

            if (col->slots == NULL) {
                continue;
            }
            for (s = 0u; s < gen->params.rows_per_column; s++) {
                junq_storage_slot *slot = &col->slots[s];

                if (slot->used && now_ms > slot->info.created_at_ms &&
                    now_ms - slot->info.created_at_ms >
                        gen->params.max_age_ms) {
                    junq_storage_slot_clear(storage, gen, slot);
                    storage->stats.expired++;
                    if (col->used > 0u) {
                        col->used--;
                    }
                }
            }
        }
    }
    return JUNQ_OK;
}

const junq_storage_stats *junq_storage_stats_get(const junq_storage *storage)
{
    return (storage != NULL) ? &storage->stats : NULL;
}

junq_status junq_storage_export_size(const junq_storage *storage,
                                     size_t *out_size)
{
    size_t total = JUNQ_STORAGE_EXPORT_HEADER;
    size_t g;
    uint32_t c;
    uint32_t s;

    if (storage == NULL || out_size == NULL) {
        return JUNQ_ERR_INVALID;
    }
    for (g = 0u; g < JUNQ_STORAGE_MAX_GENERATIONS; g++) {
        const junq_storage_generation *gen = &storage->generations[g];

        if (!gen->used) {
            continue;
        }
        if (total > SIZE_MAX - JUNQ_STORAGE_EXPORT_GEN_HEADER) {
            return JUNQ_ERR_LIMIT;
        }
        total += JUNQ_STORAGE_EXPORT_GEN_HEADER;
        for (c = 0u; c < gen->params.column_count; c++) {
            const junq_storage_column *col = &gen->columns[c];

            if (col->slots == NULL) {
                continue;
            }
            for (s = 0u; s < gen->params.rows_per_column; s++) {
                if (!col->slots[s].used) {
                    continue;
                }
                if (total >
                    SIZE_MAX - 4u - (size_t)gen->params.record_size) {
                    return JUNQ_ERR_LIMIT;
                }
                total += 4u + (size_t)gen->params.record_size;
            }
        }
    }
    *out_size = total;
    return JUNQ_OK;
}

junq_status junq_storage_export(const junq_storage *storage, uint8_t *out,
                                size_t cap, size_t *out_len)
{
    size_t total = 0u;
    size_t pos = 0u;
    size_t g;
    uint32_t c;
    uint32_t s;
    uint32_t gen_count = 0u;
    junq_status status;

    if (storage == NULL || out == NULL || out_len == NULL) {
        return JUNQ_ERR_INVALID;
    }
    status = junq_storage_export_size(storage, &total);
    if (status != JUNQ_OK) {
        return status;
    }
    if (cap < total) {
        return JUNQ_ERR_LIMIT;
    }
    for (g = 0u; g < JUNQ_STORAGE_MAX_GENERATIONS; g++) {
        if (storage->generations[g].used) {
            gen_count++;
        }
    }
    out[pos++] = 'J';
    out[pos++] = 'Q';
    out[pos++] = 'S';
    out[pos++] = 'T';
    junq_storage_wr32(out + pos, JUNQ_STORAGE_EXPORT_FORMAT_VERSION);
    pos += 4u;
    junq_storage_wr32(out + pos, gen_count);
    pos += 4u;
    for (g = 0u; g < JUNQ_STORAGE_MAX_GENERATIONS; g++) {
        const junq_storage_generation *gen = &storage->generations[g];
        uint32_t record_count = 0u;

        if (!gen->used) {
            continue;
        }
        for (c = 0u; c < gen->params.column_count; c++) {
            const junq_storage_column *col = &gen->columns[c];

            if (col->slots == NULL) {
                continue;
            }
            for (s = 0u; s < gen->params.rows_per_column; s++) {
                if (col->slots[s].used) {
                    record_count++;
                }
            }
        }
        junq_storage_wr32(out + pos, gen->params.version);
        junq_storage_wr32(out + pos + 4u, gen->params.column_count);
        junq_storage_wr32(out + pos + 8u, gen->params.rows_per_column);
        junq_storage_wr32(out + pos + 12u, gen->params.record_size);
        junq_storage_wr32(out + pos + 16u, gen->params.epoch_ms);
        out[pos + 20u] = gen->params.pow_params_id;
        out[pos + 21u] = gen->params.min_pow_difficulty;
        out[pos + 22u] = gen->params.max_pow_difficulty;
        out[pos + 23u] = 0u;
        junq_storage_wr64(out + pos + 24u, gen->params.max_age_ms);
        junq_storage_wr64(out + pos + 32u, gen->params.future_skew_ms);
        junq_storage_wr64(out + pos + 40u, gen->params.value_decay_ms);
        junq_storage_wr64(out + pos + 48u, gen->params.value_scale);
        junq_storage_wr32(out + pos + 56u, record_count);
        pos += JUNQ_STORAGE_EXPORT_GEN_HEADER;
        for (c = 0u; c < gen->params.column_count; c++) {
            const junq_storage_column *col = &gen->columns[c];

            if (col->slots == NULL) {
                continue;
            }
            for (s = 0u; s < gen->params.rows_per_column; s++) {
                if (!col->slots[s].used) {
                    continue;
                }
                junq_storage_wr32(out + pos, c);
                pos += 4u;
                memcpy(out + pos, col->slots[s].record,
                       gen->params.record_size);
                pos += gen->params.record_size;
            }
        }
    }
    *out_len = pos;
    return JUNQ_OK;
}

junq_storage *junq_storage_import(const uint8_t *data, size_t len)
{
    junq_storage *storage = NULL;
    size_t pos = 0u;
    uint32_t format_version;
    uint32_t gen_count;
    uint32_t g;

    if (data == NULL || len < JUNQ_STORAGE_EXPORT_HEADER ||
        data[0] != 'J' || data[1] != 'Q' || data[2] != 'S' ||
        data[3] != 'T') {
        return NULL;
    }
    format_version = junq_storage_rd32(data + 4u);
    gen_count = junq_storage_rd32(data + 8u);
    if (format_version != JUNQ_STORAGE_EXPORT_FORMAT_VERSION ||
        gen_count == 0u || gen_count > JUNQ_STORAGE_MAX_GENERATIONS) {
        return NULL;
    }
    pos = JUNQ_STORAGE_EXPORT_HEADER;
    for (g = 0u; g < gen_count; g++) {
        junq_storage_params params;
        uint32_t record_count;
        uint32_t r;
        junq_storage_generation *gen;
        uint32_t s;
        junq_status status;

        if (len - pos < JUNQ_STORAGE_EXPORT_GEN_HEADER) {
            goto fail;
        }
        memset(&params, 0, sizeof(params));
        params.version = junq_storage_rd32(data + pos);
        params.column_count = junq_storage_rd32(data + pos + 4u);
        params.rows_per_column = junq_storage_rd32(data + pos + 8u);
        params.record_size = junq_storage_rd32(data + pos + 12u);
        params.epoch_ms = junq_storage_rd32(data + pos + 16u);
        params.pow_params_id = data[pos + 20u];
        params.min_pow_difficulty = data[pos + 21u];
        params.max_pow_difficulty = data[pos + 22u];
        params.max_age_ms = junq_storage_rd64(data + pos + 24u);
        params.future_skew_ms = junq_storage_rd64(data + pos + 32u);
        params.value_decay_ms = junq_storage_rd64(data + pos + 40u);
        params.value_scale = junq_storage_rd64(data + pos + 48u);
        record_count = junq_storage_rd32(data + pos + 56u);
        if (data[pos + 23u] != 0u) {
            goto fail;
        }
        pos += JUNQ_STORAGE_EXPORT_GEN_HEADER;
        status = junq_storage_params_validate(&params);
        if (status != JUNQ_OK ||
            (uint64_t)record_count >
                (uint64_t)params.column_count * params.rows_per_column ||
            (uint64_t)record_count *
                    (4u + (uint64_t)params.record_size) >
                (uint64_t)(len - pos)) {
            goto fail;
        }
        if (storage == NULL) {
            storage = junq_storage_new(&params);
        } else if (junq_storage_add_generation(storage, &params) !=
                   JUNQ_OK) {
            goto fail;
        }
        if (storage == NULL) {
            goto fail;
        }
        gen = junq_storage_latest_gen(storage);
        if (gen == NULL) {
            goto fail;
        }
        for (r = 0u; r < record_count; r++) {
            uint32_t column;
            const uint8_t *record;
            junq_storage_record_info info;
            uint8_t hash[JUNQ_HASH_SIZE];
            junq_storage_slot *slot = NULL;

            if (len - pos < 4u + params.record_size) {
                goto fail;
            }
            column = junq_storage_rd32(data + pos);
            pos += 4u;
            record = data + pos;
            pos += params.record_size;
            if (column >= params.column_count ||
                junq_storage_record_inspect(record, params.record_size,
                                            &info) != JUNQ_OK ||
                junq_storage_record_hash(record, params.record_size,
                                         hash) != JUNQ_OK) {
                goto fail;
            }
            if (junq_storage_column_slots(gen, column) == NULL) {
                goto fail;
            }
            {
                junq_storage_column *col = &gen->columns[column];

                for (s = 0u; s < gen->params.rows_per_column; s++) {
                    if (!col->slots[s].used) {
                        slot = &col->slots[s];
                        break;
                    }
                }
            }
            if (slot == NULL) {
                goto fail;
            }
            slot->record = (uint8_t *)malloc(params.record_size);
            if (slot->record == NULL) {
                goto fail;
            }
            memcpy(slot->record, record, params.record_size);
            slot->used = 1;
            slot->info = info;
            slot->priority = 0u;
            memcpy(slot->hash, hash, JUNQ_HASH_SIZE);
            gen->columns[column].used++;
            storage->stats.live_records++;
        }
    }
    if (pos != len) {
        goto fail;
    }
    return storage;

fail:
    junq_storage_free(storage);
    return NULL;
}
