#include "junq/storage.h"

#include <string.h>

#include "junq/crypto.h"
#include "junq/identity.h"
#include "test.h"

#define BASE_MS (1700000000000ull - (1700000000000ull % 3600000ull))
#define RECORD_SIZE 2048u

static void make_params(junq_storage_params *params, uint32_t version,
                        uint32_t columns)
{
    junq_storage_params_default(params);
    params->version = version;
    params->column_count = columns;
    params->rows_per_column = 2u;
    params->record_size = RECORD_SIZE;
    params->epoch_ms = 15000u;
    params->pow_params_id = JUNQ_POW_PARAMS_TEST;
    params->min_pow_difficulty = 1u;
    params->max_pow_difficulty = 8u;
    params->max_age_ms = 600000u;
    params->future_skew_ms = 1000u;
    params->value_decay_ms = 10000u;
    params->value_scale = 1024u;
}

static void make_seed_hour(uint8_t seed[JUNQ_HASH_SIZE])
{
    size_t i;

    for (i = 0u; i < JUNQ_HASH_SIZE; i++) {
        seed[i] = (uint8_t)(0x30u + i);
    }
}

static junq_status seal_record(const junq_storage_params *params,
                               const uint8_t seed[JUNQ_HASH_SIZE],
                               uint64_t created_at_ms, uint8_t diff,
                               const junq_identity *recipient,
                               const uint8_t *payload, size_t payload_len,
                               uint8_t record[RECORD_SIZE])
{
    size_t len = 0u;
    junq_status status;

    status = junq_storage_record_seal(
        params, seed, created_at_ms, diff, 0u, recipient->kem_pk, payload,
        payload_len, record, RECORD_SIZE, &len);
    if (status == JUNQ_OK && len != params->record_size) {
        return JUNQ_ERR_STATE;
    }
    return status;
}

static void test_params_columns_and_record(void)
{
    junq_storage_params params;
    junq_storage_params defaults;
    junq_storage_record_info info;
    junq_identity recipient;
    junq_identity wrong;
    uint8_t seed[JUNQ_HASH_SIZE];
    uint8_t other_seed[JUNQ_HASH_SIZE];
    uint8_t salt_a[] = "salt-a";
    uint8_t record[RECORD_SIZE];
    uint8_t record2[RECORD_SIZE];
    uint8_t opened[64];
    size_t opened_len = 0u;
    uint32_t col_salt = 0u;
    uint32_t col_salt2 = 0u;
    uint32_t col_other = 0u;
    uint32_t col_pk = 0u;
    uint64_t seed_epoch = 0u;
    static const uint8_t payload[] = "blind-storage-payload";

    memset(&recipient, 0, sizeof(recipient));
    memset(&wrong, 0, sizeof(wrong));
    make_seed_hour(seed);
    memcpy(other_seed, seed, sizeof(seed));
    other_seed[0] ^= 0x01u;
    JUNQ_TEST_CHECK_EQ(junq_crypto_init(), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_identity_generate(&recipient), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_identity_generate(&wrong), JUNQ_OK);

    junq_storage_params_default(&defaults);
    JUNQ_TEST_CHECK_EQ(junq_storage_params_validate(&defaults), JUNQ_OK);
    make_params(&params, 1u, 8u);
    JUNQ_TEST_CHECK_EQ(junq_storage_params_validate(&params), JUNQ_OK);
    params.epoch_ms = 7000u;
    JUNQ_TEST_CHECK_EQ(junq_storage_params_validate(&params),
                       JUNQ_ERR_INVALID);
    params.epoch_ms = 15000u;
    params.record_size = JUNQ_STORAGE_RECORD_MIN_SIZE - 1u;
    JUNQ_TEST_CHECK_EQ(junq_storage_params_validate(&params),
                       JUNQ_ERR_INVALID);
    make_params(&params, 1u, 8u);

    JUNQ_TEST_CHECK_EQ(junq_storage_column_for_salt(
                           &params, seed, salt_a, sizeof(salt_a) - 1u,
                           &col_salt),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_storage_column_for_salt(
                           &params, seed, salt_a, sizeof(salt_a) - 1u,
                           &col_salt2),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(col_salt, col_salt2);
    JUNQ_TEST_CHECK(col_salt < params.column_count);
    JUNQ_TEST_CHECK_EQ(junq_storage_column_for_salt(
                           &params, other_seed, salt_a, sizeof(salt_a) - 1u,
                           &col_other),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_storage_column_for_pk(
                           &params, seed, recipient.kem_pk, &col_pk),
                       JUNQ_OK);
    JUNQ_TEST_CHECK(col_pk < params.column_count);
    JUNQ_TEST_CHECK_EQ(junq_storage_column_for_salt(
                           &params, seed, NULL, 1u, &col_salt),
                       JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_storage_column_for_salt(
                           &params, seed, salt_a, 0u, &col_salt),
                       JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_storage_column_for_salt(
                           &params, seed, salt_a, JUNQ_STORAGE_SALT_MAX + 1u,
                           &col_salt),
                       JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_storage_column_for_pk(
                           &params, seed, NULL, &col_pk),
                       JUNQ_ERR_INVALID);
    (void)col_other;

    JUNQ_TEST_CHECK_EQ(junq_storage_hour_seed_epoch(&params,
                                                    BASE_MS + 12345u,
                                                    &seed_epoch),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(seed_epoch, (BASE_MS / 15000ull));
    JUNQ_TEST_CHECK_EQ(junq_storage_hour_seed_epoch(
                           &params, BASE_MS + 3600000u, &seed_epoch),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(seed_epoch, (BASE_MS / 15000ull) + 240u);

    JUNQ_TEST_CHECK_EQ(seal_record(&params, seed, BASE_MS + 1000u, 1u,
                                   &recipient, payload, sizeof(payload) - 1u,
                                   record),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_storage_record_inspect(record, RECORD_SIZE,
                                                   &info),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(info.pow_params_id, JUNQ_POW_PARAMS_TEST);
    JUNQ_TEST_CHECK_EQ(info.pow_difficulty_bits, 1u);
    JUNQ_TEST_CHECK_EQ(info.flags, 0u);
    JUNQ_TEST_CHECK_EQ(info.pow_seed_epoch, BASE_MS / 15000ull);
    JUNQ_TEST_CHECK_EQ(info.created_at_ms, BASE_MS + 1000u);
    JUNQ_TEST_CHECK_EQ(junq_storage_record_verify_pow(record, RECORD_SIZE,
                                                      seed),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_storage_record_verify_pow(record, RECORD_SIZE,
                                                      other_seed),
                       JUNQ_ERR_POW);
    JUNQ_TEST_CHECK_EQ(junq_storage_record_open(
                           &recipient, record, RECORD_SIZE, opened,
                           sizeof(opened), &opened_len, NULL),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(opened_len, sizeof(payload) - 1u);
    JUNQ_TEST_CHECK(memcmp(opened, payload, sizeof(payload) - 1u) == 0);
    opened_len = 0u;
    JUNQ_TEST_CHECK_EQ(junq_storage_record_open(
                           &wrong, record, RECORD_SIZE, opened,
                           sizeof(opened), &opened_len, NULL),
                       JUNQ_ERR_CRYPTO);
    opened_len = 0u;
    JUNQ_TEST_CHECK_EQ(junq_storage_record_open(
                           &recipient, record, RECORD_SIZE, opened, 3u,
                           &opened_len, NULL),
                       JUNQ_ERR_LIMIT);
    JUNQ_TEST_CHECK_EQ(junq_storage_record_open(
                           &recipient, record, RECORD_SIZE - 1u, opened,
                           sizeof(opened), &opened_len, NULL),
                       JUNQ_ERR_CRYPTO);

    /* Tampering ciphertext breaks AEAD and PoW subject; tampering pow fields
     * keeps AEAD open but fails PoW verification. */
    memcpy(record2, record, RECORD_SIZE);
    record2[RECORD_SIZE - 1u] ^= 0x01u;
    JUNQ_TEST_CHECK_EQ(junq_storage_record_open(
                           &recipient, record2, RECORD_SIZE, opened,
                           sizeof(opened), &opened_len, NULL),
                       JUNQ_ERR_CRYPTO);
    JUNQ_TEST_CHECK_EQ(junq_storage_record_verify_pow(record2, RECORD_SIZE,
                                                      seed),
                       JUNQ_ERR_POW);
    memcpy(record2, record, RECORD_SIZE);
    record2[JUNQ_STORAGE_RECORD_OFF_POW_NONCE] ^= 0x01u;
    JUNQ_TEST_CHECK_EQ(junq_storage_record_verify_pow(record2, RECORD_SIZE,
                                                      seed),
                       JUNQ_ERR_POW);
    JUNQ_TEST_CHECK_EQ(junq_storage_record_open(
                           &recipient, record2, RECORD_SIZE, opened,
                           sizeof(opened), &opened_len, NULL),
                       JUNQ_OK);

    record2[0] = 'X';
    JUNQ_TEST_CHECK_EQ(junq_storage_record_inspect(record2, RECORD_SIZE,
                                                   &info),
                       JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_storage_record_seal(
                           &params, seed, BASE_MS + 1000u, 1u, 0u,
                           recipient.kem_pk, opened,
                           JUNQ_STORAGE_RECORD_PLAINTEXT_MAX, record,
                           RECORD_SIZE, &opened_len),
                       JUNQ_ERR_LIMIT);
    JUNQ_TEST_CHECK_EQ(junq_storage_record_seal(
                           &params, seed, BASE_MS + 1000u, 1u, 0u,
                           recipient.kem_pk, payload,
                           sizeof(payload) - 1u, record,
                           RECORD_SIZE - 1u, &opened_len),
                       JUNQ_ERR_LIMIT);

    junq_identity_clear(&recipient);
    junq_identity_clear(&wrong);
}

static void test_priority_eviction_and_ttl(void)
{
    junq_storage_params params;
    junq_storage_record_info info;
    uint64_t p_new = 0u;
    uint64_t p_old = 0u;
    uint64_t p_high = 0u;
    uint8_t seed[JUNQ_HASH_SIZE];

    make_params(&params, 1u, 8u);
    make_seed_hour(seed);
    memset(&info, 0, sizeof(info));
    info.pow_difficulty_bits = 1u;
    info.created_at_ms = BASE_MS + 10000u;
    JUNQ_TEST_CHECK_EQ(junq_storage_record_priority(&params, &info,
                                                    BASE_MS + 10000u,
                                                    &p_new),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_storage_record_priority(
                           &params, &info, BASE_MS + 10000u +
                                                 params.value_decay_ms,
                           &p_old),
                       JUNQ_OK);
    info.pow_difficulty_bits = 2u;
    JUNQ_TEST_CHECK_EQ(junq_storage_record_priority(
                           &params, &info, BASE_MS + 10000u, &p_high),
                       JUNQ_OK);
    JUNQ_TEST_CHECK(p_new > 0u);
    JUNQ_TEST_CHECK(p_old < p_new);
    JUNQ_TEST_CHECK(p_high > p_new);
    JUNQ_TEST_CHECK_EQ(junq_storage_record_priority(NULL, &info, 0u,
                                                    &p_new),
                       JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_storage_record_priority(&params, NULL, 0u,
                                                    &p_new),
                       JUNQ_ERR_INVALID);
}

static void test_table_put_get_eviction_generations(void)
{
    junq_storage_params params;
    junq_storage_params params2;
    junq_storage *storage;
    junq_identity recipient;
    uint8_t seed[JUNQ_HASH_SIZE];
    uint8_t wrong_seed[JUNQ_HASH_SIZE];
    uint8_t record[RECORD_SIZE];
    uint8_t record_b[RECORD_SIZE];
    uint8_t record_c[RECORD_SIZE];
    uint8_t buf[RECORD_SIZE * 4u];
    uint8_t opened[64];
    uint8_t h_got[JUNQ_HASH_SIZE];
    size_t opened_len = 0u;
    size_t count = 0u;
    size_t rec_size = 0u;
    size_t i;
    uint32_t col = 3u;
    uint32_t col2 = 0u;
    uint32_t col_pk = 0u;
    static const uint8_t payload[] = "table-record";
    const uint64_t now = BASE_MS + 2000u;

    memset(&recipient, 0, sizeof(recipient));
    make_seed_hour(seed);
    memcpy(wrong_seed, seed, sizeof(seed));
    wrong_seed[4] ^= 0x01u;
    JUNQ_TEST_CHECK_EQ(junq_crypto_init(), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_identity_generate(&recipient), JUNQ_OK);
    make_params(&params, 1u, 8u);
    storage = junq_storage_new(&params);
    JUNQ_TEST_CHECK(storage != NULL);
    if (storage == NULL) {
        junq_identity_clear(&recipient);
        return;
    }
    JUNQ_TEST_CHECK_EQ(seal_record(&params, seed, BASE_MS + 1000u, 1u,
                                   &recipient, payload, sizeof(payload) - 1u,
                                   record),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_storage_put(storage, col, record, RECORD_SIZE,
                                        seed, now),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_storage_column_count(storage, 0u, col), 1u);
    JUNQ_TEST_CHECK_EQ(junq_storage_put(storage, col, record, RECORD_SIZE,
                                        seed, now),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_storage_column_count(storage, 0u, col), 1u);
    JUNQ_TEST_CHECK(junq_storage_stats_get(storage)->duplicates == 1u);
    JUNQ_TEST_CHECK_EQ(junq_storage_put(storage, col, record, RECORD_SIZE,
                                        wrong_seed, now),
                       JUNQ_ERR_POW);
    JUNQ_TEST_CHECK_EQ(junq_storage_put(storage, col, record, RECORD_SIZE,
                                        seed, now + 700000u),
                       JUNQ_ERR_TTL);
    JUNQ_TEST_CHECK_EQ(junq_storage_get_column(storage, 0u, col, buf,
                                               sizeof(buf), &count,
                                               &rec_size),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(count, 1u);
    JUNQ_TEST_CHECK_EQ(rec_size, RECORD_SIZE);
    JUNQ_TEST_CHECK(memcmp(buf, record, RECORD_SIZE) == 0);
    JUNQ_TEST_CHECK_EQ(junq_storage_record_open(
                           &recipient, buf, RECORD_SIZE, opened,
                           sizeof(opened), &opened_len, NULL),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(opened_len, sizeof(payload) - 1u);
    JUNQ_TEST_CHECK(memcmp(opened, payload, sizeof(payload) - 1u) == 0);
    JUNQ_TEST_CHECK_EQ(junq_storage_get_column(
                           storage, 0u, col, buf, 10u, &count, &rec_size),
                       JUNQ_ERR_LIMIT);
    JUNQ_TEST_CHECK_EQ(junq_storage_get_column(
                           storage, 99u, col, buf, sizeof(buf), &count,
                           &rec_size),
                       JUNQ_ERR_NOT_FOUND);

    /* Fill column with a higher-value record; capacity 2. */
    JUNQ_TEST_CHECK_EQ(seal_record(&params, seed, BASE_MS + 1100u, 2u,
                                   &recipient, payload, sizeof(payload) - 1u,
                                   record_b),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_storage_put(storage, col, record_b, RECORD_SIZE,
                                        seed, now),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_storage_column_count(storage, 0u, col), 2u);
    JUNQ_TEST_CHECK_EQ(seal_record(&params, seed, BASE_MS + 1200u, 0u,
                                   &recipient, payload, sizeof(payload) - 1u,
                                   record_c),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_storage_put(storage, col, record_c, RECORD_SIZE,
                                        seed, now),
                       JUNQ_ERR_POW);
    JUNQ_TEST_CHECK_EQ(seal_record(&params, seed, BASE_MS + 1200u, 3u,
                                   &recipient, payload, sizeof(payload) - 1u,
                                   record_c),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_storage_put(storage, col, record_c, RECORD_SIZE,
                                        seed, now),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_storage_column_count(storage, 0u, col), 2u);
    JUNQ_TEST_CHECK(junq_storage_stats_get(storage)->evicted >= 1u);
    JUNQ_TEST_CHECK_EQ(junq_storage_get_column(storage, 0u, col, buf,
                                               sizeof(buf), &count,
                                               &rec_size),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(count, 2u);
    {
        int have_b = 0;
        int have_c = 0;

        for (i = 0u; i < count; i++) {
            junq_storage_record_info got_info;

            JUNQ_TEST_CHECK_EQ(junq_storage_record_inspect(
                                   buf + i * RECORD_SIZE, RECORD_SIZE,
                                   &got_info),
                               JUNQ_OK);
            if (got_info.pow_difficulty_bits == 2u) {
                have_b = 1;
            }
            if (got_info.pow_difficulty_bits == 3u) {
                have_c = 1;
            }
        }
        JUNQ_TEST_CHECK(have_b && have_c);
    }

    /* Tie-break: equal priority keeps lexicographically smaller hashes. */
    {
        junq_storage_params tie_params;
        junq_storage *tie;

        make_params(&tie_params, 1u, 4u);
        tie = junq_storage_new(&tie_params);
        JUNQ_TEST_CHECK(tie != NULL);
        if (tie != NULL) {
            uint8_t records[3][RECORD_SIZE];
            uint8_t hashes[3][JUNQ_HASH_SIZE];
            uint8_t best1[JUNQ_HASH_SIZE];
            uint8_t best2[JUNQ_HASH_SIZE];
            size_t j;

            for (j = 0u; j < 3u; j++) {
                uint8_t payload_j[1];

                payload_j[0] = (uint8_t)(0x40u + j);
                JUNQ_TEST_CHECK_EQ(seal_record(
                                       &tie_params, seed, BASE_MS + 1000u,
                                       1u, &recipient, payload_j, 1u,
                                       records[j]),
                                   JUNQ_OK);
                JUNQ_TEST_CHECK_EQ(junq_storage_record_hash(
                                       records[j], RECORD_SIZE, hashes[j]),
                                   JUNQ_OK);
            }
            best1[0] = 0u;
            best2[0] = 0u;
            for (j = 0u; j < 3u; j++) {
                if (best1[0] == 0u ||
                    memcmp(hashes[j], best1, JUNQ_HASH_SIZE) < 0) {
                    memcpy(best2, best1, JUNQ_HASH_SIZE);
                    memcpy(best1, hashes[j], JUNQ_HASH_SIZE);
                } else if (best2[0] == 0u ||
                           memcmp(hashes[j], best2, JUNQ_HASH_SIZE) < 0) {
                    memcpy(best2, hashes[j], JUNQ_HASH_SIZE);
                }
            }
            for (j = 0u; j < 3u; j++) {
                (void)junq_storage_put(tie, 0u, records[j], RECORD_SIZE,
                                       seed, now);
            }
            JUNQ_TEST_CHECK_EQ(junq_storage_column_count(tie, 0u, 0u), 2u);
            JUNQ_TEST_CHECK_EQ(junq_storage_get_column(
                                   tie, 0u, 0u, buf, sizeof(buf), &count,
                                   &rec_size),
                               JUNQ_OK);
            JUNQ_TEST_CHECK_EQ(count, 2u);
            if (count == 2u) {
                JUNQ_TEST_CHECK_EQ(junq_storage_record_hash(
                                       buf, RECORD_SIZE, h_got),
                                   JUNQ_OK);
                JUNQ_TEST_CHECK(memcmp(h_got, best1, JUNQ_HASH_SIZE) == 0 ||
                                memcmp(h_got, best2, JUNQ_HASH_SIZE) == 0);
                JUNQ_TEST_CHECK_EQ(junq_storage_record_hash(
                                       buf + RECORD_SIZE, RECORD_SIZE,
                                       h_got),
                                   JUNQ_OK);
                JUNQ_TEST_CHECK(memcmp(h_got, best1, JUNQ_HASH_SIZE) == 0 ||
                                memcmp(h_got, best2, JUNQ_HASH_SIZE) == 0);
                JUNQ_TEST_CHECK(memcmp(buf, buf + RECORD_SIZE,
                                       RECORD_SIZE) != 0);
            }
        }
        junq_storage_free(tie);
    }

    /* Generation change: old C columns stay readable; new puts use latest. */
    params2 = params;
    params2.version = 2u;
    params2.column_count = 16u;
    JUNQ_TEST_CHECK_EQ(junq_storage_add_generation(storage, &params2),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_storage_add_generation(storage, &params2),
                       JUNQ_ERR_STATE);
    JUNQ_TEST_CHECK_EQ(junq_storage_column_for_salt(
                           &params2, seed, (const uint8_t *)"salt",
                           4u, &col2),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_storage_put(storage, col2, record_c,
                                        RECORD_SIZE, seed, now),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_storage_get_column(storage, 1u, col, buf,
                                               sizeof(buf), &count,
                                               &rec_size),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(count, 2u);
    JUNQ_TEST_CHECK_EQ(junq_storage_get_column(storage, 2u, col2, buf,
                                               sizeof(buf), &count,
                                               &rec_size),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(count, 1u);
    JUNQ_TEST_CHECK_EQ(junq_storage_get_column(
                           storage, 2u,
                           (col == col2) ? (uint32_t)((col + 1u) % 16u)
                                         : col,
                           buf, sizeof(buf), &count, &rec_size),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(count, 0u);
    JUNQ_TEST_CHECK_EQ(junq_storage_column_count(storage, 1u, col), 2u);
    JUNQ_TEST_CHECK_EQ(junq_storage_column_count(storage, 2u, col2), 1u);
    JUNQ_TEST_CHECK_EQ(junq_storage_add_generation(
                           storage, &(junq_storage_params){0}),
                       JUNQ_ERR_INVALID);

    /* Cleanup removes expired records across generations. */
    JUNQ_TEST_CHECK_EQ(junq_storage_cleanup(storage, now + 1u), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_storage_column_count(storage, 1u, col), 2u);
    JUNQ_TEST_CHECK_EQ(junq_storage_cleanup(storage, now + 700000u),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_storage_column_count(storage, 1u, col), 0u);
    JUNQ_TEST_CHECK_EQ(junq_storage_column_count(storage, 2u, col2), 0u);
    JUNQ_TEST_CHECK(junq_storage_stats_get(storage)->expired >= 3u);
    JUNQ_TEST_CHECK_EQ(junq_storage_stats_get(storage)->live_records, 0u);

    /* First-contact fallback column helper is deterministic. */
    JUNQ_TEST_CHECK_EQ(junq_storage_column_for_pk(
                           &params, seed, recipient.kem_pk, &col_pk),
                       JUNQ_OK);
    JUNQ_TEST_CHECK(col_pk < params.column_count);
    JUNQ_TEST_CHECK_EQ(junq_storage_get_column(storage, 0u, 99999u, buf,
                                               sizeof(buf), &count,
                                               &rec_size),
                       JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_storage_put(storage, 16u, record_c,
                                        RECORD_SIZE, seed, now),
                       JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_storage_put(NULL, 0u, record, RECORD_SIZE,
                                        seed, now),
                       JUNQ_ERR_INVALID);
    junq_storage_free(storage);

    junq_identity_clear(&recipient);
}

int main(void)
{
    test_params_columns_and_record();
    test_priority_eviction_and_ttl();
    test_table_put_get_eviction_generations();
    return junq_test_finish("test_storage");
}
