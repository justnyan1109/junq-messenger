#include "junq/bs_sync.h"

#include <string.h>

#include "junq/beacon.h"
#include "junq/crypto.h"
#include "junq/identity.h"
#include "test.h"

#define RECORD_SIZE 2048u
#define BASE_MS 0u
#define NOW_MS 15000u

static junq_node_id make_id(uint8_t tag)
{
    junq_node_id id = {{0u}};

    id.bytes[0] = 0xC2u;
    id.bytes[31] = tag;
    return id;
}

static void make_params(junq_storage_params *params, uint32_t rows,
                        uint32_t columns, uint32_t version)
{
    junq_storage_params_default(params);
    params->version = version;
    params->column_count = columns;
    params->rows_per_column = rows;
    params->record_size = RECORD_SIZE;
    params->epoch_ms = 15000u;
    params->pow_params_id = JUNQ_POW_PARAMS_TEST;
    params->min_pow_difficulty = 1u;
    params->max_pow_difficulty = 8u;
    params->max_age_ms = 7200000u;
    params->future_skew_ms = 2000u;
    params->value_decay_ms = 10000u;
    params->value_scale = 1024u;
}

static junq_status seal_one(const junq_storage_params *params,
                            const uint8_t seed[JUNQ_HASH_SIZE],
                            uint64_t created_at_ms, uint8_t diff,
                            uint8_t payload_byte,
                            const junq_identity *recipient,
                            uint8_t record[RECORD_SIZE])
{
    size_t len = 0u;

    return junq_storage_record_seal(
        params, seed, created_at_ms, diff, 0u, recipient->kem_pk,
        &payload_byte, 1u, record, RECORD_SIZE, &len);
}

static int column_diffs(const junq_storage *storage, uint32_t column,
                        uint8_t *out_diffs, size_t max)
{
    size_t count = junq_storage_column_count(storage, 0u, column);
    size_t i;

    if (count > max) {
        count = max;
    }
    for (i = 0u; i < count; i++) {
        uint8_t record[RECORD_SIZE];
        size_t len = 0u;
        junq_storage_record_info info;

        if (junq_storage_record_get(storage, 0u, column, i, record,
                                    sizeof(record), &len) != JUNQ_OK ||
            junq_storage_record_inspect(record, len, &info) != JUNQ_OK) {
            return -1;
        }
        out_diffs[i] = info.pow_difficulty_bits;
    }
    return (int)count;
}

int main(void)
{
    junq_node_id id = make_id(1u);
    junq_identity recipient;
    junq_beacon_config bc;
    junq_beacon *beacon = NULL;
    junq_storage_params params_a;
    junq_storage_params params_b;
    junq_storage *local = NULL;
    junq_storage *remote = NULL;
    junq_bs_sync_stats stats;
    uint8_t seed_hour[JUNQ_HASH_SIZE];
    uint8_t record[RECORD_SIZE];
    uint8_t diffs[8];
    int fallback = -1;
    int count;
    size_t i;

    memset(&recipient, 0, sizeof(recipient));
    memset(&stats, 0, sizeof(stats));
    JUNQ_TEST_CHECK_EQ(junq_crypto_init(), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_identity_generate(&recipient), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_beacon_config_default(&id, &bc), JUNQ_OK);
    bc.identity = &recipient;
    bc.epoch_ms = 15000u;
    bc.threshold = 1u;
    bc.max_participants = 1u;
    beacon = junq_beacon_new(&bc, NULL, NULL);
    JUNQ_TEST_CHECK(beacon != NULL);
    if (beacon == NULL) {
        goto cleanup;
    }
    JUNQ_TEST_CHECK_EQ(junq_beacon_tick(beacon, BASE_MS), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_beacon_tick(beacon, 7500u), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_beacon_tick(beacon, 15000u), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_beacon_seed_for_epoch(beacon, 0u, seed_hour,
                                                  &fallback),
                       JUNQ_OK);

    make_params(&params_a, 2u, 4u, 1u);
    make_params(&params_b, 4u, 4u, 1u);
    local = junq_storage_new(&params_a);
    remote = junq_storage_new(&params_b);
    JUNQ_TEST_CHECK(local != NULL && remote != NULL);
    if (local == NULL || remote == NULL) {
        goto cleanup;
    }
    /* Remote (larger) starts with lower-value records 1..4. */
    for (i = 1u; i <= 4u; i++) {
        JUNQ_TEST_CHECK_EQ(seal_one(&params_b, seed_hour, 1000u,
                                    (uint8_t)i, (uint8_t)i, &recipient,
                                    record),
                           JUNQ_OK);
        JUNQ_TEST_CHECK_EQ(junq_storage_put(remote, 0u, record,
                                            RECORD_SIZE, seed_hour, NOW_MS),
                           JUNQ_OK);
    }
    /* Local (small) starts with higher-value records 5,6. */
    for (i = 5u; i <= 6u; i++) {
        JUNQ_TEST_CHECK_EQ(seal_one(&params_a, seed_hour, 1000u,
                                    (uint8_t)i, (uint8_t)i, &recipient,
                                    record),
                           JUNQ_OK);
        JUNQ_TEST_CHECK_EQ(junq_storage_put(local, 0u, record,
                                            RECORD_SIZE, seed_hour, NOW_MS),
                           JUNQ_OK);
    }
    count = column_diffs(local, 0u, diffs, sizeof(diffs));
    JUNQ_TEST_CHECK_EQ(count, 2);
    /* Pull from remote into full small local: all lower-value rejected. */
    JUNQ_TEST_CHECK_EQ(junq_bs_sync_pull(local, remote, beacon, NOW_MS,
                                         &stats),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(stats.columns, 4u);
    JUNQ_TEST_CHECK_EQ(stats.remote_records, 4u);
    JUNQ_TEST_CHECK_EQ(stats.inserted, 0u);
    JUNQ_TEST_CHECK_EQ(stats.rejected, 4u);
    count = column_diffs(local, 0u, diffs, sizeof(diffs));
    JUNQ_TEST_CHECK_EQ(count, 2);
    {
        int have5 = 0;
        int have6 = 0;

        for (i = 0u; i < (size_t)count; i++) {
            if (diffs[i] == 5u) {
                have5 = 1;
            }
            if (diffs[i] == 6u) {
                have6 = 1;
            }
        }
        JUNQ_TEST_CHECK(have5 && have6);
    }

    /* Pull local's high-value records into larger remote: evicts 1,2. */
    JUNQ_TEST_CHECK_EQ(junq_bs_sync_pull(remote, local, beacon, NOW_MS,
                                         &stats),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(stats.remote_records, 2u);
    JUNQ_TEST_CHECK_EQ(stats.inserted, 2u);
    JUNQ_TEST_CHECK_EQ(junq_storage_column_count(remote, 0u, 0u), 4u);
    count = column_diffs(remote, 0u, diffs, sizeof(diffs));
    JUNQ_TEST_CHECK_EQ(count, 4);
    {
        int mask = 0;

        for (i = 0u; i < (size_t)count; i++) {
            if (diffs[i] >= 3u && diffs[i] <= 6u) {
                mask |= 1 << diffs[i];
            }
        }
        JUNQ_TEST_CHECK_EQ(mask, (1 << 3) | (1 << 4) | (1 << 5) | (1 << 6));
    }

    /* Repeat sync: duplicates skipped, small rejects low-value again. */
    JUNQ_TEST_CHECK_EQ(junq_bs_sync_pull(local, remote, beacon, NOW_MS,
                                         &stats),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(stats.duplicates, 2u);
    JUNQ_TEST_CHECK_EQ(stats.missing, 2u);
    JUNQ_TEST_CHECK_EQ(stats.rejected, 2u);
    JUNQ_TEST_CHECK_EQ(junq_bs_sync_pull(remote, local, beacon, NOW_MS,
                                         &stats),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(stats.inserted, 0u);
    JUNQ_TEST_CHECK_EQ(stats.duplicates, 2u);

    /* Mismatched version/column_count/record_size is rejected. */
    {
        junq_storage_params p2;
        junq_storage *other;

        make_params(&p2, 2u, 8u, 1u);
        other = junq_storage_new(&p2);
        JUNQ_TEST_CHECK(other != NULL);
        if (other != NULL) {
            JUNQ_TEST_CHECK_EQ(junq_bs_sync_pull(local, other, beacon,
                                                 NOW_MS, NULL),
                               JUNQ_ERR_STATE);
            junq_storage_free(other);
        }
        make_params(&p2, 2u, 4u, 2u);
        other = junq_storage_new(&p2);
        JUNQ_TEST_CHECK(other != NULL);
        if (other != NULL) {
            JUNQ_TEST_CHECK_EQ(junq_bs_sync_pull(local, other, beacon,
                                                 NOW_MS, NULL),
                               JUNQ_ERR_STATE);
            junq_storage_free(other);
        }
    }

    /* Record from an epoch missing in local beacon history is rejected. */
    {
        junq_storage_params p_unknown;
        junq_storage *unknown;
        uint8_t seed_other[JUNQ_HASH_SIZE];

        make_params(&p_unknown, 4u, 4u, 1u);
        unknown = junq_storage_new(&p_unknown);
        JUNQ_TEST_CHECK(unknown != NULL);
        if (unknown != NULL) {
            memset(seed_other, 0x77, sizeof(seed_other));
            JUNQ_TEST_CHECK_EQ(seal_one(&p_unknown, seed_other,
                                        3601000u, 2u, 9u, &recipient,
                                        record),
                               JUNQ_OK);
            JUNQ_TEST_CHECK_EQ(junq_storage_put(unknown, 0u, record,
                                                RECORD_SIZE, seed_other,
                                                3602000u),
                               JUNQ_OK);
            JUNQ_TEST_CHECK_EQ(junq_bs_sync_pull(local, unknown, beacon,
                                                 3602000u, &stats),
                               JUNQ_OK);
            JUNQ_TEST_CHECK_EQ(stats.remote_records, 1u);
            JUNQ_TEST_CHECK_EQ(stats.rejected, 1u);
            junq_storage_free(unknown);
        }
    }

    JUNQ_TEST_CHECK_EQ(junq_bs_sync_pull(NULL, remote, beacon, NOW_MS, NULL),
                       JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_bs_sync_pull(local, NULL, beacon, NOW_MS, NULL),
                       JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_bs_sync_pull(local, remote, NULL, NOW_MS, NULL),
                       JUNQ_ERR_INVALID);

cleanup:
    junq_storage_free(local);
    junq_storage_free(remote);
    junq_beacon_free(beacon);
    junq_identity_clear(&recipient);
    return junq_test_finish("test_bs_sync");
}
