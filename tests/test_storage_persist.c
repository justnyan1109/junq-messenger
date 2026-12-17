#include "junq/storage.h"

#include <string.h>

#include "junq/beacon.h"
#include "junq/crypto.h"
#include "junq/identity.h"
#include "test.h"

#define RECORD_SIZE 2048u
#define EXPORT_CAP 65536u

static junq_node_id make_id(uint8_t tag)
{
    junq_node_id id = {{0u}};

    id.bytes[0] = 0xE4u;
    id.bytes[31] = tag;
    return id;
}

static void make_params(junq_storage_params *params, uint32_t version,
                        uint32_t columns, uint32_t rows)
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
    params->max_age_ms = 600000u;
    params->future_skew_ms = 2000u;
    params->value_decay_ms = 10000u;
    params->value_scale = 1024u;
}

int main(void)
{
    junq_node_id id = make_id(1u);
    junq_identity recipient;
    junq_beacon_config bc;
    junq_beacon *beacon = NULL;
    junq_storage_params p1;
    junq_storage_params p2;
    junq_storage *storage = NULL;
    junq_storage *loaded = NULL;
    uint8_t seed[JUNQ_HASH_SIZE];
    uint8_t record[RECORD_SIZE];
    uint8_t export_buf[EXPORT_CAP];
    uint8_t col_buf[RECORD_SIZE * 4u];
    size_t record_len = 0u;
    size_t export_len = 0u;
    size_t count = 0u;
    size_t rec_size = 0u;
    uint32_t col1 = 1u;
    uint32_t col2 = 2u;
    int fallback = -1;
    size_t i;

    memset(&recipient, 0, sizeof(recipient));
    for (i = 0u; i < sizeof(seed); i++) {
        seed[i] = (uint8_t)(0x40u + i);
    }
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
    JUNQ_TEST_CHECK_EQ(junq_beacon_tick(beacon, 0u), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_beacon_tick(beacon, 7500u), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_beacon_tick(beacon, 15000u), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_beacon_seed_for_epoch(beacon, 0u, seed,
                                                  &fallback),
                       JUNQ_OK);

    make_params(&p1, 1u, 4u, 2u);
    make_params(&p2, 2u, 8u, 2u);
    storage = junq_storage_new(&p1);
    JUNQ_TEST_CHECK(storage != NULL);
    if (storage == NULL) {
        goto cleanup;
    }
    JUNQ_TEST_CHECK_EQ(junq_storage_record_seal(
                           &p1, seed, 1000u, 1u, 0u, recipient.kem_pk,
                           (const uint8_t *)"first", 5u, record,
                           sizeof(record), &record_len),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_storage_put(storage, col1, record, RECORD_SIZE,
                                        seed, 15000u),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_storage_add_generation(storage, &p2), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_storage_record_seal(
                           &p2, seed, 2000u, 2u, 0u, recipient.kem_pk,
                           (const uint8_t *)"second", 6u, record,
                           sizeof(record), &record_len),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_storage_put(storage, col2, record, RECORD_SIZE,
                                        seed, 15000u),
                       JUNQ_OK);

    JUNQ_TEST_CHECK_EQ(junq_storage_export(NULL, export_buf,
                                           sizeof(export_buf), &export_len),
                       JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_storage_export(storage, export_buf, 8u,
                                           &export_len),
                       JUNQ_ERR_LIMIT);
    JUNQ_TEST_CHECK_EQ(junq_storage_export(storage, export_buf,
                                           sizeof(export_buf), &export_len),
                       JUNQ_OK);
    JUNQ_TEST_CHECK(export_len > 2u * RECORD_SIZE);
    JUNQ_TEST_CHECK(memcmp(export_buf, "JQST", 4u) == 0);

    loaded = junq_storage_import(export_buf, export_len);
    JUNQ_TEST_CHECK(loaded != NULL);
    if (loaded != NULL) {
        junq_storage_params got;

        JUNQ_TEST_CHECK_EQ(junq_storage_generation_params(loaded, 1u, &got),
                           JUNQ_OK);
        JUNQ_TEST_CHECK_EQ(got.column_count, 4u);
        JUNQ_TEST_CHECK_EQ(got.version, 1u);
        JUNQ_TEST_CHECK_EQ(junq_storage_generation_params(loaded, 2u, &got),
                           JUNQ_OK);
        JUNQ_TEST_CHECK_EQ(got.column_count, 8u);
        JUNQ_TEST_CHECK_EQ(got.version, 2u);
        JUNQ_TEST_CHECK_EQ(junq_storage_column_count(loaded, 1u, col1), 1u);
        JUNQ_TEST_CHECK_EQ(junq_storage_column_count(loaded, 2u, col2), 1u);
        JUNQ_TEST_CHECK_EQ(junq_storage_get_column(
                               loaded, 1u, col1, col_buf, sizeof(col_buf),
                               &count, &rec_size),
                           JUNQ_OK);
        JUNQ_TEST_CHECK_EQ(count, 1u);
        JUNQ_TEST_CHECK_EQ(rec_size, RECORD_SIZE);
        {
            uint8_t opened[32];
            size_t opened_len = 0u;

            JUNQ_TEST_CHECK_EQ(junq_storage_record_open(
                                   &recipient, col_buf, RECORD_SIZE, opened,
                                   sizeof(opened), &opened_len, NULL),
                               JUNQ_OK);
            JUNQ_TEST_CHECK_EQ(opened_len, 5u);
            JUNQ_TEST_CHECK(memcmp(opened, "first", 5u) == 0);
        }
        JUNQ_TEST_CHECK_EQ(junq_storage_get_column(
                               loaded, 2u, col2, col_buf, sizeof(col_buf),
                               &count, &rec_size),
                           JUNQ_OK);
        JUNQ_TEST_CHECK_EQ(count, 1u);
        {
            uint8_t opened[32];
            size_t opened_len = 0u;

            JUNQ_TEST_CHECK_EQ(junq_storage_record_open(
                                   &recipient, col_buf, RECORD_SIZE, opened,
                                   sizeof(opened), &opened_len, NULL),
                               JUNQ_OK);
            JUNQ_TEST_CHECK_EQ(opened_len, 6u);
            JUNQ_TEST_CHECK(memcmp(opened, "second", 6u) == 0);
        }
        /* Re-export is byte-identical (deterministic serialization). */
        {
            uint8_t export2[EXPORT_CAP];
            size_t export2_len = 0u;

            JUNQ_TEST_CHECK_EQ(junq_storage_export(
                                   loaded, export2, sizeof(export2),
                                   &export2_len),
                               JUNQ_OK);
            JUNQ_TEST_CHECK_EQ(export2_len, export_len);
            JUNQ_TEST_CHECK(memcmp(export2, export_buf, export_len) == 0);
        }
        /* Cleanup works on imported generations. */
        JUNQ_TEST_CHECK_EQ(junq_storage_cleanup(loaded, 800000u), JUNQ_OK);
        JUNQ_TEST_CHECK_EQ(junq_storage_column_count(loaded, 1u, col1), 0u);
        JUNQ_TEST_CHECK_EQ(junq_storage_column_count(loaded, 2u, col2), 0u);
    }

    /* Malformed/truncated/tampered exports are rejected. */
    JUNQ_TEST_CHECK(junq_storage_import(NULL, export_len) == NULL);
    {
        uint8_t bad[EXPORT_CAP];

        memcpy(bad, export_buf, export_len);
        bad[0] = 'X';
        JUNQ_TEST_CHECK(junq_storage_import(bad, export_len) == NULL);
        memcpy(bad, export_buf, export_len);
        bad[4] = 9u;
        JUNQ_TEST_CHECK(junq_storage_import(bad, export_len) == NULL);
        memcpy(bad, export_buf, export_len);
        bad[8] = 9u;
        JUNQ_TEST_CHECK(junq_storage_import(bad, export_len) == NULL);
        JUNQ_TEST_CHECK(junq_storage_import(export_buf, export_len - 1u) ==
                        NULL);
        JUNQ_TEST_CHECK(junq_storage_import(export_buf, export_len + 1u) ==
                        NULL);
        memcpy(bad, export_buf, export_len);
        bad[export_len - RECORD_SIZE] = 'X';
        JUNQ_TEST_CHECK(junq_storage_import(bad, export_len) == NULL);
    }

cleanup:
    junq_storage_free(loaded);
    junq_storage_free(storage);
    junq_beacon_free(beacon);
    junq_identity_clear(&recipient);
    return junq_test_finish("test_storage_persist");
}
