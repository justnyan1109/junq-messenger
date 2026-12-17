#include "junq/storage_file.h"

#include <stdio.h>
#include <string.h>

#include "junq/beacon.h"
#include "junq/crypto.h"
#include "junq/identity.h"
#include "test.h"

#define RECORD_SIZE 2048u
#define TEST_PATH "test_storage_file.jqst"

static junq_node_id make_id(uint8_t tag)
{
    junq_node_id id = {{0u}};

    id.bytes[0] = 0xE5u;
    id.bytes[31] = tag;
    return id;
}

static void make_params(junq_storage_params *params)
{
    junq_storage_params_default(params);
    params->version = 1u;
    params->column_count = 4u;
    params->rows_per_column = 2u;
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
    junq_storage_params params;
    junq_storage *storage = NULL;
    junq_storage *loaded = NULL;
    uint8_t seed[JUNQ_HASH_SIZE];
    uint8_t record[RECORD_SIZE];
    size_t record_len = 0u;
    size_t size1 = 0u;
    size_t size2 = 0u;
    size_t count = 0u;
    size_t rec_size = 0u;
    uint8_t col_buf[RECORD_SIZE * 2u];
    int fallback = -1;
    int have1 = 0;
    int have2 = 0;
    size_t i;
    FILE *bad_file;

    (void)remove(TEST_PATH);
    (void)remove(TEST_PATH ".tmp");
    memset(&recipient, 0, sizeof(recipient));
    for (i = 0u; i < sizeof(seed); i++) {
        seed[i] = (uint8_t)(0x50u + i);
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

    make_params(&params);
    storage = junq_storage_new(&params);
    JUNQ_TEST_CHECK(storage != NULL);
    if (storage == NULL) {
        goto cleanup;
    }
    JUNQ_TEST_CHECK_EQ(junq_storage_record_seal(
                           &params, seed, 1000u, 1u, 0u, recipient.kem_pk,
                           (const uint8_t *)"file-one", 8u, record,
                           sizeof(record), &record_len),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_storage_put(storage, 0u, record, RECORD_SIZE,
                                        seed, 15000u),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_storage_export_size(storage, &size1), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_storage_export_size(NULL, &size1),
                       JUNQ_ERR_INVALID);

    JUNQ_TEST_CHECK_EQ(junq_storage_save_file(NULL, TEST_PATH),
                       JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_storage_save_file(storage, NULL),
                       JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_storage_save_file(storage, TEST_PATH), JUNQ_OK);
    loaded = junq_storage_load_file(TEST_PATH);
    JUNQ_TEST_CHECK(loaded != NULL);
    if (loaded != NULL) {
        JUNQ_TEST_CHECK_EQ(junq_storage_get_column(
                               loaded, 0u, 0u, col_buf, sizeof(col_buf),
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
            JUNQ_TEST_CHECK_EQ(opened_len, 8u);
            JUNQ_TEST_CHECK(memcmp(opened, "file-one", 8u) == 0);
        }
        junq_storage_free(loaded);
        loaded = NULL;
    }

    /* Save again replacing atomically with a second record. */
    JUNQ_TEST_CHECK_EQ(junq_storage_record_seal(
                           &params, seed, 2000u, 2u, 0u, recipient.kem_pk,
                           (const uint8_t *)"file-two", 8u, record,
                           sizeof(record), &record_len),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_storage_put(storage, 0u, record, RECORD_SIZE,
                                        seed, 15000u),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_storage_export_size(storage, &size2), JUNQ_OK);
    JUNQ_TEST_CHECK(size2 > size1);
    JUNQ_TEST_CHECK_EQ(junq_storage_save_file(storage, TEST_PATH), JUNQ_OK);
    loaded = junq_storage_load_file(TEST_PATH);
    JUNQ_TEST_CHECK(loaded != NULL);
    if (loaded != NULL) {
        JUNQ_TEST_CHECK_EQ(junq_storage_get_column(
                               loaded, 0u, 0u, col_buf, sizeof(col_buf),
                               &count, &rec_size),
                           JUNQ_OK);
        JUNQ_TEST_CHECK_EQ(count, 2u);
        for (i = 0u; i < count; i++) {
            uint8_t opened[32];
            size_t opened_len = 0u;

            JUNQ_TEST_CHECK_EQ(junq_storage_record_open(
                                   &recipient, col_buf + i * RECORD_SIZE,
                                   RECORD_SIZE, opened, sizeof(opened),
                                   &opened_len, NULL),
                               JUNQ_OK);
            JUNQ_TEST_CHECK_EQ(opened_len, 8u);
            if (memcmp(opened, "file-one", 8u) == 0) {
                have1 = 1;
            }
            if (memcmp(opened, "file-two", 8u) == 0) {
                have2 = 1;
            }
        }
        JUNQ_TEST_CHECK(have1 && have2);
        junq_storage_free(loaded);
        loaded = NULL;
    }

    /* Missing/corrupt files fail cleanly; temp sibling is not left behind. */
    JUNQ_TEST_CHECK(junq_storage_load_file(NULL) == NULL);
    JUNQ_TEST_CHECK(junq_storage_load_file("") == NULL);
    JUNQ_TEST_CHECK(junq_storage_load_file("no_such_storage_file.jqst") ==
                    NULL);
    bad_file = fopen(TEST_PATH ".bad", "wb");
    JUNQ_TEST_CHECK(bad_file != NULL);
    if (bad_file != NULL) {
        (void)fwrite("JUNK", 1u, 4u, bad_file);
        (void)fclose(bad_file);
        JUNQ_TEST_CHECK(junq_storage_load_file(TEST_PATH ".bad") == NULL);
        (void)remove(TEST_PATH ".bad");
    }
    JUNQ_TEST_CHECK(junq_storage_load_file(TEST_PATH ".tmp") == NULL);
    (void)remove(TEST_PATH);
    (void)remove(TEST_PATH ".tmp");

cleanup:
    junq_storage_free(loaded);
    junq_storage_free(storage);
    junq_beacon_free(beacon);
    junq_identity_clear(&recipient);
    return junq_test_finish("test_storage_file");
}
