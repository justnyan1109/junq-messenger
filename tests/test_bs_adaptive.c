#include "junq/bs_adaptive.h"

#include <string.h>

#include "junq/beacon.h"
#include "junq/identity.h"
#include "test.h"

static void make_config(junq_bs_adaptive_config *config)
{
    memset(config, 0, sizeof(*config));
    config->min_columns = 2u;
    config->max_columns = 16u;
    config->initial_columns = 2u;
    config->target_clients_per_column = 4u;
    config->total_rows = 64u;
    config->record_size = 2048u;
    config->epoch_ms = 15000u;
    config->pow_params_id = JUNQ_POW_PARAMS_TEST;
    config->min_pow_floor = 1u;
    config->min_pow_ceil = 8u;
    config->max_pow_difficulty = 8u;
    config->max_age_ms = 600000u;
    config->future_skew_ms = 2000u;
    config->value_decay_ms = 10000u;
    config->value_scale = 1024u;
    config->target_min_lifetime_ms = 24ull * 3600ull * 1000ull;
}

static void test_adaptive_columns_and_pow(void)
{
    junq_bs_adaptive_config config;
    junq_bs_adaptive adaptive;
    junq_storage_params params;
    junq_storage_params current;
    uint32_t version = 0u;
    int changed = 0;

    junq_bs_adaptive_config_default(&config);
    JUNQ_TEST_CHECK_EQ(junq_bs_adaptive_config_validate(&config), JUNQ_OK);
    make_config(&config);
    JUNQ_TEST_CHECK_EQ(junq_bs_adaptive_config_validate(&config), JUNQ_OK);
    config.min_columns = 0u;
    JUNQ_TEST_CHECK_EQ(junq_bs_adaptive_config_validate(&config),
                       JUNQ_ERR_INVALID);
    make_config(&config);
    config.initial_columns = 1u;
    JUNQ_TEST_CHECK_EQ(junq_bs_adaptive_config_validate(&config),
                       JUNQ_ERR_INVALID);
    config.initial_columns = 2u;
    config.target_clients_per_column = 0u;
    JUNQ_TEST_CHECK_EQ(junq_bs_adaptive_config_validate(&config),
                       JUNQ_ERR_INVALID);
    make_config(&config);
    config.total_rows = 1u;
    JUNQ_TEST_CHECK_EQ(junq_bs_adaptive_config_validate(&config),
                       JUNQ_ERR_INVALID);
    make_config(&config);
    config.min_pow_floor = 9u;
    JUNQ_TEST_CHECK_EQ(junq_bs_adaptive_config_validate(&config),
                       JUNQ_ERR_INVALID);
    make_config(&config);

    JUNQ_TEST_CHECK_EQ(junq_bs_adaptive_init(NULL, &config),
                       JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_bs_adaptive_init(&adaptive, NULL),
                       JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_bs_adaptive_init(&adaptive, &config), JUNQ_OK);
    current = *junq_bs_adaptive_params(&adaptive);
    JUNQ_TEST_CHECK_EQ(current.version, 1u);
    JUNQ_TEST_CHECK_EQ(current.column_count, 2u);
    JUNQ_TEST_CHECK_EQ(current.rows_per_column, 32u);
    JUNQ_TEST_CHECK_EQ(current.min_pow_difficulty, 1u);
    JUNQ_TEST_CHECK(junq_bs_adaptive_params(NULL) == NULL);

    /* Same observation is stable (no version bump). */
    JUNQ_TEST_CHECK_EQ(junq_bs_adaptive_observe(
                           &adaptive, 4u, 0u, &version, &params, &changed),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(changed, 0);
    JUNQ_TEST_CHECK_EQ(version, 1u);
    JUNQ_TEST_CHECK_EQ(params.column_count, 2u);

    /* More clients -> ceil(40/4)=10 columns, rows=64/10=6. */
    JUNQ_TEST_CHECK_EQ(junq_bs_adaptive_observe(
                           &adaptive, 40u, 0u, &version, &params, &changed),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(changed, 1);
    JUNQ_TEST_CHECK_EQ(version, 2u);
    JUNQ_TEST_CHECK_EQ(params.column_count, 10u);
    JUNQ_TEST_CHECK_EQ(params.rows_per_column, 6u);
    JUNQ_TEST_CHECK(params.column_count * params.rows_per_column <=
                    config.total_rows);

    /* Stable repeat. */
    JUNQ_TEST_CHECK_EQ(junq_bs_adaptive_observe(
                           &adaptive, 38u, 0u, &version, &params, &changed),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(changed, 0);
    JUNQ_TEST_CHECK_EQ(version, 2u);

    /* Very many clients clamps to max_columns. */
    JUNQ_TEST_CHECK_EQ(junq_bs_adaptive_observe(
                           &adaptive, 10000u, 0u, &version, &params,
                           &changed),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(changed, 1);
    JUNQ_TEST_CHECK_EQ(params.column_count, 16u);
    JUNQ_TEST_CHECK_EQ(params.rows_per_column, 4u);

    /* Few clients returns to min_columns, larger columns. */
    JUNQ_TEST_CHECK_EQ(junq_bs_adaptive_observe(
                           &adaptive, 1u, 0u, &version, &params, &changed),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(changed, 1);
    JUNQ_TEST_CHECK_EQ(params.column_count, 2u);
    JUNQ_TEST_CHECK_EQ(params.rows_per_column, 32u);

    /* PoW balance: budget/hour = 64 * 3600000 / 86400000 = 2 (integer).
     * Inflow 16 -> 3 extra bits (2*2^3=16), floor 1 -> min_pow 4. */
    JUNQ_TEST_CHECK_EQ(junq_bs_adaptive_observe(
                           &adaptive, 1u, 16u, &version, &params, &changed),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(changed, 1);
    JUNQ_TEST_CHECK_EQ(params.min_pow_difficulty, 4u);
    JUNQ_TEST_CHECK_EQ(params.column_count, 2u);
    /* Higher inflow saturates at min_pow_ceil=8. */
    JUNQ_TEST_CHECK_EQ(junq_bs_adaptive_observe(
                           &adaptive, 1u, 1000000u, &version, &params,
                           &changed),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(changed, 1);
    JUNQ_TEST_CHECK_EQ(params.min_pow_difficulty, 8u);
    /* Zero inflow returns to floor. */
    JUNQ_TEST_CHECK_EQ(junq_bs_adaptive_observe(
                           &adaptive, 1u, 0u, &version, &params, &changed),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(changed, 1);
    JUNQ_TEST_CHECK_EQ(params.min_pow_difficulty, 1u);
    JUNQ_TEST_CHECK_EQ(params.version, version);
    JUNQ_TEST_CHECK_EQ(junq_bs_adaptive_observe(NULL, 1u, 0u, &version,
                                                &params, &changed),
                       JUNQ_ERR_INVALID);
    /* Optional output pointers are accepted. */
    JUNQ_TEST_CHECK_EQ(junq_bs_adaptive_observe(&adaptive, 1u, 0u, NULL,
                                                NULL, NULL),
                       JUNQ_OK);
}

static void test_adaptive_with_storage_generations(void)
{
    junq_bs_adaptive_config config;
    junq_bs_adaptive adaptive;
    junq_storage_params params;
    junq_storage_params current;
    junq_storage *storage;
    junq_identity recipient;
    uint8_t seed[JUNQ_HASH_SIZE];
    uint8_t record[2048];
    uint8_t buf[2048 * 4u];
    size_t record_len = 0u;
    size_t count = 0u;
    size_t out_size = 0u;
    uint32_t version = 0u;
    int changed = 0;
    int fallback = -1;
    junq_beacon_config bc;
    junq_beacon *beacon = NULL;
    junq_node_id id = {{0u}};
    uint32_t col_old = 0u;
    uint32_t col_new = 0u;
    size_t i;

    memset(&recipient, 0, sizeof(recipient));
    id.bytes[0] = 0xD3u;
    id.bytes[31] = 1u;
    for (i = 0u; i < sizeof(seed); i++) {
        seed[i] = (uint8_t)(0x10u + i);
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
        junq_identity_clear(&recipient);
        return;
    }
    JUNQ_TEST_CHECK_EQ(junq_beacon_tick(beacon, 0u), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_beacon_tick(beacon, 7500u), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_beacon_tick(beacon, 15000u), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_beacon_seed_for_epoch(beacon, 0u, seed,
                                                  &fallback),
                       JUNQ_OK);

    make_config(&config);
    JUNQ_TEST_CHECK_EQ(junq_bs_adaptive_init(&adaptive, &config), JUNQ_OK);
    params = *junq_bs_adaptive_params(&adaptive);
    storage = junq_storage_new(&params);
    JUNQ_TEST_CHECK(storage != NULL);
    if (storage == NULL) {
        junq_beacon_free(beacon);
        junq_identity_clear(&recipient);
        return;
    }
    JUNQ_TEST_CHECK_EQ(junq_storage_record_seal(
                           &params, seed, 1000u, 1u, 0u, recipient.kem_pk,
                           (const uint8_t *)"gen1", 4u, record,
                           sizeof(record), &record_len),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_storage_column_for_salt(
                           &params, seed, (const uint8_t *)"salt-a", 6u,
                           &col_old),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_storage_put(storage, col_old, record, 2048u,
                                        seed, 15000u),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_bs_adaptive_observe(
                           &adaptive, 40u, 0u, &version, &current, &changed),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(changed, 1);
    JUNQ_TEST_CHECK_EQ(current.version, 2u);
    JUNQ_TEST_CHECK_EQ(junq_storage_add_generation(storage, &current),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_storage_record_seal(
                           &current, seed, 2000u, 1u, 0u, recipient.kem_pk,
                           (const uint8_t *)"gen2", 4u, record,
                           sizeof(record), &record_len),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_storage_column_for_salt(
                           &current, seed, (const uint8_t *)"salt-b", 6u,
                           &col_new),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_storage_put(storage, col_new, record, 2048u,
                                        seed, 15000u),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_storage_get_column(storage, 1u, col_old, buf,
                                               sizeof(buf), &count,
                                               &out_size),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(count, 1u);
    JUNQ_TEST_CHECK_EQ(out_size, 2048u);
    JUNQ_TEST_CHECK_EQ(junq_storage_get_column(storage, 2u, col_new, buf,
                                               sizeof(buf), &count,
                                               &out_size),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(count, 1u);
    JUNQ_TEST_CHECK_EQ(junq_storage_generation_params(storage, 1u, &params),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(params.column_count, 2u);
    JUNQ_TEST_CHECK_EQ(junq_storage_generation_params(storage, 2u, &params),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(params.column_count, 10u);

    junq_storage_free(storage);
    junq_beacon_free(beacon);
    junq_identity_clear(&recipient);
}

int main(void)
{
    test_adaptive_columns_and_pow();
    test_adaptive_with_storage_generations();
    return junq_test_finish("test_bs_adaptive");
}
