#include "junq/bs_adaptive.h"
#include "junq/pow.h"
#include "junq/storage.h"

#include <string.h>

#include "test.h"

static void priority_for(const junq_storage_params *params, uint8_t diff,
                         uint64_t now_ms, uint64_t *out)
{
    junq_storage_record_info info;

    memset(&info, 0, sizeof(info));
    info.pow_difficulty_bits = diff;
    info.created_at_ms = 100000u;
    JUNQ_TEST_CHECK_EQ(junq_storage_record_priority(params, &info, now_ms,
                                                    out),
                       JUNQ_OK);
}

int main(void)
{
    junq_storage_params params;
    junq_bs_adaptive_config config;
    junq_bs_adaptive adaptive;
    const junq_pow_params *v0 = junq_pow_params_get(JUNQ_POW_PARAMS_V0);
    uint64_t p0 = 0u;
    uint64_t p1 = 0u;
    uint64_t p2 = 0u;
    uint64_t p3 = 0u;
    uint64_t p4 = 0u;
    uint64_t p4_old = 0u;
    uint64_t p4_new = 0u;

    JUNQ_TEST_CHECK(v0 != NULL);
    if (v0 == NULL) {
        return junq_test_finish("test_bs_calibration");
    }
    /* V0: one hash ~1.5s; 0 extra bits ~1.5s, 4 extra bits ~24s. */
    JUNQ_TEST_CHECK_EQ(v0->expected_ms, 1500u);
    JUNQ_TEST_CHECK(v0->expected_ms * 16u <= 30000u);
    JUNQ_TEST_CHECK(v0->expected_ms * 16u >= 15000u);

    junq_storage_params_default(&params);
    JUNQ_TEST_CHECK_EQ(params.min_pow_difficulty, 0u);
    JUNQ_TEST_CHECK_EQ(params.max_pow_difficulty, 4u);
    JUNQ_TEST_CHECK_EQ(params.value_decay_ms,
                       JUNQ_STORAGE_DEFAULT_VALUE_DECAY_MS);

    priority_for(&params, 0u, 100000u, &p0);
    priority_for(&params, 1u, 100000u, &p1);
    priority_for(&params, 2u, 100000u, &p2);
    priority_for(&params, 3u, 100000u, &p3);
    priority_for(&params, 4u, 100000u, &p4);
    JUNQ_TEST_CHECK(p0 > 0u);
    JUNQ_TEST_CHECK(p1 > p0);
    JUNQ_TEST_CHECK(p2 > p1);
    JUNQ_TEST_CHECK(p3 > p2);
    JUNQ_TEST_CHECK(p4 > p3);
    /* Calibrated ratio 64x between ~1.5s and ~24s/20s-class PoW. */
    JUNQ_TEST_CHECK_EQ(p4, p0 * 64u);
    /* Difficulty above max is capped at max weight. */
    priority_for(&params, 12u, 100000u, &p4_new);
    JUNQ_TEST_CHECK_EQ(p4_new, p4);
    /* Age halves priority at value_decay_ms. */
    priority_for(&params, 4u, 100000u + params.value_decay_ms, &p4_old);
    JUNQ_TEST_CHECK_EQ(p4_old, p4 / 2u);
    /* Future timestamp clamps age to 0. */
    priority_for(&params, 4u, 50000u, &p4_new);
    JUNQ_TEST_CHECK_EQ(p4_new, p4);

    junq_bs_adaptive_config_default(&config);
    JUNQ_TEST_CHECK_EQ(config.min_pow_floor, 0u);
    JUNQ_TEST_CHECK_EQ(config.min_pow_ceil, 4u);
    JUNQ_TEST_CHECK_EQ(config.max_pow_difficulty, 4u);
    JUNQ_TEST_CHECK_EQ(junq_bs_adaptive_config_validate(&config), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_bs_adaptive_init(&adaptive, &config), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_bs_adaptive_params(&adaptive)->version, 1u);
    JUNQ_TEST_CHECK_EQ(junq_bs_adaptive_params(&adaptive)->
                           min_pow_difficulty,
                       0u);

    return junq_test_finish("test_bs_calibration");
}
