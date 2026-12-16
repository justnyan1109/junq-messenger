#include "junq/pow.h"

#include <string.h>

#include "test.h"

int main(void)
{
    uint8_t seed[JUNQ_HASH_SIZE];
    uint8_t route_id[16];
    uint8_t client_id[32];
    uint8_t ticket[JUNQ_HASH_SIZE];
    const junq_pow_params *params;
    size_t i;

    for (i = 0u; i < sizeof(seed); i++) {
        seed[i] = (uint8_t)(0x10u + i);
    }
    for (i = 0u; i < sizeof(route_id); i++) {
        route_id[i] = (uint8_t)(0x40u + i);
    }
    for (i = 0u; i < sizeof(client_id); i++) {
        client_id[i] = (uint8_t)(0x80u + i);
    }

    params = junq_pow_params_get(JUNQ_POW_PARAMS_TEST);
    JUNQ_TEST_CHECK(params != NULL);
    if (params != NULL) {
        JUNQ_TEST_CHECK_EQ(params->memory_kib, 64u);
        JUNQ_TEST_CHECK_EQ(params->iterations, 1u);
        JUNQ_TEST_CHECK_EQ(params->lanes, 1u);
    }
    params = junq_pow_params_get(JUNQ_POW_PARAMS_V0);
    JUNQ_TEST_CHECK(params != NULL);
    if (params != NULL) {
        JUNQ_TEST_CHECK_EQ(params->memory_kib, 65536u);
        JUNQ_TEST_CHECK_EQ(params->iterations, 10u);
        JUNQ_TEST_CHECK_EQ(params->lanes, 4u);
        JUNQ_TEST_CHECK_EQ(params->expected_ms, 1500u);
    }
    JUNQ_TEST_CHECK(junq_pow_params_get(99u) == NULL);

    JUNQ_TEST_CHECK_EQ(junq_pow_route_ticket(JUNQ_POW_PARAMS_TEST, seed,
                                             route_id, client_id, ticket),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_pow_route_verify(JUNQ_POW_PARAMS_TEST, seed,
                                             route_id, client_id, ticket),
                       JUNQ_OK);

    ticket[0] ^= 0x01u;
    JUNQ_TEST_CHECK_EQ(junq_pow_route_verify(JUNQ_POW_PARAMS_TEST, seed,
                                             route_id, client_id, ticket),
                       JUNQ_ERR_POW);
    ticket[0] ^= 0x01u;

    seed[0] ^= 0x01u;
    JUNQ_TEST_CHECK_EQ(junq_pow_route_verify(JUNQ_POW_PARAMS_TEST, seed,
                                             route_id, client_id, ticket),
                       JUNQ_ERR_POW);
    seed[0] ^= 0x01u;

    route_id[0] ^= 0x01u;
    JUNQ_TEST_CHECK_EQ(junq_pow_route_verify(JUNQ_POW_PARAMS_TEST, seed,
                                             route_id, client_id, ticket),
                       JUNQ_ERR_POW);
    route_id[0] ^= 0x01u;

    client_id[0] ^= 0x01u;
    JUNQ_TEST_CHECK_EQ(junq_pow_route_verify(JUNQ_POW_PARAMS_TEST, seed,
                                             route_id, client_id, ticket),
                       JUNQ_ERR_POW);
    client_id[0] ^= 0x01u;

    JUNQ_TEST_CHECK_EQ(junq_pow_route_ticket(99u, seed, route_id, client_id,
                                             ticket),
                       JUNQ_ERR_UNSUPPORTED);
    JUNQ_TEST_CHECK_EQ(junq_pow_route_ticket(JUNQ_POW_PARAMS_TEST, NULL,
                                             route_id, client_id, ticket),
                       JUNQ_ERR_INVALID);

    JUNQ_TEST_CHECK(junq_pow_epoch_allowed(5u, 5u));
    JUNQ_TEST_CHECK(junq_pow_epoch_allowed(5u, 4u));
    JUNQ_TEST_CHECK(!junq_pow_epoch_allowed(5u, 3u));
    JUNQ_TEST_CHECK(!junq_pow_epoch_allowed(5u, 6u));
    JUNQ_TEST_CHECK(junq_pow_epoch_allowed(0u, 0u));
    JUNQ_TEST_CHECK(!junq_pow_epoch_allowed(0u, 1u));

    return junq_test_finish("test_pow");
}
