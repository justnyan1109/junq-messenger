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
    params = junq_pow_params_get(JUNQ_POW_PARAMS_CONTROL);
    JUNQ_TEST_CHECK(params != NULL);
    if (params != NULL) {
        JUNQ_TEST_CHECK(params->memory_kib < 65536u);
        JUNQ_TEST_CHECK(params->expected_ms < 100u);
    }
    params = junq_pow_params_get(JUNQ_POW_PARAMS_ADMISSION);
    JUNQ_TEST_CHECK(params != NULL);
    if (params != NULL) {
        JUNQ_TEST_CHECK(params->memory_kib < 65536u);
        JUNQ_TEST_CHECK(params->expected_ms <= 150u);
    }
    JUNQ_TEST_CHECK(junq_pow_params_get(99u) == NULL);

    /* Route difficulty family: bits 0..4 scale Argon2id iterations. */
    JUNQ_TEST_CHECK_EQ(junq_pow_params_id_for_bits(0u), JUNQ_POW_PARAMS_V0);
    JUNQ_TEST_CHECK_EQ(junq_pow_params_id_for_bits(1u),
                       JUNQ_POW_PARAMS_V0_B1);
    JUNQ_TEST_CHECK_EQ(junq_pow_params_id_for_bits(2u),
                       JUNQ_POW_PARAMS_V0_B2);
    JUNQ_TEST_CHECK_EQ(junq_pow_params_id_for_bits(3u),
                       JUNQ_POW_PARAMS_V0_B3);
    JUNQ_TEST_CHECK_EQ(junq_pow_params_id_for_bits(4u),
                       JUNQ_POW_PARAMS_V0_B4);
    JUNQ_TEST_CHECK_EQ(junq_pow_params_id_for_bits(5u),
                       JUNQ_POW_BITS_INVALID);
    for (i = 0u; i <= JUNQ_POW_MAX_BITS; i++) {
        uint8_t id = junq_pow_params_id_for_bits((uint8_t)i);
        const junq_pow_params *p = junq_pow_params_get(id);
        const junq_pow_params *base =
            junq_pow_params_get(JUNQ_POW_PARAMS_V0);

        JUNQ_TEST_CHECK(p != NULL && base != NULL);
        if (p != NULL && base != NULL) {
            JUNQ_TEST_CHECK_EQ(junq_pow_route_bits(id), (uint8_t)i);
            JUNQ_TEST_CHECK_EQ(p->iterations,
                               base->iterations * (1u << i));
            JUNQ_TEST_CHECK_EQ(p->memory_kib, base->memory_kib);
            JUNQ_TEST_CHECK_EQ(p->lanes, base->lanes);
            JUNQ_TEST_CHECK_EQ(p->expected_ms,
                               base->expected_ms * (1u << i));
        }
    }
    JUNQ_TEST_CHECK_EQ(junq_pow_route_bits(JUNQ_POW_PARAMS_TEST),
                       JUNQ_POW_BITS_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_pow_route_bits(JUNQ_POW_PARAMS_CONTROL),
                       JUNQ_POW_BITS_INVALID);
    JUNQ_TEST_CHECK(junq_pow_route_params_satisfy(JUNQ_POW_PARAMS_TEST,
                                                  JUNQ_POW_PARAMS_TEST));
    JUNQ_TEST_CHECK(!junq_pow_route_params_satisfy(JUNQ_POW_PARAMS_TEST,
                                                   JUNQ_POW_PARAMS_V0));
    JUNQ_TEST_CHECK(!junq_pow_route_params_satisfy(JUNQ_POW_PARAMS_V0,
                                                   JUNQ_POW_PARAMS_TEST));
    JUNQ_TEST_CHECK(junq_pow_route_params_satisfy(JUNQ_POW_PARAMS_V0,
                                                  JUNQ_POW_PARAMS_V0_B4));
    JUNQ_TEST_CHECK(junq_pow_route_params_satisfy(JUNQ_POW_PARAMS_V0_B2,
                                                  JUNQ_POW_PARAMS_V0_B3));
    JUNQ_TEST_CHECK(!junq_pow_route_params_satisfy(JUNQ_POW_PARAMS_V0_B3,
                                                   JUNQ_POW_PARAMS_V0_B2));
    JUNQ_TEST_CHECK(!junq_pow_route_params_satisfy(JUNQ_POW_PARAMS_V0,
                                                   JUNQ_POW_PARAMS_CONTROL));
    JUNQ_TEST_CHECK(junq_pow_route_params_satisfy(JUNQ_POW_PARAMS_CONTROL,
                                                  JUNQ_POW_PARAMS_CONTROL));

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

    {
        uint8_t subject[JUNQ_HASH_SIZE];
        uint8_t nonce[JUNQ_POW_ANTISYBIL_NONCE_SIZE];
        uint8_t anti_ticket[JUNQ_HASH_SIZE];

        memset(subject, 0x33, sizeof(subject));
        memset(nonce, 0, sizeof(nonce));
        JUNQ_TEST_CHECK_EQ(junq_pow_antisysbil_mint(
                               JUNQ_POW_PARAMS_TEST,
                               JUNQ_POW_SCOPE_CONTROL, seed, subject, 4u,
                               nonce, anti_ticket),
                           JUNQ_OK);
        JUNQ_TEST_CHECK_EQ(junq_pow_antisysbil_verify(
                               JUNQ_POW_PARAMS_TEST,
                               JUNQ_POW_SCOPE_CONTROL, seed, subject, 4u,
                               nonce, anti_ticket),
                           JUNQ_OK);
        anti_ticket[0] ^= 0x01u;
        JUNQ_TEST_CHECK_EQ(junq_pow_antisysbil_verify(
                               JUNQ_POW_PARAMS_TEST,
                               JUNQ_POW_SCOPE_CONTROL, seed, subject, 4u,
                               nonce, anti_ticket),
                           JUNQ_ERR_POW);
        anti_ticket[0] ^= 0x01u;
        JUNQ_TEST_CHECK_EQ(junq_pow_antisysbil_verify(
                               JUNQ_POW_PARAMS_TEST,
                               JUNQ_POW_SCOPE_ADMISSION, seed, subject, 4u,
                               nonce, anti_ticket),
                           JUNQ_ERR_POW);
        nonce[0] ^= 0x01u;
        JUNQ_TEST_CHECK_EQ(junq_pow_antisysbil_verify(
                               JUNQ_POW_PARAMS_TEST,
                               JUNQ_POW_SCOPE_CONTROL, seed, subject, 4u,
                               nonce, anti_ticket),
                           JUNQ_ERR_POW);
        JUNQ_TEST_CHECK_EQ(junq_pow_antisysbil_mint(
                               99u, JUNQ_POW_SCOPE_CONTROL, seed, subject,
                               1u, nonce, anti_ticket),
                           JUNQ_ERR_UNSUPPORTED);
        JUNQ_TEST_CHECK_EQ(junq_pow_antisysbil_mint(
                               JUNQ_POW_PARAMS_TEST, 0u, seed, subject, 1u,
                               nonce, anti_ticket),
                           JUNQ_ERR_INVALID);
        JUNQ_TEST_CHECK_EQ(junq_pow_antisysbil_verify(
                               JUNQ_POW_PARAMS_TEST,
                               JUNQ_POW_SCOPE_CONTROL, seed, subject, 33u,
                               nonce, anti_ticket),
                           JUNQ_ERR_INVALID);
    }

    return junq_test_finish("test_pow");
}
