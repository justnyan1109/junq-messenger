#include "junq/pow.h"

#include <string.h>

static const junq_pow_params junq_pow_table[] = {
    {JUNQ_POW_PARAMS_TEST, 64u, 1u, 1u, 1u},
    {JUNQ_POW_PARAMS_V0, 65536u, 10u, 4u, 1500u}
};

const junq_pow_params *junq_pow_params_get(uint8_t params_id)
{
    size_t i;

    for (i = 0u; i < sizeof(junq_pow_table) / sizeof(junq_pow_table[0]); i++) {
        if (junq_pow_table[i].id == params_id) {
            return &junq_pow_table[i];
        }
    }
    return NULL;
}

static junq_status junq_pow_material(
    uint8_t params_id, const uint8_t seed[JUNQ_HASH_SIZE],
    const uint8_t route_id[16], const uint8_t client_id[32],
    const junq_pow_params **out_params, uint8_t password[128],
    uint8_t salt[JUNQ_ARGON2_SALT_SIZE])
{
    static const uint8_t password_domain[] = "junq-route-pow-v1";
    static const uint8_t salt_domain[] = "junq-route-pow-salt-v1";
    uint8_t salt_input[sizeof(salt_domain) - 1u + JUNQ_HASH_SIZE + 16u];
    uint8_t salt_hash[JUNQ_HASH_SIZE];
    const junq_pow_params *params;
    size_t pos = 0u;
    junq_status status;

    if (seed == NULL || route_id == NULL || client_id == NULL ||
        out_params == NULL || password == NULL || salt == NULL) {
        return JUNQ_ERR_INVALID;
    }
    params = junq_pow_params_get(params_id);
    if (params == NULL) {
        return JUNQ_ERR_UNSUPPORTED;
    }

    memcpy(password + pos, password_domain, sizeof(password_domain) - 1u);
    pos += sizeof(password_domain) - 1u;
    memcpy(password + pos, seed, JUNQ_HASH_SIZE);
    pos += JUNQ_HASH_SIZE;
    memcpy(password + pos, route_id, 16u);
    pos += 16u;
    memcpy(password + pos, client_id, 32u);

    memcpy(salt_input, salt_domain, sizeof(salt_domain) - 1u);
    pos = sizeof(salt_domain) - 1u;
    memcpy(salt_input + pos, seed, JUNQ_HASH_SIZE);
    pos += JUNQ_HASH_SIZE;
    memcpy(salt_input + pos, route_id, 16u);
    status = junq_sha256(salt_input, sizeof(salt_input), salt_hash);
    if (status != JUNQ_OK) {
        return status;
    }
    memcpy(salt, salt_hash, JUNQ_ARGON2_SALT_SIZE);
    junq_secure_zero(salt_hash, sizeof(salt_hash));
    *out_params = params;
    return JUNQ_OK;
}

junq_status junq_pow_route_ticket(uint8_t params_id,
                                  const uint8_t seed[JUNQ_HASH_SIZE],
                                  const uint8_t route_id[16],
                                  const uint8_t client_id[32],
                                  uint8_t ticket[JUNQ_HASH_SIZE])
{
    uint8_t password[128];
    uint8_t salt[JUNQ_ARGON2_SALT_SIZE];
    const junq_pow_params *params = NULL;
    junq_status status;

    if (ticket == NULL) {
        return JUNQ_ERR_INVALID;
    }
    status = junq_crypto_init();
    if (status != JUNQ_OK) {
        return status;
    }
    memset(password, 0, sizeof(password));
    status = junq_pow_material(params_id, seed, route_id, client_id, &params,
                               password, salt);
    if (status != JUNQ_OK) {
        return status;
    }
    status = junq_argon2id(password, sizeof(password), salt, sizeof(salt),
                           params->iterations, params->memory_kib,
                           params->lanes, ticket, JUNQ_HASH_SIZE);
    junq_secure_zero(password, sizeof(password));
    junq_secure_zero(salt, sizeof(salt));
    return status;
}

int junq_pow_epoch_allowed(uint64_t latest_epoch, uint64_t ticket_epoch)
{
    if (ticket_epoch == latest_epoch) {
        return 1;
    }
    if (latest_epoch != 0u && ticket_epoch == latest_epoch - 1u) {
        return 1;
    }
    return 0;
}

junq_status junq_pow_route_verify(uint8_t params_id,
                                  const uint8_t seed[JUNQ_HASH_SIZE],
                                  const uint8_t route_id[16],
                                  const uint8_t client_id[32],
                                  const uint8_t ticket[JUNQ_HASH_SIZE])
{
    uint8_t expected[JUNQ_HASH_SIZE];
    junq_status status;

    if (ticket == NULL) {
        return JUNQ_ERR_INVALID;
    }
    status = junq_pow_route_ticket(params_id, seed, route_id, client_id,
                                   expected);
    if (status != JUNQ_OK) {
        return status;
    }
    if (!junq_ct_equal(expected, ticket, JUNQ_HASH_SIZE)) {
        status = JUNQ_ERR_POW;
    }
    junq_secure_zero(expected, sizeof(expected));
    return status;
}
