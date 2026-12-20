#include "junq/pow.h"

#include <string.h>

static const junq_pow_params junq_pow_table[] = {
    {JUNQ_POW_PARAMS_TEST, 64u, 1u, 1u, 1u},
    {JUNQ_POW_PARAMS_V0, 65536u, 10u, 4u, 1500u},
    {JUNQ_POW_PARAMS_CONTROL, 4096u, 2u, 1u, 25u},
    {JUNQ_POW_PARAMS_ADMISSION, 16384u, 3u, 1u, 100u},
    {JUNQ_POW_PARAMS_V0_B1, 65536u, 20u, 4u, 3000u},
    {JUNQ_POW_PARAMS_V0_B2, 65536u, 40u, 4u, 6000u},
    {JUNQ_POW_PARAMS_V0_B3, 65536u, 80u, 4u, 12000u},
    {JUNQ_POW_PARAMS_V0_B4, 65536u, 160u, 4u, 24000u}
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

uint8_t junq_pow_params_id_for_bits(uint8_t bits)
{
    switch (bits) {
    case 0u:
        return JUNQ_POW_PARAMS_V0;
    case 1u:
        return JUNQ_POW_PARAMS_V0_B1;
    case 2u:
        return JUNQ_POW_PARAMS_V0_B2;
    case 3u:
        return JUNQ_POW_PARAMS_V0_B3;
    case 4u:
        return JUNQ_POW_PARAMS_V0_B4;
    default:
        return JUNQ_POW_BITS_INVALID;
    }
}

uint8_t junq_pow_route_bits(uint8_t params_id)
{
    switch (params_id) {
    case JUNQ_POW_PARAMS_V0:
        return 0u;
    case JUNQ_POW_PARAMS_V0_B1:
        return 1u;
    case JUNQ_POW_PARAMS_V0_B2:
        return 2u;
    case JUNQ_POW_PARAMS_V0_B3:
        return 3u;
    case JUNQ_POW_PARAMS_V0_B4:
        return 4u;
    default:
        return JUNQ_POW_BITS_INVALID;
    }
}

int junq_pow_route_params_satisfy(uint8_t required_params_id,
                                  uint8_t ticket_params_id)
{
    uint8_t required_bits;
    uint8_t ticket_bits;

    if (required_params_id == JUNQ_POW_PARAMS_TEST) {
        return ticket_params_id == JUNQ_POW_PARAMS_TEST;
    }
    required_bits = junq_pow_route_bits(required_params_id);
    ticket_bits = junq_pow_route_bits(ticket_params_id);
    if (required_bits != JUNQ_POW_BITS_INVALID &&
        ticket_bits != JUNQ_POW_BITS_INVALID) {
        return ticket_bits >= required_bits;
    }
    return required_params_id == ticket_params_id;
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

static int junq_pow_leading_zero_bits(const uint8_t digest[JUNQ_HASH_SIZE],
                                      uint8_t bits)
{
    uint8_t full = (uint8_t)(bits / 8u);
    uint8_t rem = (uint8_t)(bits % 8u);
    uint8_t i;

    for (i = 0u; i < full && i < JUNQ_HASH_SIZE; i++) {
        if (digest[i] != 0u) {
            return 0;
        }
    }
    if (rem != 0u && full < JUNQ_HASH_SIZE) {
        uint8_t mask = (uint8_t)(0xffu << (8u - rem));

        if ((digest[full] & mask) != 0u) {
            return 0;
        }
    }
    return 1;
}

static junq_status junq_pow_antisysbil_compute(
    uint8_t params_id, uint8_t scope, const uint8_t seed[JUNQ_HASH_SIZE],
    const uint8_t subject[JUNQ_HASH_SIZE],
    const uint8_t nonce[JUNQ_POW_ANTISYBIL_NONCE_SIZE],
    uint8_t out[JUNQ_HASH_SIZE])
{
    static const uint8_t password_domain[] = "junq-antisybil-pow-v1";
    static const uint8_t salt_domain[] = "junq-antisybil-salt-v1";
    uint8_t password[128];
    uint8_t salt_input[sizeof(salt_domain) - 1u + JUNQ_HASH_SIZE +
                       JUNQ_HASH_SIZE + 2u];
    uint8_t salt_hash[JUNQ_HASH_SIZE];
    uint8_t salt[JUNQ_ARGON2_SALT_SIZE];
    const junq_pow_params *params;
    size_t pos = 0u;
    junq_status status;

    if (seed == NULL || subject == NULL || nonce == NULL || out == NULL ||
        (scope != JUNQ_POW_SCOPE_ADMISSION &&
         scope != JUNQ_POW_SCOPE_CONTROL &&
         scope != JUNQ_POW_SCOPE_STORAGE)) {
        return JUNQ_ERR_INVALID;
    }
    params = junq_pow_params_get(params_id);
    if (params == NULL) {
        return JUNQ_ERR_UNSUPPORTED;
    }
    memset(password, 0, sizeof(password));
    memcpy(password + pos, password_domain, sizeof(password_domain) - 1u);
    pos += sizeof(password_domain) - 1u;
    password[pos++] = params_id;
    password[pos++] = scope;
    memcpy(password + pos, seed, JUNQ_HASH_SIZE);
    pos += JUNQ_HASH_SIZE;
    memcpy(password + pos, subject, JUNQ_HASH_SIZE);
    pos += JUNQ_HASH_SIZE;
    memcpy(password + pos, nonce, JUNQ_POW_ANTISYBIL_NONCE_SIZE);

    memcpy(salt_input, salt_domain, sizeof(salt_domain) - 1u);
    pos = sizeof(salt_domain) - 1u;
    salt_input[pos++] = params_id;
    salt_input[pos++] = (uint8_t)JUNQ_POW_ANTISYBIL_MAX_BITS;
    memcpy(salt_input + pos, seed, JUNQ_HASH_SIZE);
    pos += JUNQ_HASH_SIZE;
    memcpy(salt_input + pos, subject, JUNQ_HASH_SIZE);
    status = junq_sha256(salt_input, sizeof(salt_input), salt_hash);
    if (status != JUNQ_OK) {
        junq_secure_zero(password, sizeof(password));
        return status;
    }
    memcpy(salt, salt_hash, sizeof(salt));
    junq_secure_zero(salt_hash, sizeof(salt_hash));
    status = junq_argon2id(password, sizeof(password), salt, sizeof(salt),
                           params->iterations, params->memory_kib,
                           params->lanes, out, JUNQ_HASH_SIZE);
    junq_secure_zero(password, sizeof(password));
    junq_secure_zero(salt, sizeof(salt));
    return status;
}

junq_status junq_pow_antisysbil_mint(
    uint8_t params_id, uint8_t scope, const uint8_t seed[JUNQ_HASH_SIZE],
    const uint8_t subject[JUNQ_HASH_SIZE], uint8_t difficulty_bits,
    uint8_t nonce[JUNQ_POW_ANTISYBIL_NONCE_SIZE],
    uint8_t ticket[JUNQ_HASH_SIZE])
{
    uint8_t digest[JUNQ_HASH_SIZE];
    junq_status status;
    unsigned carry;

    if (seed == NULL || subject == NULL || nonce == NULL || ticket == NULL ||
        difficulty_bits > JUNQ_POW_ANTISYBIL_MAX_BITS) {
        return JUNQ_ERR_INVALID;
    }
    if (junq_pow_params_get(params_id) == NULL) {
        return JUNQ_ERR_UNSUPPORTED;
    }
    status = junq_crypto_init();
    if (status != JUNQ_OK) {
        return status;
    }
    for (;;) {
        status = junq_pow_antisysbil_compute(params_id, scope, seed, subject,
                                             nonce, digest);
        if (status != JUNQ_OK) {
            junq_secure_zero(digest, sizeof(digest));
            return status;
        }
        if (junq_pow_leading_zero_bits(digest, difficulty_bits)) {
            memcpy(ticket, digest, JUNQ_HASH_SIZE);
            junq_secure_zero(digest, sizeof(digest));
            return JUNQ_OK;
        }
        carry = 1u;
        for (size_t i = 0u; i < JUNQ_POW_ANTISYBIL_NONCE_SIZE && carry; i++) {
            unsigned sum = (unsigned)nonce[i] + carry;

            nonce[i] = (uint8_t)sum;
            carry = sum >> 8;
        }
    }
}

junq_status junq_pow_antisysbil_verify(
    uint8_t params_id, uint8_t scope, const uint8_t seed[JUNQ_HASH_SIZE],
    const uint8_t subject[JUNQ_HASH_SIZE], uint8_t difficulty_bits,
    const uint8_t nonce[JUNQ_POW_ANTISYBIL_NONCE_SIZE],
    const uint8_t ticket[JUNQ_HASH_SIZE])
{
    uint8_t expected[JUNQ_HASH_SIZE];
    junq_status status;

    if (seed == NULL || subject == NULL || nonce == NULL || ticket == NULL ||
        difficulty_bits > JUNQ_POW_ANTISYBIL_MAX_BITS) {
        return JUNQ_ERR_INVALID;
    }
    if (junq_pow_params_get(params_id) == NULL) {
        return JUNQ_ERR_UNSUPPORTED;
    }
    if (junq_crypto_init() != JUNQ_OK) {
        return JUNQ_ERR_CRYPTO;
    }
    status = junq_pow_antisysbil_compute(params_id, scope, seed, subject,
                                         nonce, expected);
    if (status != JUNQ_OK) {
        return status;
    }
    if (!junq_ct_equal(expected, ticket, JUNQ_HASH_SIZE) ||
        !junq_pow_leading_zero_bits(expected, difficulty_bits)) {
        status = JUNQ_ERR_POW;
    }
    junq_secure_zero(expected, sizeof(expected));
    return status;
}
