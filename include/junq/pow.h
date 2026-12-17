#ifndef JUNQ_POW_H
#define JUNQ_POW_H

#include <stddef.h>
#include <stdint.h>

#include "junq/crypto.h"
#include "junq/status.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Route payment is one Argon2id computation per route, not per hop.
 * params_id 0 is a fast test profile; params_id 1 is the production v0
 * profile sized for roughly 1.5 s on a mid-range phone.
 */
#define JUNQ_POW_PARAMS_TEST 0u
#define JUNQ_POW_PARAMS_V0 1u
/* Cheap anti-Sybil profiles for control/descriptor and admission messages. */
#define JUNQ_POW_PARAMS_CONTROL 2u
#define JUNQ_POW_PARAMS_ADMISSION 3u

#define JUNQ_POW_ANTISYBIL_NONCE_SIZE 16u
#define JUNQ_POW_ANTISYBIL_MAX_BITS 32u

/* Domain separators for anti-Sybil Argon2id tickets. */
#define JUNQ_POW_SCOPE_ADMISSION 1u
#define JUNQ_POW_SCOPE_CONTROL 2u
#define JUNQ_POW_SCOPE_STORAGE 3u

typedef struct junq_pow_params {
    uint8_t id;
    uint32_t memory_kib;
    uint32_t iterations;
    uint32_t lanes;
    uint32_t expected_ms; /* metadata only, not a protocol value */
} junq_pow_params;

/* Returns NULL for an unknown id. */
const junq_pow_params *junq_pow_params_get(uint8_t params_id);

/*
 * ticket = Argon2id(
 *   password = "junq-route-pow-v1" || seed || route_id || client_id,
 *   salt     = SHA256("junq-route-pow-salt-v1" || seed || route_id)[0..15],
 *   params_id)
 *
 * client_id is the transport node id of the sender (the entry relay sees it
 * as the message source).
 */
junq_status junq_pow_route_ticket(uint8_t params_id,
                                  const uint8_t seed[JUNQ_HASH_SIZE],
                                  const uint8_t route_id[16],
                                  const uint8_t client_id[32],
                                  uint8_t ticket[JUNQ_HASH_SIZE]);

/* Recomputes the ticket and compares in constant time. */
junq_status junq_pow_route_verify(uint8_t params_id,
                                  const uint8_t seed[JUNQ_HASH_SIZE],
                                  const uint8_t route_id[16],
                                  const uint8_t client_id[32],
                                  const uint8_t ticket[JUNQ_HASH_SIZE]);

/*
 * Small anti-Sybil Argon2id PoW bound to a finalized beacon seed, a scope
 * (admission/control) and a 32-byte subject (usually a hash of the expensive
 * request). The ticket is the Argon2id digest whose first difficulty_bits
 * bits are zero. mint() repeatedly hashes the caller-supplied starting nonce
 * (as an incrementing 128-bit little-endian counter) until the target is met
 * and returns the winning nonce and digest. verify() recomputes once and
 * checks both the digest and the zero-bit prefix. Parameters are versioned
 * via params_id; use JUNQ_POW_PARAMS_CONTROL/ADMISSION (or TEST in tests).
 */
junq_status junq_pow_antisysbil_mint(
    uint8_t params_id, uint8_t scope,
    const uint8_t seed[JUNQ_HASH_SIZE],
    const uint8_t subject[JUNQ_HASH_SIZE], uint8_t difficulty_bits,
    uint8_t nonce[JUNQ_POW_ANTISYBIL_NONCE_SIZE],
    uint8_t ticket[JUNQ_HASH_SIZE]);
junq_status junq_pow_antisysbil_verify(
    uint8_t params_id, uint8_t scope,
    const uint8_t seed[JUNQ_HASH_SIZE],
    const uint8_t subject[JUNQ_HASH_SIZE], uint8_t difficulty_bits,
    const uint8_t nonce[JUNQ_POW_ANTISYBIL_NONCE_SIZE],
    const uint8_t ticket[JUNQ_HASH_SIZE]);

/*
 * PoW epoch window: the current finalized seed epoch and the previous one
 * are accepted. latest_epoch == 0 accepts only epoch 0.
 */
int junq_pow_epoch_allowed(uint64_t latest_epoch, uint64_t ticket_epoch);

#ifdef __cplusplus
}
#endif

#endif /* JUNQ_POW_H */
