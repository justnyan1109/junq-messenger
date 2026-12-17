#ifndef JUNQ_BEACON_H
#define JUNQ_BEACON_H

#include <stddef.h>
#include <stdint.h>

#include "junq/crypto.h"
#include "junq/identity.h"
#include "junq/node_id.h"
#include "junq/seedchain.h"
#include "junq/status.h"

#ifdef __cplusplus
extern "C" {
#endif

#define JUNQ_BEACON_SEED_SIZE JUNQ_HASH_SIZE
#define JUNQ_BEACON_EPOCH_RING 8u
#define JUNQ_BEACON_MAX_PARTICIPANTS 32u
#define JUNQ_BEACON_MSG_HEADER_SIZE 46u
#define JUNQ_BEACON_MSG_SIZE \
    (JUNQ_BEACON_MSG_HEADER_SIZE + JUNQ_HYBRID_SIGN_PUBLIC_SIZE + \
     JUNQ_HYBRID_SIGNATURE_SIZE)
#define JUNQ_BEACON_DEFAULT_EPOCH_MS 15000u
#define JUNQ_BEACON_DEFAULT_THRESHOLD 2u

typedef struct junq_beacon_config {
    junq_node_id node_id;
    /*
     * Hybrid identity used to sign commit/reveal messages. Required by
     * junq_beacon_new(); borrowed only during construction (copied).
     */
    const junq_identity *identity;
    uint64_t epoch_ms;
    uint32_t threshold;
    uint32_t max_participants;
    /*
     * Cover/data entropy sampling: 0 = mix every observation, N = mix about
     * 2^-N of them using a secret per-beacon key. 3 (1/8) is a good default.
     */
    uint32_t entropy_sample_bits;
} junq_beacon_config;

/*
 * Broadcast callback. The implementation sends data to all seed peers; the
 * beacon itself does not know the peer list. The callback must not call back
 * into the same beacon.
 */
typedef void (*junq_beacon_broadcast_fn)(void *ctx, const uint8_t *data,
                                         size_t len);

typedef struct junq_beacon_seed_entry {
    uint64_t epoch;
    uint8_t seed[JUNQ_BEACON_SEED_SIZE];
    int finalized;
    int fallback;
} junq_beacon_seed_entry;

typedef struct junq_beacon_participant {
    junq_node_id id;
    uint8_t sign_pk[JUNQ_HYBRID_SIGN_PUBLIC_SIZE];
    uint8_t commit[JUNQ_BEACON_SEED_SIZE];
    uint8_t reveal[JUNQ_BEACON_SEED_SIZE];
    int has_sign_pk;
    int has_commit;
    int has_reveal;
    int valid;
} junq_beacon_participant;

/* One revealed share used to independently verify a finalized round seed. */
typedef struct junq_beacon_reveal {
    junq_node_id node_id;
    uint8_t commit[JUNQ_BEACON_SEED_SIZE];
    uint8_t reveal[JUNQ_BEACON_SEED_SIZE];
} junq_beacon_reveal;

typedef struct junq_beacon junq_beacon;

junq_status junq_beacon_config_default(const junq_node_id *node_id,
                                       junq_beacon_config *out);

/*
 * Creates a seed participant. broadcast may be NULL for a local/no-network
 * beacon; generation still works but no peers receive it.
 */
junq_beacon *junq_beacon_new(const junq_beacon_config *config,
                             junq_beacon_broadcast_fn broadcast, void *ctx);
void junq_beacon_free(junq_beacon *beacon);

/*
 * Wall-clock epoch alignment helper. For epoch_ms=15000 and Unix time now_ms
 * the epoch is floor(now_ms / 15000), i.e. boundaries are at 15/30/45/60
 * seconds of every minute. Returns JUNQ_ERR_INVALID for NULL/zero epoch_ms.
 */
junq_status junq_beacon_epoch_at(uint64_t now_ms, uint64_t epoch_ms,
                                 uint64_t *out_epoch);

/*
 * Advances the epoch state machine: starts an epoch, broadcasts the commit,
 * then the reveal at the half-epoch, and finalizes the previous epoch when
 * the clock crosses the boundary. Call it regularly from the same loop that
 * delivers control messages.
 */
junq_status junq_beacon_tick(junq_beacon *beacon, uint64_t now_ms);

/*
 * Consumes one control-channel message. src comes from the transport and is
 * the participant id; messages for other epochs are ignored with
 * JUNQ_ERR_NOT_FOUND.
 */
junq_status junq_beacon_on_message(junq_beacon *beacon,
                                   const junq_node_id *src,
                                   const uint8_t *data, size_t len);

/*
 * Looks up a finalized seed for an epoch. There is no predictable fallback:
 * a round that did not reach the participant threshold is not finalized and
 * returns JUNQ_ERR_NOT_FOUND. On success out_fallback is always 0 (kept for
 * source compatibility).
 */
junq_status junq_beacon_seed_for_epoch(const junq_beacon *beacon,
                                       uint64_t epoch,
                                       uint8_t out_seed[JUNQ_BEACON_SEED_SIZE],
                                       int *out_fallback);

/* Highest finalized epoch in the ring. */
junq_status junq_beacon_latest_seed(const junq_beacon *beacon,
                                    uint64_t *out_epoch,
                                    uint8_t out_seed[JUNQ_BEACON_SEED_SIZE],
                                    int *out_fallback);

uint64_t junq_beacon_current_epoch(const junq_beacon *beacon);

/*
 * Full finalized seed chain maintained by the beacon. Entries are ordered by
 * strictly increasing epoch and linked via prev_hash/hash; finalized epochs
 * that missed quorum are intentionally absent. history_entry copies one
 * entry; chain_head copies the latest finalized entry.
 */
size_t junq_beacon_history_count(const junq_beacon *beacon);
junq_status junq_beacon_history_entry(const junq_beacon *beacon,
                                      size_t index,
                                      junq_seedchain_entry *out);
junq_status junq_beacon_chain_head(const junq_beacon *beacon,
                                   junq_seedchain_entry *out_head);

/*
 * Imports a verified historical seed chain slice into an empty beacon
 * (bootstrap / history sync for a fresh node). entries must start at genesis
 * (entries[0].prev_hash is all zero), be strictly increasing and hash-linked,
 * and end at checkpoint; checkpoint must satisfy the allowlist/threshold.
 * On success history is populated, chain_head/seed_prev continue from the
 * last imported entry, and seed_for_epoch() can resolve imported epochs
 * (including hour-start storage seeds). Ring state is untouched so the beacon
 * continues finalizing new epochs normally. Returns JUNQ_ERR_STATE if the
 * beacon already has history or is active.
 */
junq_status junq_beacon_import_history(
    junq_beacon *beacon, const junq_seedchain_entry *entries, size_t count,
    const junq_seedchain_checkpoint *checkpoint,
    const junq_seedchain_allowlist_entry *allowlist, size_t allowlist_count,
    uint32_t threshold);

/*
 * Mixes observed bytes (including cover cells) into the local entropy pool.
 * The next epoch reveal is SHA256(secret_random || pool), so cover noise
 * contributes variability, but the secret random remains the security root.
 */
junq_status junq_beacon_mix_entropy(junq_beacon *beacon, const void *data,
                                    size_t len, uint64_t now_ms);

/*
 * Like mix_entropy, but only about 2^-sample_bits observations are mixed.
 * The sampling key is secret, so an outside sender cannot deterministically
 * force a particular observation into the pool. Control messages should use
 * the non-sampled function.
 */
junq_status junq_beacon_mix_entropy_sampled(junq_beacon *beacon,
                                            const void *data, size_t len,
                                            uint64_t now_ms);

/* Diagnostic/test view of the current 32-byte pool. */
junq_status junq_beacon_entropy_digest(const junq_beacon *beacon,
                                       uint8_t out[JUNQ_HASH_SIZE]);

/*
 * Public verification helpers. commit_hash computes the canonical commit for
 * (seed_prev, epoch, node_id, reveal). derive_seed validates every reveal's
 * commit, rejects duplicate node ids and insufficient quorum, sorts the
 * entries by node id and derives the same seed as the beacon.
 */
junq_status junq_beacon_commit_hash(
    const uint8_t seed_prev[JUNQ_BEACON_SEED_SIZE], uint64_t epoch,
    const junq_node_id *node_id,
    const uint8_t reveal[JUNQ_BEACON_SEED_SIZE],
    uint8_t out_commit[JUNQ_BEACON_SEED_SIZE]);

junq_status junq_beacon_derive_seed(
    uint64_t epoch, const uint8_t seed_prev[JUNQ_BEACON_SEED_SIZE],
    const junq_beacon_reveal *reveals, size_t count, uint32_t threshold,
    uint8_t out_seed[JUNQ_BEACON_SEED_SIZE]);

#ifdef __cplusplus
}
#endif

#endif /* JUNQ_BEACON_H */
