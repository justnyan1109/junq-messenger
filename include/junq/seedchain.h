#ifndef JUNQ_SEEDCHAIN_H
#define JUNQ_SEEDCHAIN_H

#include <stddef.h>
#include <stdint.h>

#include "junq/crypto.h"
#include "junq/identity.h"
#include "junq/node_id.h"
#include "junq/status.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Global seed chain: each finalized 15-second epoch seed is linked to the
 * previous finalized entry by a hash chain. A checkpoint signs the chain head
 * with a quorum of hybrid beacon keys; clients verify the whole history with
 * one checkpoint signature plus a trusted anchor.
 *
 * Epochs are wall-clock aligned by the host: for epoch_ms=15000 the epoch
 * number is floor(unix_ms / 15000), so boundaries fall on 15/30/45/60
 * seconds of each minute.
 */
#define JUNQ_SEEDCHAIN_HASH_SIZE JUNQ_HASH_SIZE
#define JUNQ_SEEDCHAIN_MAX_SIGNERS 32u
#define JUNQ_SEEDCHAIN_CHECKPOINT_VERSION 1u
#define JUNQ_SEEDCHAIN_SIGNER_WIRE_SIZE \
    (JUNQ_NODE_ID_SIZE + JUNQ_HYBRID_SIGN_PUBLIC_SIZE + \
     JUNQ_HYBRID_SIGNATURE_SIZE)
#define JUNQ_SEEDCHAIN_CP_HEADER_SIZE 52u
#define JUNQ_SEEDCHAIN_CHECKPOINT_WIRE_MAX \
    (JUNQ_SEEDCHAIN_CP_HEADER_SIZE + \
     JUNQ_SEEDCHAIN_MAX_SIGNERS * JUNQ_SEEDCHAIN_SIGNER_WIRE_SIZE)

typedef struct junq_seedchain_entry {
    uint64_t epoch;
    uint8_t seed[JUNQ_HASH_SIZE];
    uint8_t prev_hash[JUNQ_HASH_SIZE];
    uint8_t hash[JUNQ_HASH_SIZE];
} junq_seedchain_entry;

typedef struct junq_seedchain_signer {
    junq_node_id node_id;
    uint8_t sign_pk[JUNQ_HYBRID_SIGN_PUBLIC_SIZE];
    uint8_t signature[JUNQ_HYBRID_SIGNATURE_SIZE];
} junq_seedchain_signer;

typedef struct junq_seedchain_checkpoint {
    uint32_t version;
    uint64_t epoch;
    uint8_t head_hash[JUNQ_HASH_SIZE];
    uint32_t signer_count;
    junq_seedchain_signer signers[JUNQ_SEEDCHAIN_MAX_SIGNERS];
} junq_seedchain_checkpoint;

typedef struct junq_seedchain_allowlist_entry {
    junq_node_id node_id;
    uint8_t sign_pk[JUNQ_HYBRID_SIGN_PUBLIC_SIZE];
} junq_seedchain_allowlist_entry;

/*
 * Computes hash = SHA256("junq-seedchain-entry-v1" || prev_hash || epoch ||
 * seed) with epoch encoded as big-endian uint64.
 */
junq_status junq_seedchain_entry_hash(
    const uint8_t prev_hash[JUNQ_SEEDCHAIN_HASH_SIZE], uint64_t epoch,
    const uint8_t seed[JUNQ_SEEDCHAIN_HASH_SIZE],
    uint8_t out_hash[JUNQ_SEEDCHAIN_HASH_SIZE]);

/* Fills entry->{epoch,seed,prev_hash,hash}. Returns JUNQ_ERR_INVALID on NULL. */
junq_status junq_seedchain_entry_init(
    junq_seedchain_entry *entry, uint64_t epoch,
    const uint8_t seed[JUNQ_SEEDCHAIN_HASH_SIZE],
    const uint8_t prev_hash[JUNQ_SEEDCHAIN_HASH_SIZE]);

/*
 * Recomputes the entry hash from prev_hash/epoch/seed and compares it with
 * entry->hash. Returns JUNQ_ERR_CRYPTO on mismatch.
 */
junq_status junq_seedchain_entry_verify(
    const uint8_t prev_hash[JUNQ_SEEDCHAIN_HASH_SIZE],
    const junq_seedchain_entry *entry);

/*
 * Digest signed by checkpoint signers:
 * SHA256("junq-seedchain-checkpoint-v1" || version_be32 || epoch_be64 ||
 * head_hash).
 */
junq_status junq_seedchain_checkpoint_digest(
    uint64_t epoch, const uint8_t head_hash[JUNQ_SEEDCHAIN_HASH_SIZE],
    uint8_t out_digest[JUNQ_SEEDCHAIN_HASH_SIZE]);

junq_status junq_seedchain_checkpoint_init(
    junq_seedchain_checkpoint *checkpoint, uint64_t epoch,
    const uint8_t head_hash[JUNQ_SEEDCHAIN_HASH_SIZE]);

/*
 * Signs the checkpoint digest with identity and appends a signer entry.
 * node_id is the federation/beacon node id of the signer. Duplicate node ids
 * (including the same local signer) are rejected with JUNQ_ERR_STATE.
 * Full signer table returns JUNQ_ERR_LIMIT.
 */
junq_status junq_seedchain_checkpoint_add_signer(
    junq_seedchain_checkpoint *checkpoint, const junq_node_id *node_id,
    const junq_identity *identity);

/*
 * Wire codec for checkpoint:
 *   magic "JSC1" || version_be32 || epoch_be64 || head_hash[32] ||
 *   signer_count_be32 || signer_count * (node_id[32] || sign_pk ||
 *   signature).
 * Encode returns JUNQ_ERR_LIMIT when cap is too small. Decode validates
 * magic/version/count/exact length but does not verify signatures (use
 * junq_seedchain_checkpoint_verify for that).
 */
junq_status junq_seedchain_checkpoint_encode(
    const junq_seedchain_checkpoint *checkpoint, uint8_t *out, size_t cap,
    size_t *out_len);
junq_status junq_seedchain_checkpoint_decode(
    const uint8_t *data, size_t len, junq_seedchain_checkpoint *out);

/*
 * Verifies all signatures in checkpoint, distinct signer ids, allowlist
 * membership (when allowlist is non-NULL) and signer_count >= threshold.
 * Returns JUNQ_ERR_AGAIN when signer_count < threshold, JUNQ_ERR_CRYPTO on a
 * bad signature/duplicate/not-allowed signer, JUNQ_ERR_INVALID on malformed
 * input.
 */
junq_status junq_seedchain_checkpoint_verify(
    const junq_seedchain_checkpoint *checkpoint,
    const junq_seedchain_allowlist_entry *allowlist, size_t allowlist_count,
    uint32_t threshold);

/*
 * Verifies a history slice from an anchor:
 * - if entries[0].epoch == anchor_epoch, entries[0].hash must equal
 *   anchor_hash (anchor is the trusted hash of that entry);
 * - if entries[0].epoch > anchor_epoch, entries[0].prev_hash must equal
 *   anchor_hash (anchor is the trusted hash just before the slice);
 * - entries must have strictly increasing epochs and linked hashes;
 * - checkpoint must be for the last entry epoch with matching head_hash and
 *   pass checkpoint_verify().
 * Gaps in epoch numbers are allowed because an epoch that did not reach
 * quorum is intentionally absent (no fallback).
 */
junq_status junq_seedchain_verify_history(
    const junq_seedchain_entry *entries, size_t count, uint64_t anchor_epoch,
    const uint8_t anchor_hash[JUNQ_SEEDCHAIN_HASH_SIZE],
    const junq_seedchain_checkpoint *checkpoint,
    const junq_seedchain_allowlist_entry *allowlist, size_t allowlist_count,
    uint32_t threshold);

#ifdef __cplusplus
}
#endif

#endif /* JUNQ_SEEDCHAIN_H */
