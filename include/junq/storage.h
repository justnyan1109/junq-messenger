#ifndef JUNQ_STORAGE_H
#define JUNQ_STORAGE_H

#include <stddef.h>
#include <stdint.h>

#include "junq/crypto.h"
#include "junq/identity.h"
#include "junq/pow.h"
#include "junq/status.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Blind storage core (M3): fixed-size PQ-KEM sealed records, deterministic
 * column derivation, storage-PoW bound to seed_hour + record time, and a
 * bounded table with deterministic top-S value eviction.
 *
 * Generation: a storage table can hold multiple parameter generations
 * (version, column_count C, rows_per_column S, record_size, ...). put()
 * writes to the latest generation; get_column() addresses a specific
 * generation version (0 = latest), so old column layouts stay readable after
 * an adaptive column_count change until records expire/cleanup.
 */
#define JUNQ_STORAGE_RECORD_DEFAULT_SIZE 16384u
#define JUNQ_STORAGE_RECORD_MIN_SIZE 2048u
#define JUNQ_STORAGE_RECORD_MAX_SIZE 16384u
#define JUNQ_STORAGE_MAX_COLUMNS 65535u
#define JUNQ_STORAGE_MAX_ROWS_PER_COLUMN 1024u
#define JUNQ_STORAGE_MAX_GENERATIONS 8u
#define JUNQ_STORAGE_SALT_MAX 64u
#define JUNQ_STORAGE_POW_NONCE_SIZE JUNQ_POW_ANTISYBIL_NONCE_SIZE
#define JUNQ_STORAGE_POW_TICKET_SIZE JUNQ_HASH_SIZE
#define JUNQ_STORAGE_RECORD_VERSION 1u
#define JUNQ_STORAGE_RECORD_MAGIC0 'J'
#define JUNQ_STORAGE_RECORD_MAGIC1 'B'
#define JUNQ_STORAGE_RECORD_MAGIC2 'S'
#define JUNQ_STORAGE_RECORD_MAGIC3 '1'
#define JUNQ_STORAGE_RECORD_FLAG_UNSALTED 0x01u
#define JUNQ_STORAGE_RECORD_OFF_VERSION 4u
#define JUNQ_STORAGE_RECORD_OFF_POW_PARAMS 5u
#define JUNQ_STORAGE_RECORD_OFF_POW_DIFF 6u
#define JUNQ_STORAGE_RECORD_OFF_FLAGS 7u
#define JUNQ_STORAGE_RECORD_OFF_POW_EPOCH 8u
#define JUNQ_STORAGE_RECORD_OFF_CREATED 16u
#define JUNQ_STORAGE_RECORD_OFF_POW_NONCE 24u
#define JUNQ_STORAGE_RECORD_OFF_POW_TICKET 40u
#define JUNQ_STORAGE_RECORD_OFF_KEM_CT 72u
#define JUNQ_STORAGE_RECORD_HEADER_SIZE 72u
#define JUNQ_STORAGE_RECORD_PLAINTEXT_MAX \
    (JUNQ_STORAGE_RECORD_MAX_SIZE - JUNQ_STORAGE_RECORD_HEADER_SIZE - \
     JUNQ_HYBRID_KEM_CIPHERTEXT_SIZE - JUNQ_TAG_SIZE - 2u)

#define JUNQ_STORAGE_DEFAULT_MAX_AGE_MS (60ull * 24ull * 3600ull * 1000ull)
#define JUNQ_STORAGE_DEFAULT_FUTURE_SKEW_MS (5ull * 60ull * 1000ull)
#define JUNQ_STORAGE_DEFAULT_VALUE_DECAY_MS \
    (30ull * 24ull * 3600ull * 1000ull)

typedef struct junq_storage_params {
    uint32_t version;             /* generation/params version >= 1 */
    uint32_t column_count;        /* C */
    uint32_t rows_per_column;     /* S_fed */
    uint32_t record_size;         /* fixed wire record size */
    uint32_t epoch_ms;            /* 15000; must divide 3600000 */
    uint8_t pow_params_id;        /* Argon2id PoW profile */
    uint8_t min_pow_difficulty;   /* leading zero bits accepted */
    uint8_t max_pow_difficulty;   /* cap for value calculation */
    uint8_t reserved;
    uint64_t max_age_ms;          /* record TTL from created_at */
    uint64_t future_skew_ms;      /* allowed created_at in future */
    uint64_t value_decay_ms;      /* age penalty timescale */
    uint64_t value_scale;         /* integer scale for priority */
} junq_storage_params;

typedef struct junq_storage_record_info {
    uint8_t pow_params_id;
    uint8_t pow_difficulty_bits;
    uint8_t flags;
    uint64_t pow_seed_epoch;
    uint64_t created_at_ms;
    uint8_t pow_nonce[JUNQ_STORAGE_POW_NONCE_SIZE];
    uint8_t pow_ticket[JUNQ_STORAGE_POW_TICKET_SIZE];
} junq_storage_record_info;

typedef struct junq_storage_stats {
    uint64_t puts;
    uint64_t put_rejected_pow;
    uint64_t put_rejected_policy;
    uint64_t put_rejected_full;
    uint64_t duplicates;
    uint64_t evicted;
    uint64_t expired;
    uint64_t live_records;
} junq_storage_stats;

typedef struct junq_storage junq_storage;

void junq_storage_params_default(junq_storage_params *params);
junq_status junq_storage_params_validate(const junq_storage_params *params);

/*
 * Column index: SHA256(domain || seed_hour || column_count_be32 || salt/pk)
 * first 4 bytes mod column_count. Salt mode domain is
 * "junq-storage-col-salt-v1"; unsalted first-contact fallback uses
 * recipient hybrid KEM public key with domain "junq-storage-col-pk-v1".
 */
junq_status junq_storage_column_for_salt(
    const junq_storage_params *params,
    const uint8_t seed_hour[JUNQ_HASH_SIZE], const uint8_t *salt,
    size_t salt_len, uint32_t *out_column);
junq_status junq_storage_column_for_pk(
    const junq_storage_params *params,
    const uint8_t seed_hour[JUNQ_HASH_SIZE],
    const uint8_t recipient_kem_pk[JUNQ_HYBRID_KEM_PUBLIC_SIZE],
    uint32_t *out_column);

/* Hour-start epoch number for created_at_ms: 240 epochs/hour at 15000 ms. */
junq_status junq_storage_hour_seed_epoch(
    const junq_storage_params *params, uint64_t created_at_ms,
    uint64_t *out_seed_epoch);

/*
 * Seals a fixed-size record to recipient_kem_pk and mints storage-PoW bound
 * to seed_hour (the seed of the hour-start epoch computed from
 * created_at_ms). payload may be NULL only when payload_len == 0. pow fields
 * (nonce/ticket) are outside AEAD and filled after sealing.
 */
junq_status junq_storage_record_seal(
    const junq_storage_params *params,
    const uint8_t seed_hour[JUNQ_HASH_SIZE], uint64_t created_at_ms,
    uint8_t pow_difficulty_bits, uint8_t flags,
    const uint8_t recipient_kem_pk[JUNQ_HYBRID_KEM_PUBLIC_SIZE],
    const uint8_t *payload, size_t payload_len, uint8_t *out_record,
    size_t out_cap, size_t *out_len);

junq_status junq_storage_record_inspect(
    const uint8_t *record, size_t record_len,
    junq_storage_record_info *out_info);
junq_status junq_storage_record_open(
    const junq_identity *recipient, const uint8_t *record, size_t record_len,
    uint8_t *out_payload, size_t cap, size_t *out_len,
    junq_storage_record_info *out_info);
junq_status junq_storage_record_subject(
    const uint8_t *record, size_t record_len,
    uint8_t out_subject[JUNQ_HASH_SIZE]);
junq_status junq_storage_record_verify_pow(
    const uint8_t *record, size_t record_len,
    const uint8_t seed_hour[JUNQ_HASH_SIZE]);
junq_status junq_storage_record_hash(const uint8_t *record, size_t record_len,
                                     uint8_t out_hash[JUNQ_HASH_SIZE]);

/*
 * Deterministic value/priority used for top-S eviction:
 *   d = min(difficulty_bits, max_pow_difficulty)
 *   weight = (d == 0) ? 1 : (1 << d) * d
 *   priority = (weight * value_scale) /
 *              (1 + age_ms / value_decay_ms)
 * age_ms = now_ms > created_at_ms ? now_ms - created_at_ms : 0.
 * Higher priority wins; ties are broken by lexicographically smaller
 * record hash (see storage insert).
 */
junq_status junq_storage_record_priority(
    const junq_storage_params *params, const junq_storage_record_info *info,
    uint64_t now_ms, uint64_t *out_priority);

junq_storage *junq_storage_new(const junq_storage_params *params);
void junq_storage_free(junq_storage *storage);
/* Adds a new parameters generation; versions must be unique and >=1. */
junq_status junq_storage_add_generation(junq_storage *storage,
                                        const junq_storage_params *params);

/*
 * Inserts a sealed record into column of the latest generation. Verifies
 * record format, PoW with seed_hour, epoch->created_at hour relation,
 * difficulty >= min, future skew and max_age at now_ms. Existing duplicates
 * (same record hash) are acknowledged as no-op. If the column is full and
 * the new record is not better than the current worst by priority/hash,
 * returns JUNQ_ERR_LIMIT.
 */
junq_status junq_storage_put(junq_storage *storage, uint32_t column,
                             const uint8_t *record, size_t record_len,
                             const uint8_t seed_hour[JUNQ_HASH_SIZE],
                             uint64_t now_ms);

/*
 * Copies all records of a column (generation_version 0 = latest) into out.
 * out must have room for count * record_size; otherwise JUNQ_ERR_LIMIT.
 * *out_count receives the number copied; *out_record_size receives the
 * generation's record_size.
 */
junq_status junq_storage_get_column(const junq_storage *storage,
                                    uint32_t generation_version,
                                    uint32_t column, uint8_t *out,
                                    size_t cap, size_t *out_count,
                                    size_t *out_record_size);
size_t junq_storage_column_count(const junq_storage *storage,
                                 uint32_t generation_version, uint32_t column);
/*
 * Copies the index-th record of a column (0-based among live slots) for sync
 * and replication. Returns JUNQ_ERR_NOT_FOUND when index >= count and
 * JUNQ_ERR_LIMIT when cap < record_size.
 */
junq_status junq_storage_record_get(const junq_storage *storage,
                                    uint32_t generation_version,
                                    uint32_t column, size_t index,
                                    uint8_t *out, size_t cap,
                                    size_t *out_len);
/* Copies generation parameters (0 = latest) or returns JUNQ_ERR_NOT_FOUND. */
junq_status junq_storage_generation_params(
    const junq_storage *storage, uint32_t generation_version,
    junq_storage_params *out_params);
/* Removes records older than max_age_ms in every generation. */
junq_status junq_storage_cleanup(junq_storage *storage, uint64_t now_ms);
const junq_storage_stats *junq_storage_stats_get(const junq_storage *storage);

/*
 * Disk/transfer serialization v0 (JQST format): exports all live generations
 * (params + records, without trusting/rewriting ciphertext) into a binary
 * buffer and imports it back. import() validates format/params/record headers
 * and returns a new storage or NULL on malformed input.
 */
junq_status junq_storage_export_size(const junq_storage *storage,
                                     size_t *out_size);
junq_status junq_storage_export(const junq_storage *storage, uint8_t *out,
                                size_t cap, size_t *out_len);
junq_storage *junq_storage_import(const uint8_t *data, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* JUNQ_STORAGE_H */
