#ifndef JUNQ_BS_SYNC_H
#define JUNQ_BS_SYNC_H

#include <stddef.h>
#include <stdint.h>

#include "junq/beacon.h"
#include "junq/status.h"
#include "junq/storage.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * BS-global replica synchronization core (M5): pulls records present in a
 * remote replica into the local replica column by column, skipping records
 * whose hash is already present locally and verifying every accepted record
 * through junq_storage_put (PoW with seed_hour from the local beacon history,
 * TTL/skew, top-S_fed eviction).
 *
 * Replicas must be the same generation/version, same column_count and
 * record_size; rows_per_column (S_fed) may differ, so a larger replica keeps
 * a superset of higher-value records while a smaller replica keeps only its
 * top slice. Calling pull in both directions converges the replicas to the
 * deterministic top-S slices of the union.
 *
 * v0 is an in-process anti-entropy core (hash membership + missing record
 * pull); a leased/digest wire protocol around it is layered later.
 */
typedef struct junq_bs_sync_stats {
    uint64_t columns;
    uint64_t remote_records;
    uint64_t missing;
    uint64_t inserted;
    uint64_t rejected;
    uint64_t duplicates;
} junq_bs_sync_stats;

junq_status junq_bs_sync_pull(junq_storage *local,
                              const junq_storage *remote,
                              const junq_beacon *beacon, uint64_t now_ms,
                              junq_bs_sync_stats *out_stats);

#ifdef __cplusplus
}
#endif

#endif /* JUNQ_BS_SYNC_H */
