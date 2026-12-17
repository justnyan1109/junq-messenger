#include "junq/bs_sync.h"

#include <stdlib.h>
#include <string.h>

static int junq_bs_sync_local_has_hash(const junq_storage *local,
                                       uint32_t column, uint32_t rows,
                                       uint32_t record_size,
                                       const uint8_t hash[JUNQ_HASH_SIZE])
{
    uint8_t *record;
    size_t i;
    int found = 0;

    record = (uint8_t *)malloc(record_size);
    if (record == NULL) {
        return 0;
    }
    for (i = 0u; i < rows; i++) {
        size_t len = 0u;
        uint8_t local_hash[JUNQ_HASH_SIZE];

        if (junq_storage_record_get(local, 0u, column, i, record,
                                    record_size, &len) != JUNQ_OK) {
            break;
        }
        if (junq_storage_record_hash(record, len, local_hash) == JUNQ_OK &&
            memcmp(local_hash, hash, JUNQ_HASH_SIZE) == 0) {
            found = 1;
            break;
        }
    }
    junq_secure_zero(record, record_size);
    free(record);
    return found;
}

junq_status junq_bs_sync_pull(junq_storage *local,
                              const junq_storage *remote,
                              const junq_beacon *beacon, uint64_t now_ms,
                              junq_bs_sync_stats *out_stats)
{
    junq_storage_params local_params;
    junq_storage_params remote_params;
    junq_bs_sync_stats stats;
    uint8_t *record_remote;
    uint8_t *record_local;
    uint32_t column;
    junq_status status;

    if (local == NULL || remote == NULL || beacon == NULL) {
        return JUNQ_ERR_INVALID;
    }
    memset(&stats, 0, sizeof(stats));
    status = junq_storage_generation_params(local, 0u, &local_params);
    if (status != JUNQ_OK) {
        return status;
    }
    status = junq_storage_generation_params(remote, 0u, &remote_params);
    if (status != JUNQ_OK) {
        return status;
    }
    if (local_params.version != remote_params.version ||
        local_params.column_count != remote_params.column_count ||
        local_params.record_size != remote_params.record_size) {
        return JUNQ_ERR_STATE;
    }
    record_remote = (uint8_t *)malloc(local_params.record_size);
    record_local = (uint8_t *)malloc(local_params.record_size);
    if (record_remote == NULL || record_local == NULL) {
        free(record_remote);
        free(record_local);
        return JUNQ_ERR_NOMEM;
    }
    for (column = 0u; column < local_params.column_count; column++) {
        size_t remote_count =
            junq_storage_column_count(remote, 0u, column);
        size_t i;

        stats.columns++;
        for (i = 0u; i < remote_count; i++) {
            size_t len = 0u;
            uint8_t hash[JUNQ_HASH_SIZE];
            junq_storage_record_info info;
            uint8_t seed_hour[JUNQ_HASH_SIZE];
            int fallback = 0;

            status = junq_storage_record_get(
                remote, 0u, column, i, record_remote,
                local_params.record_size, &len);
            if (status != JUNQ_OK) {
                continue;
            }
            stats.remote_records++;
            status = junq_storage_record_hash(record_remote, len, hash);
            if (status != JUNQ_OK) {
                stats.rejected++;
                continue;
            }
            if (junq_bs_sync_local_has_hash(local, column,
                                            local_params.rows_per_column,
                                            local_params.record_size,
                                            hash)) {
                stats.duplicates++;
                continue;
            }
            stats.missing++;
            status = junq_storage_record_inspect(record_remote, len, &info);
            if (status != JUNQ_OK) {
                stats.rejected++;
                continue;
            }
            status = junq_beacon_seed_for_epoch(
                beacon, info.pow_seed_epoch, seed_hour, &fallback);
            if (status != JUNQ_OK || fallback != 0) {
                stats.rejected++;
                continue;
            }
            status = junq_storage_put(local, column, record_remote, len,
                                      seed_hour, now_ms);
            if (status == JUNQ_OK) {
                stats.inserted++;
            } else {
                stats.rejected++;
            }
        }
    }
    junq_secure_zero(record_remote, local_params.record_size);
    junq_secure_zero(record_local, local_params.record_size);
    free(record_remote);
    free(record_local);
    if (out_stats != NULL) {
        *out_stats = stats;
    }
    return JUNQ_OK;
}
