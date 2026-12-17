#ifndef JUNQ_BS_ADAPTIVE_H
#define JUNQ_BS_ADAPTIVE_H

#include <stddef.h>
#include <stdint.h>

#include "junq/status.h"
#include "junq/storage.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Adaptive bs_params/C controller (M5):
 * - column_count C grows with the active client estimate:
 *   ceil(active_clients / target_clients_per_column), clamped to [min,max];
 *   rows_per_column = max(1, total_rows / C) keeps the per-federation row
 *   budget bounded (fewer clients -> fewer columns, larger columns/anonymity;
 *   more clients -> more columns, smaller fetched columns);
 * - min_pow_difficulty is raised above min_pow_floor when the observed
 *   hourly inflow exceeds the capacity budget for target_min_lifetime_ms
 *   (each extra difficulty bit doubles work), capped at min_pow_ceil;
 * - any change increments params.version, yielding a new storage generation.
 */
#define JUNQ_BS_ADAPTIVE_DEFAULT_TARGET_LIFETIME_MS \
    (24ull * 3600ull * 1000ull)

typedef struct junq_bs_adaptive_config {
    uint32_t min_columns;
    uint32_t max_columns;
    uint32_t initial_columns;
    uint32_t target_clients_per_column;
    uint32_t total_rows;
    uint32_t record_size;
    uint32_t epoch_ms;
    uint8_t pow_params_id;
    uint8_t min_pow_floor;
    uint8_t min_pow_ceil;
    uint8_t max_pow_difficulty;
    uint64_t max_age_ms;
    uint64_t future_skew_ms;
    uint64_t value_decay_ms;
    uint64_t value_scale;
    uint64_t target_min_lifetime_ms;
} junq_bs_adaptive_config;

typedef struct junq_bs_adaptive {
    junq_bs_adaptive_config config;
    junq_storage_params current;
} junq_bs_adaptive;

void junq_bs_adaptive_config_default(junq_bs_adaptive_config *config);
junq_status junq_bs_adaptive_config_validate(
    const junq_bs_adaptive_config *config);
junq_status junq_bs_adaptive_init(junq_bs_adaptive *adaptive,
                                  const junq_bs_adaptive_config *config);
const junq_storage_params *junq_bs_adaptive_params(
    const junq_bs_adaptive *adaptive);

/*
 * Observes active client estimate and hourly record inflow; returns the
 * current/new params and whether a new version was produced.
 */
junq_status junq_bs_adaptive_observe(junq_bs_adaptive *adaptive,
                                     uint32_t active_clients,
                                     uint64_t inflow_records_per_hour,
                                     uint32_t *out_version,
                                     junq_storage_params *out_params,
                                     int *out_changed);

#ifdef __cplusplus
}
#endif

#endif /* JUNQ_BS_ADAPTIVE_H */
