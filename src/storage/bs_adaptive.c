#include "junq/bs_adaptive.h"

#include <string.h>

void junq_bs_adaptive_config_default(junq_bs_adaptive_config *config)
{
    if (config == NULL) {
        return;
    }
    memset(config, 0, sizeof(*config));
    config->min_columns = 16u;
    config->max_columns = 1024u;
    config->initial_columns = 64u;
    config->target_clients_per_column = 8u;
    config->total_rows = 16384u;
    config->record_size = JUNQ_STORAGE_RECORD_DEFAULT_SIZE;
    config->epoch_ms = 15000u;
    config->pow_params_id = JUNQ_POW_PARAMS_V0;
    config->min_pow_floor = 0u;
    config->min_pow_ceil = 4u;
    config->max_pow_difficulty = 4u;
    config->max_age_ms = JUNQ_STORAGE_DEFAULT_MAX_AGE_MS;
    config->future_skew_ms = JUNQ_STORAGE_DEFAULT_FUTURE_SKEW_MS;
    config->value_decay_ms = JUNQ_STORAGE_DEFAULT_VALUE_DECAY_MS;
    config->value_scale = 1024u;
    config->target_min_lifetime_ms =
        JUNQ_BS_ADAPTIVE_DEFAULT_TARGET_LIFETIME_MS;
}

junq_status junq_bs_adaptive_config_validate(
    const junq_bs_adaptive_config *config)
{
    uint32_t min_rows;
    uint32_t max_rows;

    if (config == NULL || config->min_columns == 0u ||
        config->max_columns > JUNQ_STORAGE_MAX_COLUMNS ||
        config->min_columns > config->max_columns ||
        config->initial_columns < config->min_columns ||
        config->initial_columns > config->max_columns ||
        config->target_clients_per_column == 0u ||
        config->total_rows == 0u ||
        config->total_rows > JUNQ_STORAGE_MAX_ROWS_PER_COLUMN *
                                config->max_columns ||
        config->record_size < JUNQ_STORAGE_RECORD_MIN_SIZE ||
        config->record_size > JUNQ_STORAGE_RECORD_MAX_SIZE ||
        config->epoch_ms == 0u || 3600000u % config->epoch_ms != 0u ||
        config->min_pow_floor > config->min_pow_ceil ||
        config->min_pow_ceil > config->max_pow_difficulty ||
        config->max_pow_difficulty > JUNQ_POW_ANTISYBIL_MAX_BITS ||
        config->max_age_ms == 0u || config->value_decay_ms == 0u ||
        config->value_scale == 0u ||
        config->target_min_lifetime_ms == 0u) {
        return JUNQ_ERR_INVALID;
    }
    if (config->total_rows < config->min_columns) {
        return JUNQ_ERR_INVALID;
    }
    min_rows = config->total_rows / config->min_columns;
    max_rows = config->total_rows / config->max_columns;
    if (max_rows == 0u) {
        max_rows = 1u;
    }
    if (min_rows == 0u ||
        min_rows > JUNQ_STORAGE_MAX_ROWS_PER_COLUMN ||
        max_rows > JUNQ_STORAGE_MAX_ROWS_PER_COLUMN) {
        return JUNQ_ERR_INVALID;
    }
    return JUNQ_OK;
}

static junq_status junq_bs_adaptive_build(
    const junq_bs_adaptive_config *config, uint32_t version,
    uint32_t columns, uint8_t min_pow, junq_storage_params *out)
{
    uint32_t rows;
    junq_status status;

    if (columns < config->min_columns || columns > config->max_columns ||
        min_pow < config->min_pow_floor ||
        min_pow > config->min_pow_ceil) {
        return JUNQ_ERR_INVALID;
    }
    rows = config->total_rows / columns;
    if (rows == 0u) {
        rows = 1u;
    }
    if (rows > JUNQ_STORAGE_MAX_ROWS_PER_COLUMN) {
        return JUNQ_ERR_LIMIT;
    }
    memset(out, 0, sizeof(*out));
    out->version = version;
    out->column_count = columns;
    out->rows_per_column = rows;
    out->record_size = config->record_size;
    out->epoch_ms = config->epoch_ms;
    out->pow_params_id = config->pow_params_id;
    out->min_pow_difficulty = min_pow;
    out->max_pow_difficulty = config->max_pow_difficulty;
    out->max_age_ms = config->max_age_ms;
    out->future_skew_ms = config->future_skew_ms;
    out->value_decay_ms = config->value_decay_ms;
    out->value_scale = config->value_scale;
    status = junq_storage_params_validate(out);
    return status;
}

junq_status junq_bs_adaptive_init(junq_bs_adaptive *adaptive,
                                  const junq_bs_adaptive_config *config)
{
    junq_status status;

    if (adaptive == NULL || config == NULL) {
        return JUNQ_ERR_INVALID;
    }
    status = junq_bs_adaptive_config_validate(config);
    if (status != JUNQ_OK) {
        return status;
    }
    memset(adaptive, 0, sizeof(*adaptive));
    adaptive->config = *config;
    status = junq_bs_adaptive_build(
        &adaptive->config, 1u, config->initial_columns,
        config->min_pow_floor, &adaptive->current);
    return status;
}

const junq_storage_params *junq_bs_adaptive_params(
    const junq_bs_adaptive *adaptive)
{
    return (adaptive != NULL) ? &adaptive->current : NULL;
}

static uint8_t junq_bs_adaptive_pow_bits(
    const junq_bs_adaptive_config *config, uint64_t inflow_per_hour)
{
    uint64_t budget_per_hour;
    uint64_t threshold;
    uint8_t bits = config->min_pow_floor;

    if (config->target_min_lifetime_ms == 0u) {
        return bits;
    }
    budget_per_hour =
        ((uint64_t)config->total_rows * 3600000ull) /
        config->target_min_lifetime_ms;
    if (budget_per_hour == 0u) {
        budget_per_hour = 1u;
    }
    threshold = budget_per_hour;
    while (bits < config->min_pow_ceil && inflow_per_hour > threshold) {
        bits++;
        if (threshold > UINT64_MAX / 2u) {
            threshold = UINT64_MAX;
        } else {
            threshold *= 2u;
        }
    }
    return bits;
}

junq_status junq_bs_adaptive_observe(junq_bs_adaptive *adaptive,
                                     uint32_t active_clients,
                                     uint64_t inflow_records_per_hour,
                                     uint32_t *out_version,
                                     junq_storage_params *out_params,
                                     int *out_changed)
{
    uint32_t desired_columns;
    uint8_t desired_min_pow;
    uint32_t next_version;
    junq_storage_params next;
    junq_status status;

    if (adaptive == NULL) {
        return JUNQ_ERR_INVALID;
    }
    desired_columns = 0u;
    if (active_clients != 0u) {
        desired_columns =
            (active_clients + adaptive->config.target_clients_per_column -
             1u) /
            adaptive->config.target_clients_per_column;
    }
    if (desired_columns < adaptive->config.min_columns) {
        desired_columns = adaptive->config.min_columns;
    }
    if (desired_columns > adaptive->config.max_columns) {
        desired_columns = adaptive->config.max_columns;
    }
    desired_min_pow =
        junq_bs_adaptive_pow_bits(&adaptive->config, inflow_records_per_hour);
    if (desired_columns == adaptive->current.column_count &&
        desired_min_pow == adaptive->current.min_pow_difficulty) {
        if (out_version != NULL) {
            *out_version = adaptive->current.version;
        }
        if (out_params != NULL) {
            *out_params = adaptive->current;
        }
        if (out_changed != NULL) {
            *out_changed = 0;
        }
        return JUNQ_OK;
    }
    if (adaptive->current.version == UINT32_MAX) {
        return JUNQ_ERR_LIMIT;
    }
    next_version = adaptive->current.version + 1u;
    status = junq_bs_adaptive_build(&adaptive->config, next_version,
                                    desired_columns, desired_min_pow,
                                    &next);
    if (status != JUNQ_OK) {
        return status;
    }
    adaptive->current = next;
    if (out_version != NULL) {
        *out_version = next_version;
    }
    if (out_params != NULL) {
        *out_params = next;
    }
    if (out_changed != NULL) {
        *out_changed = 1;
    }
    return JUNQ_OK;
}
