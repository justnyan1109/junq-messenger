#include "junq/bs_params_net.h"

#include <string.h>

static void junq_bs_params_wr32(uint8_t *out, uint32_t value)
{
    out[0] = (uint8_t)(value >> 24);
    out[1] = (uint8_t)(value >> 16);
    out[2] = (uint8_t)(value >> 8);
    out[3] = (uint8_t)value;
}

static uint32_t junq_bs_params_rd32(const uint8_t *in)
{
    return ((uint32_t)in[0] << 24) | ((uint32_t)in[1] << 16) |
           ((uint32_t)in[2] << 8) | (uint32_t)in[3];
}

static void junq_bs_params_wr64(uint8_t *out, uint64_t value)
{
    out[0] = (uint8_t)(value >> 56);
    out[1] = (uint8_t)(value >> 48);
    out[2] = (uint8_t)(value >> 40);
    out[3] = (uint8_t)(value >> 32);
    out[4] = (uint8_t)(value >> 24);
    out[5] = (uint8_t)(value >> 16);
    out[6] = (uint8_t)(value >> 8);
    out[7] = (uint8_t)value;
}

static uint64_t junq_bs_params_rd64(const uint8_t *in)
{
    return ((uint64_t)in[0] << 56) | ((uint64_t)in[1] << 48) |
           ((uint64_t)in[2] << 40) | ((uint64_t)in[3] << 32) |
           ((uint64_t)in[4] << 24) | ((uint64_t)in[5] << 16) |
           ((uint64_t)in[6] << 8) | (uint64_t)in[7];
}

int junq_bs_params_equal(const junq_storage_params *a,
                         const junq_storage_params *b)
{
    if (a == NULL || b == NULL) {
        return 0;
    }
    return a->version == b->version &&
           a->column_count == b->column_count &&
           a->rows_per_column == b->rows_per_column &&
           a->record_size == b->record_size &&
           a->epoch_ms == b->epoch_ms &&
           a->pow_params_id == b->pow_params_id &&
           a->min_pow_difficulty == b->min_pow_difficulty &&
           a->max_pow_difficulty == b->max_pow_difficulty &&
           a->max_age_ms == b->max_age_ms &&
           a->future_skew_ms == b->future_skew_ms &&
           a->value_decay_ms == b->value_decay_ms &&
           a->value_scale == b->value_scale;
}

junq_status junq_bs_params_encode(const junq_storage_params *params,
                                  uint8_t out[JUNQ_BS_PARAMS_WIRE_SIZE])
{
    if (params == NULL || out == NULL ||
        junq_storage_params_validate(params) != JUNQ_OK) {
        return JUNQ_ERR_INVALID;
    }
    out[0] = 'J';
    out[1] = 'B';
    out[2] = 'P';
    out[3] = '1';
    junq_bs_params_wr32(out + 4u, params->version);
    junq_bs_params_wr32(out + 8u, params->column_count);
    junq_bs_params_wr32(out + 12u, params->rows_per_column);
    junq_bs_params_wr32(out + 16u, params->record_size);
    junq_bs_params_wr32(out + 20u, params->epoch_ms);
    out[24u] = params->pow_params_id;
    out[25u] = params->min_pow_difficulty;
    out[26u] = params->max_pow_difficulty;
    out[27u] = 0u;
    junq_bs_params_wr64(out + 28u, params->max_age_ms);
    junq_bs_params_wr64(out + 36u, params->future_skew_ms);
    junq_bs_params_wr64(out + 44u, params->value_decay_ms);
    junq_bs_params_wr64(out + 52u, params->value_scale);
    return JUNQ_OK;
}

junq_status junq_bs_params_decode(
    const uint8_t data[JUNQ_BS_PARAMS_WIRE_SIZE],
    junq_storage_params *out_params)
{
    if (data == NULL || out_params == NULL || data[0] != 'J' ||
        data[1] != 'B' || data[2] != 'P' || data[3] != '1' ||
        data[27u] != 0u) {
        return JUNQ_ERR_INVALID;
    }
    memset(out_params, 0, sizeof(*out_params));
    out_params->version = junq_bs_params_rd32(data + 4u);
    out_params->column_count = junq_bs_params_rd32(data + 8u);
    out_params->rows_per_column = junq_bs_params_rd32(data + 12u);
    out_params->record_size = junq_bs_params_rd32(data + 16u);
    out_params->epoch_ms = junq_bs_params_rd32(data + 20u);
    out_params->pow_params_id = data[24u];
    out_params->min_pow_difficulty = data[25u];
    out_params->max_pow_difficulty = data[26u];
    out_params->max_age_ms = junq_bs_params_rd64(data + 28u);
    out_params->future_skew_ms = junq_bs_params_rd64(data + 36u);
    out_params->value_decay_ms = junq_bs_params_rd64(data + 44u);
    out_params->value_scale = junq_bs_params_rd64(data + 52u);
    return junq_storage_params_validate(out_params);
}

junq_status junq_bs_params_replica_init(
    junq_bs_params_replica *replica,
    const junq_bs_params_replica_config *config)
{
    if (replica == NULL || config == NULL || config->storage == NULL) {
        return JUNQ_ERR_INVALID;
    }
    memset(replica, 0, sizeof(*replica));
    replica->storage = config->storage;
    replica->send = config->send;
    replica->ctx = config->ctx;
    if (junq_storage_generation_params(config->storage, 0u,
                                       &replica->current) != JUNQ_OK) {
        return JUNQ_ERR_STATE;
    }
    return JUNQ_OK;
}

const junq_storage_params *junq_bs_params_replica_current(
    const junq_bs_params_replica *replica)
{
    return (replica != NULL) ? &replica->current : NULL;
}

const junq_bs_params_stats *junq_bs_params_replica_stats(
    const junq_bs_params_replica *replica)
{
    return (replica != NULL) ? &replica->stats : NULL;
}

junq_status junq_bs_params_replica_publish(
    junq_bs_params_replica *replica, const junq_storage_params *params,
    uint64_t now_ms)
{
    uint8_t wire[JUNQ_BS_PARAMS_WIRE_SIZE];
    junq_status status;

    if (replica == NULL || params == NULL) {
        return JUNQ_ERR_INVALID;
    }
    status = junq_storage_params_validate(params);
    if (status != JUNQ_OK) {
        return status;
    }
    if (params->version < replica->current.version) {
        replica->stats.stale++;
        return JUNQ_ERR_STATE;
    }
    if (params->version > replica->current.version) {
        status = junq_storage_add_generation(replica->storage, params);
        if (status != JUNQ_OK) {
            replica->stats.rejected++;
            return status;
        }
        replica->current = *params;
    } else if (!junq_bs_params_equal(params, &replica->current)) {
        replica->stats.rejected++;
        return JUNQ_ERR_STATE;
    }
    status = junq_bs_params_encode(params, wire);
    if (status != JUNQ_OK) {
        replica->stats.rejected++;
        return status;
    }
    replica->stats.published++;
    if (replica->send == NULL) {
        return JUNQ_OK;
    }
    return replica->send(replica->ctx, wire, sizeof(wire), now_ms);
}

junq_status junq_bs_params_replica_on_message(
    void *ctx, const uint8_t *msg, size_t len, uint64_t now_ms)
{
    junq_bs_params_replica *replica = (junq_bs_params_replica *)ctx;
    junq_storage_params params;
    junq_status status;

    (void)now_ms;
    if (replica == NULL || msg == NULL) {
        return JUNQ_ERR_INVALID;
    }
    if (len != JUNQ_BS_PARAMS_WIRE_SIZE) {
        replica->stats.rejected++;
        return JUNQ_ERR_INVALID;
    }
    replica->stats.received++;
    status = junq_bs_params_decode(msg, &params);
    if (status != JUNQ_OK) {
        replica->stats.rejected++;
        return JUNQ_ERR_INVALID;
    }
    if (params.version <= replica->current.version) {
        replica->stats.stale++;
        return JUNQ_OK;
    }
    status = junq_storage_add_generation(replica->storage, &params);
    if (status != JUNQ_OK) {
        replica->stats.rejected++;
        return status;
    }
    replica->current = params;
    replica->stats.applied++;
    return JUNQ_OK;
}
