#include "junq/beacon.h"

#include <stdlib.h>
#include <string.h>

#define JUNQ_BEACON_MSG_MAGIC0 'J'
#define JUNQ_BEACON_MSG_MAGIC1 'B'
#define JUNQ_BEACON_MSG_MAGIC2 'S'
#define JUNQ_BEACON_MSG_MAGIC3 '2'
#define JUNQ_BEACON_MSG_VERSION 2u
#define JUNQ_BEACON_MSG_COMMIT 1u
#define JUNQ_BEACON_MSG_REVEAL 2u

#define JUNQ_BEACON_OFF_VERSION 4u
#define JUNQ_BEACON_OFF_TYPE 5u
#define JUNQ_BEACON_OFF_EPOCH 6u
#define JUNQ_BEACON_OFF_PAYLOAD 14u
#define JUNQ_BEACON_OFF_SIGN_PK JUNQ_BEACON_MSG_HEADER_SIZE
#define JUNQ_BEACON_OFF_SIG \
    (JUNQ_BEACON_OFF_SIGN_PK + JUNQ_HYBRID_SIGN_PUBLIC_SIZE)
#define JUNQ_BEACON_PENDING_MAX 64u

struct junq_beacon {
    junq_node_id self;
    junq_identity identity;
    uint64_t epoch_ms;
    uint32_t threshold;
    uint32_t max_participants;
    junq_beacon_broadcast_fn broadcast;
    void *ctx;
    int active;
    uint64_t epoch;
    uint64_t epoch_start_ms;
    int commit_sent;
    int reveal_sent;
    uint8_t own_reveal[JUNQ_BEACON_SEED_SIZE];
    uint8_t own_commit[JUNQ_BEACON_SEED_SIZE];
    uint8_t seed_prev[JUNQ_BEACON_SEED_SIZE];
    uint8_t entropy_pool[JUNQ_HASH_SIZE];
    uint8_t entropy_sample_key[JUNQ_KEY_SIZE];
    uint8_t entropy_sample_bits;
    junq_beacon_participant participants[JUNQ_BEACON_MAX_PARTICIPANTS];
    size_t participant_count;
    junq_beacon_seed_entry ring[JUNQ_BEACON_EPOCH_RING];
    size_t ring_next;
    junq_seedchain_entry *history;
    size_t history_count;
    size_t history_cap;
    uint8_t chain_head[JUNQ_HASH_SIZE];
    uint64_t last_now_ms;
    uint64_t pending_epoch;
    size_t pending_count;
    junq_node_id pending_src[JUNQ_BEACON_PENDING_MAX];
    uint8_t pending_msg[JUNQ_BEACON_PENDING_MAX][JUNQ_BEACON_MSG_SIZE];
};

static junq_status junq_beacon_process(junq_beacon *beacon,
                                       const junq_node_id *src,
                                       const uint8_t *data);

static void junq_beacon_wr64(uint8_t *out, uint64_t value)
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

static uint64_t junq_beacon_rd64(const uint8_t *in)
{
    return ((uint64_t)in[0] << 56) | ((uint64_t)in[1] << 48) |
           ((uint64_t)in[2] << 40) | ((uint64_t)in[3] << 32) |
           ((uint64_t)in[4] << 24) | ((uint64_t)in[5] << 16) |
           ((uint64_t)in[6] << 8) | (uint64_t)in[7];
}

static junq_status junq_beacon_commit(
    const uint8_t seed_prev[JUNQ_BEACON_SEED_SIZE], uint64_t epoch,
    const junq_node_id *id, const uint8_t reveal[JUNQ_BEACON_SEED_SIZE],
    uint8_t out_commit[JUNQ_BEACON_SEED_SIZE])
{
    static const uint8_t domain[] = "junq-beacon-commit-v1";
    uint8_t input[sizeof(domain) - 1u + JUNQ_BEACON_SEED_SIZE + 8u +
                 JUNQ_NODE_ID_SIZE + JUNQ_BEACON_SEED_SIZE];
    size_t pos = 0u;

    memcpy(input + pos, domain, sizeof(domain) - 1u);
    pos += sizeof(domain) - 1u;
    memcpy(input + pos, seed_prev, JUNQ_BEACON_SEED_SIZE);
    pos += JUNQ_BEACON_SEED_SIZE;
    junq_beacon_wr64(input + pos, epoch);
    pos += 8u;
    memcpy(input + pos, id->bytes, JUNQ_NODE_ID_SIZE);
    pos += JUNQ_NODE_ID_SIZE;
    memcpy(input + pos, reveal, JUNQ_BEACON_SEED_SIZE);
    return junq_sha256(input, sizeof(input), out_commit);
}

static int junq_beacon_valid_count(const junq_beacon *beacon)
{
    size_t i;
    int count = 0;

    for (i = 0u; i < beacon->participant_count; i++) {
        if (beacon->participants[i].valid) {
            count++;
        }
    }
    return count;
}

static void junq_beacon_sort_valid(
    const junq_beacon *beacon,
    const junq_beacon_participant *out[JUNQ_BEACON_MAX_PARTICIPANTS],
    size_t *out_count)
{
    size_t count = 0u;
    size_t i;
    size_t j;

    for (i = 0u; i < beacon->participant_count; i++) {
        if (beacon->participants[i].valid) {
            out[count++] = &beacon->participants[i];
        }
    }
    for (i = 1u; i < count; i++) {
        const junq_beacon_participant *item = out[i];

        j = i;
        while (j > 0u &&
               memcmp(out[j - 1u]->id.bytes, item->id.bytes,
                      JUNQ_NODE_ID_SIZE) > 0) {
            out[j] = out[j - 1u];
            j--;
        }
        out[j] = item;
    }
    *out_count = count;
}

static junq_status junq_beacon_compute_seed(
    const junq_beacon *beacon, uint64_t epoch,
    uint8_t out_seed[JUNQ_BEACON_SEED_SIZE], int *out_fallback)
{
    static const uint8_t seed_domain[] = "junq-beacon-seed-v1";
    const junq_beacon_participant *valid[JUNQ_BEACON_MAX_PARTICIPANTS];
    size_t valid_count = 0u;
    size_t i;

    if (out_fallback != NULL) {
        *out_fallback = 0;
    }
    if (junq_beacon_valid_count(beacon) < (int)beacon->threshold) {
        /* No predictable fallback: under-quorum rounds are not finalized. */
        return JUNQ_ERR_AGAIN;
    }
    {
        uint8_t input[sizeof(seed_domain) - 1u + 8u + 4u +
                      JUNQ_BEACON_MAX_PARTICIPANTS *
                          (JUNQ_NODE_ID_SIZE + 2u * JUNQ_BEACON_SEED_SIZE)];
        size_t pos = 0u;

        junq_beacon_sort_valid(beacon, valid, &valid_count);
        memcpy(input + pos, seed_domain, sizeof(seed_domain) - 1u);
        pos += sizeof(seed_domain) - 1u;
        junq_beacon_wr64(input + pos, epoch);
        pos += 8u;
        input[pos++] = (uint8_t)(valid_count >> 24);
        input[pos++] = (uint8_t)(valid_count >> 16);
        input[pos++] = (uint8_t)(valid_count >> 8);
        input[pos++] = (uint8_t)valid_count;
        for (i = 0u; i < valid_count; i++) {
            memcpy(input + pos, valid[i]->id.bytes, JUNQ_NODE_ID_SIZE);
            pos += JUNQ_NODE_ID_SIZE;
            memcpy(input + pos, valid[i]->commit, JUNQ_BEACON_SEED_SIZE);
            pos += JUNQ_BEACON_SEED_SIZE;
            memcpy(input + pos, valid[i]->reveal, JUNQ_BEACON_SEED_SIZE);
            pos += JUNQ_BEACON_SEED_SIZE;
        }
        return junq_sha256(input, pos, out_seed);
    }
}

static junq_status junq_beacon_history_append(
    junq_beacon *beacon, uint64_t epoch,
    const uint8_t seed[JUNQ_BEACON_SEED_SIZE])
{
    junq_seedchain_entry entry;
    junq_status status;

    status = junq_seedchain_entry_init(&entry, epoch, seed,
                                       beacon->chain_head);
    if (status != JUNQ_OK) {
        return status;
    }
    if (beacon->history_count == beacon->history_cap) {
        size_t new_cap = (beacon->history_cap == 0u) ? 16u
                                                     : beacon->history_cap * 2u;
        junq_seedchain_entry *grown;

        if (new_cap > (SIZE_MAX / sizeof(*beacon->history))) {
            return JUNQ_ERR_NOMEM;
        }
        grown = (junq_seedchain_entry *)realloc(
            beacon->history, new_cap * sizeof(*beacon->history));
        if (grown == NULL) {
            return JUNQ_ERR_NOMEM;
        }
        beacon->history = grown;
        beacon->history_cap = new_cap;
    }
    beacon->history[beacon->history_count++] = entry;
    memcpy(beacon->chain_head, entry.hash, JUNQ_HASH_SIZE);
    return JUNQ_OK;
}

static junq_status junq_beacon_store_seed(
    junq_beacon *beacon, uint64_t epoch,
    const uint8_t seed[JUNQ_BEACON_SEED_SIZE], int fallback)
{
    junq_beacon_seed_entry *entry = &beacon->ring[beacon->ring_next];
    junq_status status;

    status = junq_beacon_history_append(beacon, epoch, seed);
    if (status != JUNQ_OK) {
        return status;
    }
    entry->epoch = epoch;
    memcpy(entry->seed, seed, JUNQ_BEACON_SEED_SIZE);
    entry->finalized = 1;
    entry->fallback = fallback;
    beacon->ring_next = (beacon->ring_next + 1u) % JUNQ_BEACON_EPOCH_RING;
    return JUNQ_OK;
}

static junq_status junq_beacon_finalize(junq_beacon *beacon)
{
    uint8_t seed[JUNQ_BEACON_SEED_SIZE];
    int fallback = 0;
    junq_status status;

    if (!beacon->active) {
        return JUNQ_OK;
    }
    status = junq_beacon_compute_seed(beacon, beacon->epoch, seed, &fallback);
    if (status != JUNQ_OK) {
        beacon->active = 0;
        return status;
    }
    status = junq_beacon_store_seed(beacon, beacon->epoch, seed, fallback);
    if (status != JUNQ_OK) {
        junq_secure_zero(seed, sizeof(seed));
        return status;
    }
    memcpy(beacon->seed_prev, seed, JUNQ_BEACON_SEED_SIZE);
    junq_secure_zero(seed, sizeof(seed));
    beacon->active = 0;
    return JUNQ_OK;
}

static junq_status junq_beacon_broadcast_message(
    junq_beacon *beacon, uint8_t type, uint64_t epoch,
    const uint8_t payload[JUNQ_BEACON_SEED_SIZE])
{
    uint8_t message[JUNQ_BEACON_MSG_SIZE];
    junq_status status;

    memset(message, 0, sizeof(message));
    message[0] = (uint8_t)JUNQ_BEACON_MSG_MAGIC0;
    message[1] = (uint8_t)JUNQ_BEACON_MSG_MAGIC1;
    message[2] = (uint8_t)JUNQ_BEACON_MSG_MAGIC2;
    message[3] = (uint8_t)JUNQ_BEACON_MSG_MAGIC3;
    message[JUNQ_BEACON_OFF_VERSION] = JUNQ_BEACON_MSG_VERSION;
    message[JUNQ_BEACON_OFF_TYPE] = type;
    junq_beacon_wr64(message + JUNQ_BEACON_OFF_EPOCH, epoch);
    memcpy(message + JUNQ_BEACON_OFF_PAYLOAD, payload,
           JUNQ_BEACON_SEED_SIZE);
    memcpy(message + JUNQ_BEACON_OFF_SIGN_PK, beacon->identity.sign_pk,
           JUNQ_HYBRID_SIGN_PUBLIC_SIZE);
    status = junq_identity_sign(&beacon->identity, message,
                                JUNQ_BEACON_OFF_SIG,
                                message + JUNQ_BEACON_OFF_SIG);
    if (status != JUNQ_OK) {
        return status;
    }
    if (beacon->broadcast != NULL) {
        beacon->broadcast(beacon->ctx, message, sizeof(message));
    }
    return JUNQ_OK;
}

static junq_status junq_beacon_send_commit(junq_beacon *beacon)
{
    junq_status status;

    status = junq_beacon_broadcast_message(beacon, JUNQ_BEACON_MSG_COMMIT,
                                           beacon->epoch,
                                           beacon->own_commit);
    if (status == JUNQ_OK) {
        beacon->commit_sent = 1;
    }
    return status;
}

static junq_status junq_beacon_send_reveal(junq_beacon *beacon)
{
    junq_status status;

    status = junq_beacon_broadcast_message(beacon, JUNQ_BEACON_MSG_REVEAL,
                                           beacon->epoch,
                                           beacon->own_reveal);
    if (status == JUNQ_OK) {
        beacon->reveal_sent = 1;
    }
    return status;
}

static junq_status junq_beacon_start_epoch(junq_beacon *beacon,
                                           uint64_t epoch, uint64_t now_ms)
{
    junq_beacon_participant *self_entry;
    junq_status status;

    beacon->participant_count = 0u;
    beacon->epoch = epoch;
    beacon->epoch_start_ms = epoch * beacon->epoch_ms;
    beacon->active = 1;
    beacon->commit_sent = 0;
    beacon->reveal_sent = 0;

    {
        static const uint8_t domain[] = "junq-beacon-reveal-v1";
        uint8_t secret[JUNQ_KEY_SIZE];
        uint8_t input[sizeof(domain) - 1u + JUNQ_KEY_SIZE + JUNQ_HASH_SIZE];

        status = junq_random(secret, sizeof(secret));
        if (status != JUNQ_OK) {
            beacon->active = 0;
            return status;
        }
        memcpy(input, domain, sizeof(domain) - 1u);
        memcpy(input + sizeof(domain) - 1u, secret, sizeof(secret));
        memcpy(input + sizeof(domain) - 1u + sizeof(secret),
               beacon->entropy_pool, JUNQ_HASH_SIZE);
        status = junq_sha256(input, sizeof(input), beacon->own_reveal);
        junq_secure_zero(secret, sizeof(secret));
        junq_secure_zero(input, sizeof(input));
        if (status != JUNQ_OK) {
            beacon->active = 0;
            return status;
        }
    }
    status = junq_beacon_commit(beacon->seed_prev, epoch, &beacon->self,
                                beacon->own_reveal, beacon->own_commit);
    if (status != JUNQ_OK) {
        beacon->active = 0;
        return status;
    }

    self_entry = &beacon->participants[beacon->participant_count++];
    memset(self_entry, 0, sizeof(*self_entry));
    self_entry->id = beacon->self;
    memcpy(self_entry->sign_pk, beacon->identity.sign_pk,
           JUNQ_HYBRID_SIGN_PUBLIC_SIZE);
    self_entry->has_sign_pk = 1;
    memcpy(self_entry->commit, beacon->own_commit, JUNQ_BEACON_SEED_SIZE);
    memcpy(self_entry->reveal, beacon->own_reveal, JUNQ_BEACON_SEED_SIZE);
    self_entry->has_commit = 1;
    self_entry->has_reveal = 1;
    self_entry->valid = 1;

    if (beacon->pending_epoch == beacon->epoch) {
        size_t i;

        for (i = 0u; i < beacon->pending_count; i++) {
            (void)junq_beacon_process(beacon, &beacon->pending_src[i],
                                      beacon->pending_msg[i]);
        }
        beacon->pending_count = 0u;
        beacon->pending_epoch = 0u;
    } else if (beacon->pending_epoch < beacon->epoch) {
        beacon->pending_count = 0u;
        beacon->pending_epoch = 0u;
    }

    status = junq_beacon_send_commit(beacon);
    if (status != JUNQ_OK) {
        return status;
    }
    if (now_ms >= beacon->epoch_start_ms + beacon->epoch_ms / 2u) {
        return junq_beacon_send_reveal(beacon);
    }
    return JUNQ_OK;
}

junq_status junq_beacon_config_default(const junq_node_id *node_id,
                                       junq_beacon_config *out)
{
    if (node_id == NULL || out == NULL || junq_node_id_is_zero(node_id)) {
        return JUNQ_ERR_INVALID;
    }
    memset(out, 0, sizeof(*out));
    out->node_id = *node_id;
    out->epoch_ms = JUNQ_BEACON_DEFAULT_EPOCH_MS;
    out->threshold = JUNQ_BEACON_DEFAULT_THRESHOLD;
    out->max_participants = JUNQ_BEACON_MAX_PARTICIPANTS;
    out->entropy_sample_bits = 3u;
    return JUNQ_OK;
}

junq_beacon *junq_beacon_new(const junq_beacon_config *config,
                             junq_beacon_broadcast_fn broadcast, void *ctx)
{
    junq_beacon *beacon;

    if (config == NULL || junq_node_id_is_zero(&config->node_id) ||
        config->identity == NULL ||
        !junq_identity_is_complete(config->identity) ||
        config->epoch_ms < 100u || config->max_participants == 0u ||
        config->max_participants > JUNQ_BEACON_MAX_PARTICIPANTS ||
        config->threshold == 0u ||
        config->threshold > config->max_participants ||
        config->entropy_sample_bits > 8u) {
        return NULL;
    }
    if (junq_crypto_init() != JUNQ_OK) {
        return NULL;
    }
    beacon = (junq_beacon *)calloc(1u, sizeof(*beacon));
    if (beacon == NULL) {
        return NULL;
    }
    beacon->self = config->node_id;
    beacon->identity = *config->identity;
    beacon->epoch_ms = config->epoch_ms;
    beacon->threshold = config->threshold;
    beacon->max_participants = config->max_participants;
    beacon->broadcast = broadcast;
    beacon->ctx = ctx;
    beacon->entropy_sample_bits = (uint8_t)config->entropy_sample_bits;
    if (junq_random(beacon->entropy_sample_key,
                    sizeof(beacon->entropy_sample_key)) != JUNQ_OK) {
        junq_secure_zero(beacon, sizeof(*beacon));
        free(beacon);
        return NULL;
    }
    return beacon;
}

void junq_beacon_free(junq_beacon *beacon)
{
    if (beacon != NULL) {
        if (beacon->history != NULL) {
            junq_secure_zero(beacon->history,
                             beacon->history_cap *
                                 sizeof(*beacon->history));
            free(beacon->history);
        }
        junq_secure_zero(beacon, sizeof(*beacon));
        free(beacon);
    }
}

junq_status junq_beacon_epoch_at(uint64_t now_ms, uint64_t epoch_ms,
                                 uint64_t *out_epoch)
{
    if (epoch_ms == 0u || out_epoch == NULL) {
        return JUNQ_ERR_INVALID;
    }
    *out_epoch = now_ms / epoch_ms;
    return JUNQ_OK;
}

junq_status junq_beacon_tick(junq_beacon *beacon, uint64_t now_ms)
{
    uint64_t current;

    if (beacon == NULL ||
        junq_beacon_epoch_at(now_ms, beacon->epoch_ms, &current) !=
            JUNQ_OK) {
        return JUNQ_ERR_INVALID;
    }
    beacon->last_now_ms = now_ms;

    if (!beacon->active) {
        return junq_beacon_start_epoch(beacon, current, now_ms);
    }
    if (current > beacon->epoch) {
        junq_status status = junq_beacon_finalize(beacon);

        if (status != JUNQ_OK && status != JUNQ_ERR_AGAIN) {
            return status;
        }
        return junq_beacon_start_epoch(beacon, current, now_ms);
    }
    if (current < beacon->epoch) {
        return JUNQ_ERR_STATE;
    }
    if (!beacon->commit_sent) {
        junq_status status = junq_beacon_send_commit(beacon);

        if (status != JUNQ_OK) {
            return status;
        }
    }
    if (!beacon->reveal_sent &&
        now_ms >= beacon->epoch_start_ms + beacon->epoch_ms / 2u) {
        return junq_beacon_send_reveal(beacon);
    }
    return JUNQ_OK;
}

static junq_beacon_participant *junq_beacon_find_participant(
    junq_beacon *beacon, const junq_node_id *id)
{
    size_t i;

    for (i = 0u; i < beacon->participant_count; i++) {
        if (junq_node_id_equal(&beacon->participants[i].id, id)) {
            return &beacon->participants[i];
        }
    }
    if (beacon->participant_count >= beacon->max_participants) {
        return NULL;
    }
    memset(&beacon->participants[beacon->participant_count], 0,
           sizeof(beacon->participants[0]));
    beacon->participants[beacon->participant_count].id = *id;
    beacon->participant_count++;
    return &beacon->participants[beacon->participant_count - 1u];
}

static void junq_beacon_validate_participant(
    junq_beacon *beacon, junq_beacon_participant *participant)
{
    uint8_t commit[JUNQ_BEACON_SEED_SIZE];

    if (!participant->has_commit || !participant->has_reveal) {
        participant->valid = 0;
        return;
    }
    if (junq_beacon_commit(beacon->seed_prev, beacon->epoch,
                           &participant->id, participant->reveal,
                           commit) != JUNQ_OK) {
        participant->valid = 0;
        return;
    }
    participant->valid =
        junq_ct_equal(commit, participant->commit, JUNQ_BEACON_SEED_SIZE);
    junq_secure_zero(commit, sizeof(commit));
}

static junq_status junq_beacon_process(junq_beacon *beacon,
                                       const junq_node_id *src,
                                       const uint8_t *data)
{
    junq_beacon_participant *participant;
    uint8_t type = data[JUNQ_BEACON_OFF_TYPE];

    if (junq_node_id_equal(src, &beacon->self)) {
        return JUNQ_OK;
    }
    participant = junq_beacon_find_participant(beacon, src);
    if (participant == NULL) {
        return JUNQ_ERR_AGAIN;
    }
    if (!participant->has_sign_pk) {
        memcpy(participant->sign_pk, data + JUNQ_BEACON_OFF_SIGN_PK,
               JUNQ_HYBRID_SIGN_PUBLIC_SIZE);
        participant->has_sign_pk = 1;
    } else if (!junq_ct_equal(participant->sign_pk,
                              data + JUNQ_BEACON_OFF_SIGN_PK,
                              JUNQ_HYBRID_SIGN_PUBLIC_SIZE)) {
        return JUNQ_ERR_CRYPTO;
    }
    if (type == JUNQ_BEACON_MSG_COMMIT) {
        memcpy(participant->commit, data + JUNQ_BEACON_OFF_PAYLOAD,
               JUNQ_BEACON_SEED_SIZE);
        participant->has_commit = 1;
    } else {
        memcpy(participant->reveal, data + JUNQ_BEACON_OFF_PAYLOAD,
               JUNQ_BEACON_SEED_SIZE);
        participant->has_reveal = 1;
    }
    junq_beacon_validate_participant(beacon, participant);
    return JUNQ_OK;
}

static junq_status junq_beacon_buffer(junq_beacon *beacon, uint64_t epoch,
                                      const junq_node_id *src,
                                      const uint8_t *data)
{
    if (beacon->pending_epoch != epoch) {
        beacon->pending_epoch = epoch;
        beacon->pending_count = 0u;
    }
    if (beacon->pending_count >= JUNQ_BEACON_PENDING_MAX) {
        return JUNQ_ERR_AGAIN;
    }
    beacon->pending_src[beacon->pending_count] = *src;
    memcpy(beacon->pending_msg[beacon->pending_count], data,
           JUNQ_BEACON_MSG_SIZE);
    beacon->pending_count++;
    return JUNQ_OK;
}

junq_status junq_beacon_on_message(junq_beacon *beacon,
                                   const junq_node_id *src,
                                   const uint8_t *data, size_t len)
{
    uint64_t epoch;
    uint8_t type;

    if (beacon == NULL || src == NULL || data == NULL) {
        return JUNQ_ERR_INVALID;
    }
    if (len != JUNQ_BEACON_MSG_SIZE) {
        return JUNQ_ERR_INVALID;
    }
    if (data[0] != (uint8_t)JUNQ_BEACON_MSG_MAGIC0 ||
        data[1] != (uint8_t)JUNQ_BEACON_MSG_MAGIC1 ||
        data[2] != (uint8_t)JUNQ_BEACON_MSG_MAGIC2 ||
        data[3] != (uint8_t)JUNQ_BEACON_MSG_MAGIC3 ||
        data[JUNQ_BEACON_OFF_VERSION] != JUNQ_BEACON_MSG_VERSION) {
        return JUNQ_ERR_INVALID;
    }
    type = data[JUNQ_BEACON_OFF_TYPE];
    if (type != JUNQ_BEACON_MSG_COMMIT && type != JUNQ_BEACON_MSG_REVEAL) {
        return JUNQ_ERR_INVALID;
    }
    if (junq_identity_verify(data + JUNQ_BEACON_OFF_SIGN_PK, data,
                             JUNQ_BEACON_OFF_SIG,
                             data + JUNQ_BEACON_OFF_SIG) != JUNQ_OK) {
        return JUNQ_ERR_CRYPTO;
    }
    epoch = junq_beacon_rd64(data + JUNQ_BEACON_OFF_EPOCH);
    if (epoch < beacon->epoch) {
        return JUNQ_ERR_NOT_FOUND;
    }
    if (epoch > beacon->epoch || !beacon->active) {
        return junq_beacon_buffer(beacon, epoch, src, data);
    }
    return junq_beacon_process(beacon, src, data);
}

junq_status junq_beacon_seed_for_epoch(const junq_beacon *beacon,
                                       uint64_t epoch,
                                       uint8_t out_seed[JUNQ_BEACON_SEED_SIZE],
                                       int *out_fallback)
{
    size_t i;

    if (beacon == NULL || out_seed == NULL) {
        return JUNQ_ERR_INVALID;
    }
    for (i = 0u; i < JUNQ_BEACON_EPOCH_RING; i++) {
        if (beacon->ring[i].finalized && beacon->ring[i].epoch == epoch) {
            memcpy(out_seed, beacon->ring[i].seed,
                   JUNQ_BEACON_SEED_SIZE);
            if (out_fallback != NULL) {
                *out_fallback = beacon->ring[i].fallback;
            }
            return JUNQ_OK;
        }
    }
    for (i = beacon->history_count; i > 0u; i--) {
        const junq_seedchain_entry *entry = &beacon->history[i - 1u];

        if (entry->epoch == epoch) {
            memcpy(out_seed, entry->seed, JUNQ_BEACON_SEED_SIZE);
            if (out_fallback != NULL) {
                *out_fallback = 0;
            }
            return JUNQ_OK;
        }
        if (entry->epoch < epoch) {
            break;
        }
    }
    return JUNQ_ERR_NOT_FOUND;
}

junq_status junq_beacon_latest_seed(const junq_beacon *beacon,
                                    uint64_t *out_epoch,
                                    uint8_t out_seed[JUNQ_BEACON_SEED_SIZE],
                                    int *out_fallback)
{
    size_t i;
    int found = 0;
    uint64_t best_epoch = 0u;
    size_t best = 0u;

    if (beacon == NULL || out_epoch == NULL || out_seed == NULL) {
        return JUNQ_ERR_INVALID;
    }
    for (i = 0u; i < JUNQ_BEACON_EPOCH_RING; i++) {
        if (beacon->ring[i].finalized &&
            (!found || beacon->ring[i].epoch > best_epoch)) {
            found = 1;
            best_epoch = beacon->ring[i].epoch;
            best = i;
        }
    }
    if (!found) {
        return JUNQ_ERR_NOT_FOUND;
    }
    *out_epoch = best_epoch;
    memcpy(out_seed, beacon->ring[best].seed, JUNQ_BEACON_SEED_SIZE);
    if (out_fallback != NULL) {
        *out_fallback = beacon->ring[best].fallback;
    }
    return JUNQ_OK;
}

uint64_t junq_beacon_current_epoch(const junq_beacon *beacon)
{
    return (beacon != NULL) ? beacon->epoch : 0u;
}

size_t junq_beacon_history_count(const junq_beacon *beacon)
{
    return (beacon != NULL) ? beacon->history_count : 0u;
}

junq_status junq_beacon_history_entry(const junq_beacon *beacon,
                                      size_t index,
                                      junq_seedchain_entry *out)
{
    if (beacon == NULL || out == NULL) {
        return JUNQ_ERR_INVALID;
    }
    if (index >= beacon->history_count) {
        return JUNQ_ERR_NOT_FOUND;
    }
    *out = beacon->history[index];
    return JUNQ_OK;
}

junq_status junq_beacon_import_history(
    junq_beacon *beacon, const junq_seedchain_entry *entries, size_t count,
    const junq_seedchain_checkpoint *checkpoint,
    const junq_seedchain_allowlist_entry *allowlist, size_t allowlist_count,
    uint32_t threshold)
{
    static const uint8_t zero_hash[JUNQ_HASH_SIZE] = {0u};
    junq_seedchain_entry *copy = NULL;
    junq_status status;
    size_t i;

    if (beacon == NULL || entries == NULL || count == 0u ||
        checkpoint == NULL || allowlist == NULL || allowlist_count == 0u ||
        threshold == 0u) {
        return JUNQ_ERR_INVALID;
    }
    if (beacon->active || beacon->history_count != 0u) {
        return JUNQ_ERR_STATE;
    }
    if (memcmp(entries[0].prev_hash, zero_hash, JUNQ_HASH_SIZE) != 0) {
        return JUNQ_ERR_INVALID;
    }
    status = junq_seedchain_verify_history(
        entries, count, entries[0].epoch, entries[0].hash, checkpoint,
        allowlist, allowlist_count, threshold);
    if (status != JUNQ_OK) {
        return status;
    }
    copy = (junq_seedchain_entry *)calloc(count, sizeof(*copy));
    if (copy == NULL) {
        return JUNQ_ERR_NOMEM;
    }
    memcpy(copy, entries, count * sizeof(*copy));
    free(beacon->history);
    beacon->history = copy;
    beacon->history_count = count;
    beacon->history_cap = count;
    memcpy(beacon->chain_head, entries[count - 1u].hash, JUNQ_HASH_SIZE);
    memcpy(beacon->seed_prev, entries[count - 1u].seed,
           JUNQ_BEACON_SEED_SIZE);
    for (i = 0u; i < JUNQ_BEACON_EPOCH_RING; i++) {
        memset(&beacon->ring[i], 0, sizeof(beacon->ring[i]));
    }
    beacon->ring_next = 0u;
    return JUNQ_OK;
}

junq_status junq_beacon_chain_head(const junq_beacon *beacon,
                                   junq_seedchain_entry *out_head)
{
    if (beacon == NULL || out_head == NULL) {
        return JUNQ_ERR_INVALID;
    }
    if (beacon->history_count == 0u) {
        return JUNQ_ERR_NOT_FOUND;
    }
    *out_head = beacon->history[beacon->history_count - 1u];
    return JUNQ_OK;
}

junq_status junq_beacon_mix_entropy(junq_beacon *beacon, const void *data,
                                    size_t len, uint64_t now_ms)
{
    static const uint8_t domain[] = "junq-beacon-entropy-v1";
    uint8_t data_hash[JUNQ_HASH_SIZE];
    uint8_t input[sizeof(domain) - 1u + JUNQ_HASH_SIZE + JUNQ_HASH_SIZE + 8u];
    size_t pos = 0u;
    junq_status status;

    if (beacon == NULL || (data == NULL && len != 0u)) {
        return JUNQ_ERR_INVALID;
    }
    status = junq_sha256((const uint8_t *)data, len, data_hash);
    if (status != JUNQ_OK) {
        return status;
    }
    memcpy(input + pos, domain, sizeof(domain) - 1u);
    pos += sizeof(domain) - 1u;
    memcpy(input + pos, beacon->entropy_pool, JUNQ_HASH_SIZE);
    pos += JUNQ_HASH_SIZE;
    memcpy(input + pos, data_hash, JUNQ_HASH_SIZE);
    pos += JUNQ_HASH_SIZE;
    junq_beacon_wr64(input + pos, now_ms);
    status = junq_sha256(input, sizeof(input), beacon->entropy_pool);
    junq_secure_zero(data_hash, sizeof(data_hash));
    junq_secure_zero(input, sizeof(input));
    return status;
}

junq_status junq_beacon_mix_entropy_sampled(junq_beacon *beacon,
                                            const void *data, size_t len,
                                            uint64_t now_ms)
{
    static const uint8_t domain[] = "junq-beacon-sample-v1";
    uint8_t data_hash[JUNQ_HASH_SIZE];
    uint8_t sample_hash[JUNQ_HASH_SIZE];
    uint8_t input[sizeof(domain) - 1u + JUNQ_KEY_SIZE + JUNQ_HASH_SIZE + 8u];
    size_t pos = 0u;
    uint8_t mask;
    junq_status status;

    if (beacon == NULL || (data == NULL && len != 0u)) {
        return JUNQ_ERR_INVALID;
    }
    if (beacon->entropy_sample_bits == 0u) {
        return junq_beacon_mix_entropy(beacon, data, len, now_ms);
    }
    status = junq_sha256((const uint8_t *)data, len, data_hash);
    if (status != JUNQ_OK) {
        return status;
    }
    memcpy(input + pos, domain, sizeof(domain) - 1u);
    pos += sizeof(domain) - 1u;
    memcpy(input + pos, beacon->entropy_sample_key, JUNQ_KEY_SIZE);
    pos += JUNQ_KEY_SIZE;
    memcpy(input + pos, data_hash, JUNQ_HASH_SIZE);
    pos += JUNQ_HASH_SIZE;
    junq_beacon_wr64(input + pos, now_ms);
    status = junq_sha256(input, sizeof(input), sample_hash);
    junq_secure_zero(data_hash, sizeof(data_hash));
    junq_secure_zero(input, sizeof(input));
    if (status != JUNQ_OK) {
        return status;
    }
    mask = (uint8_t)((1u << beacon->entropy_sample_bits) - 1u);
    if ((sample_hash[0] & mask) != 0u) {
        junq_secure_zero(sample_hash, sizeof(sample_hash));
        return JUNQ_OK;
    }
    junq_secure_zero(sample_hash, sizeof(sample_hash));
    return junq_beacon_mix_entropy(beacon, data, len, now_ms);
}

junq_status junq_beacon_entropy_digest(const junq_beacon *beacon,
                                       uint8_t out[JUNQ_HASH_SIZE])
{
    if (beacon == NULL || out == NULL) {
        return JUNQ_ERR_INVALID;
    }
    memcpy(out, beacon->entropy_pool, JUNQ_HASH_SIZE);
    return JUNQ_OK;
}

junq_status junq_beacon_commit_hash(
    const uint8_t seed_prev[JUNQ_BEACON_SEED_SIZE], uint64_t epoch,
    const junq_node_id *node_id,
    const uint8_t reveal[JUNQ_BEACON_SEED_SIZE],
    uint8_t out_commit[JUNQ_BEACON_SEED_SIZE])
{
    if (seed_prev == NULL || node_id == NULL || reveal == NULL ||
        out_commit == NULL) {
        return JUNQ_ERR_INVALID;
    }
    return junq_beacon_commit(seed_prev, epoch, node_id, reveal,
                              out_commit);
}

junq_status junq_beacon_derive_seed(
    uint64_t epoch, const uint8_t seed_prev[JUNQ_BEACON_SEED_SIZE],
    const junq_beacon_reveal *reveals, size_t count, uint32_t threshold,
    uint8_t out_seed[JUNQ_BEACON_SEED_SIZE])
{
    static const uint8_t seed_domain[] = "junq-beacon-seed-v1";
    const junq_beacon_reveal *sorted[JUNQ_BEACON_MAX_PARTICIPANTS];
    uint8_t input[sizeof(seed_domain) - 1u + 8u + 4u +
                  JUNQ_BEACON_MAX_PARTICIPANTS *
                      (JUNQ_NODE_ID_SIZE + 2u * JUNQ_BEACON_SEED_SIZE)];
    size_t pos = 0u;
    size_t i;
    size_t j;

    if (seed_prev == NULL || reveals == NULL || out_seed == NULL ||
        threshold == 0u || threshold > JUNQ_BEACON_MAX_PARTICIPANTS) {
        return JUNQ_ERR_INVALID;
    }
    if (count < (size_t)threshold) {
        return JUNQ_ERR_AGAIN;
    }
    if (count > JUNQ_BEACON_MAX_PARTICIPANTS) {
        return JUNQ_ERR_LIMIT;
    }
    for (i = 0u; i < count; i++) {
        uint8_t expected[JUNQ_BEACON_SEED_SIZE];

        if (junq_node_id_is_zero(&reveals[i].node_id)) {
            return JUNQ_ERR_INVALID;
        }
        for (j = 0u; j < i; j++) {
            if (junq_node_id_equal(&reveals[i].node_id,
                                   &reveals[j].node_id)) {
                return JUNQ_ERR_INVALID;
            }
        }
        if (junq_beacon_commit(seed_prev, epoch, &reveals[i].node_id,
                               reveals[i].reveal, expected) != JUNQ_OK) {
            return JUNQ_ERR_CRYPTO;
        }
        if (!junq_ct_equal(expected, reveals[i].commit,
                           JUNQ_BEACON_SEED_SIZE)) {
            junq_secure_zero(expected, sizeof(expected));
            return JUNQ_ERR_CRYPTO;
        }
        junq_secure_zero(expected, sizeof(expected));
        sorted[i] = &reveals[i];
    }
    for (i = 1u; i < count; i++) {
        const junq_beacon_reveal *item = sorted[i];

        j = i;
        while (j > 0u &&
               memcmp(sorted[j - 1u]->node_id.bytes, item->node_id.bytes,
                      JUNQ_NODE_ID_SIZE) > 0) {
            sorted[j] = sorted[j - 1u];
            j--;
        }
        sorted[j] = item;
    }
    memcpy(input + pos, seed_domain, sizeof(seed_domain) - 1u);
    pos += sizeof(seed_domain) - 1u;
    junq_beacon_wr64(input + pos, epoch);
    pos += 8u;
    input[pos++] = (uint8_t)(count >> 24);
    input[pos++] = (uint8_t)(count >> 16);
    input[pos++] = (uint8_t)(count >> 8);
    input[pos++] = (uint8_t)count;
    for (i = 0u; i < count; i++) {
        memcpy(input + pos, sorted[i]->node_id.bytes, JUNQ_NODE_ID_SIZE);
        pos += JUNQ_NODE_ID_SIZE;
        memcpy(input + pos, sorted[i]->commit, JUNQ_BEACON_SEED_SIZE);
        pos += JUNQ_BEACON_SEED_SIZE;
        memcpy(input + pos, sorted[i]->reveal, JUNQ_BEACON_SEED_SIZE);
        pos += JUNQ_BEACON_SEED_SIZE;
    }
    return junq_sha256(input, pos, out_seed);
}
