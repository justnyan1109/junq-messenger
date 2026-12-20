#include "junq/service.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "circuit/circuit_wire.h"
#include "junq/cell.h"
#include "junq/onion.h"
#include "junq/pow.h"
#include "junq/proxy.h"

#define JUNQ_SERVICE_MAX_CIRCUITS 64u
#define JUNQ_SERVICE_MAX_ADMISSIONS 64u
#define JUNQ_SERVICE_MAX_DESCRIPTORS 64u
#define JUNQ_SERVICE_CIRCUIT_TTL_MS 60000u
#define JUNQ_SERVICE_CIRCUIT_REKEY_GRACE_MS 30000u
#define JUNQ_SERVICE_DESCRIPTOR_TTL_MS 600000u
#define JUNQ_SERVICE_TRUST_INITIAL_DEFAULT 1u
#define JUNQ_SERVICE_TRUST_PENALTY_DEFAULT 3u
#define JUNQ_SERVICE_TRUST_PIN_TTL_MS 600000u
#define JUNQ_SERVICE_POW_RL_SLOTS 32u
#define JUNQ_SERVICE_POW_RL_MAX_FAILS 4u
#define JUNQ_SERVICE_POW_RL_WINDOW_MS 15000u
#define JUNQ_SERVICE_POW_RL_BLOCK_MS 30000u
#define JUNQ_SERVICE_FORWARD_DELAY_MIN_MS 1000u
#define JUNQ_SERVICE_FORWARD_DELAY_MAX_MS 3000u
#define JUNQ_SERVICE_DELAY_QUEUE 64u
#define JUNQ_SERVICE_DEFAULT_CONTROL_POW_DIFFICULTY 4u
#define JUNQ_SERVICE_MAX_LATENCIES 64u
#define JUNQ_SERVICE_PING_SIZE (4u + 8u)
#define JUNQ_SERVICE_MAP_POW_SIZE \
    (4u + 1u + 1u + 8u + JUNQ_POW_ANTISYBIL_NONCE_SIZE + JUNQ_HASH_SIZE)

typedef struct junq_service_circuit {
    uint8_t id[JUNQ_CIRCUIT_ID_SIZE];
    junq_node_id next_hop;
    junq_node_id prev_hop;
    uint8_t key[JUNQ_KEY_SIZE];
    uint8_t reverse_key[JUNQ_KEY_SIZE];
    uint8_t prev_key[JUNQ_KEY_SIZE];
    uint64_t prev_until_ms;
    uint64_t expires_ms;
    uint8_t ttl;
    int final;
    int instant;
    uint8_t return_cell[JUNQ_CELL_MAX_SIZE];
    size_t return_len;
    int used;
} junq_service_circuit;

typedef struct junq_service_pending_admission {
    uint8_t circuit_id[JUNQ_CIRCUIT_ID_SIZE];
    uint64_t expires_ms;
    int used;
} junq_service_pending_admission;

typedef struct junq_service_descriptor_entry {
    junq_service_descriptor descriptor;
    uint8_t raw[JUNQ_DESCRIPTOR_SIZE];
    uint64_t expires_ms;
    int direct;
    int used;
} junq_service_descriptor_entry;

typedef struct junq_service_admission {
    uint8_t route_id[JUNQ_ROUTE_ID_SIZE];
    uint64_t epoch;
    int used;
} junq_service_admission;

typedef struct junq_service_reputation_entry {
    junq_node_id node_id;
    uint32_t score;
    uint64_t updated_ms;
    uint64_t expires_ms;
    int pinned;
    int used;
} junq_service_reputation_entry;

typedef struct junq_service_pow_rl {
    junq_node_id node_id;
    uint32_t fails;
    uint64_t window_start_ms;
    uint64_t blocked_until_ms;
    int used;
} junq_service_pow_rl;

typedef struct junq_service_delayed {
    junq_node_id next_hop;
    uint32_t channel;
    size_t len;
    uint64_t due_ms;
    int used;
    uint8_t data[JUNQ_MAX_DATAGRAM];
} junq_service_delayed;

typedef struct junq_service_latency {
    junq_node_id node_id;
    uint64_t sent_ms;
    uint64_t sample_ms;
    uint64_t pending_id;
    uint32_t rtt_ms;
    uint32_t samples;
    int pending;
    int used;
} junq_service_latency;

struct junq_service {
    junq_identity identity;
    junq_transport *transport;
    junq_role_flags roles;
    uint64_t forward_delay_min_ms;
    uint64_t forward_delay_max_ms;
    uint64_t forward_delay_budget_ms;
    junq_service_delayed delayed[JUNQ_SERVICE_DELAY_QUEUE];
    junq_service_latency latencies[JUNQ_SERVICE_MAX_LATENCIES];
    uint64_t next_ping_id;
    junq_beacon *beacon;
    uint8_t pow_params_id;
    int require_pow;
    int disable_instant;
    uint8_t control_pow_params_id;
    uint8_t control_pow_difficulty;
    uint32_t allowed_cell_sizes;
    uint32_t allowed_onion_kems;
    junq_service_trusted_entry trusted_entry;
    int allow_transitive_descriptors;
    int tofu_transitive;
    char advertise_host[JUNQ_DESCRIPTOR_HOST_MAX];
    uint16_t advertise_port;
    junq_service_peer_policy peer_policies[JUNQ_SERVICE_MAX_PEER_POLICIES];
    size_t peer_policy_count;
    int require_peer_policy;
    int tofu_trust;
    uint32_t trust_min_score;
    uint32_t trust_initial_score;
    uint32_t trust_penalty;
    uint64_t trust_pin_ttl_ms;
    junq_service_reputation_entry reputations[JUNQ_SERVICE_MAX_REPUTATIONS];
    size_t reputation_next;
    junq_service_pow_rl pow_rl[JUNQ_SERVICE_POW_RL_SLOTS];
    size_t pow_rl_next;
    junq_clock clock;
    junq_service_envelope_fn on_envelope;
    junq_service_proxy_fn on_proxy_frame;
    junq_service_reverse_fn on_reverse_circuit;
    junq_service_circuit_ready_fn on_circuit_ready;
    junq_service_control_fn on_control;
    void *ctx;
    junq_replay_window cell_replay;
    junq_service_admission admissions[JUNQ_SERVICE_ADMISSION_CACHE];
    size_t admission_next;
    junq_service_circuit circuits[JUNQ_SERVICE_MAX_CIRCUITS];
    size_t circuit_next;
    junq_service_pending_admission pending_admissions[JUNQ_SERVICE_MAX_ADMISSIONS];
    size_t pending_admission_next;
    junq_service_descriptor_entry descriptors[JUNQ_SERVICE_MAX_DESCRIPTORS];
    size_t descriptor_next;
    uint64_t descriptor_seq;
    junq_service_stats stats;
};

static int junq_service_cell_size_allowed(const junq_service *service,
                                          uint32_t cell_size)
{
    uint32_t bit;

    if (service->allowed_cell_sizes == 0u) {
        return 1;
    }
    if (cell_size == 4096u) {
        bit = 1u;
    } else if (cell_size == 8192u) {
        bit = 2u;
    } else if (cell_size == 16384u) {
        bit = 4u;
    } else {
        return 0;
    }
    return (service->allowed_cell_sizes & bit) != 0u;
}

static int junq_service_kem_allowed(const junq_service *service,
                                    junq_kem_alg alg)
{
    if (service->allowed_onion_kems == 0u) {
        return 1;
    }
    return (service->allowed_onion_kems & (1u << (uint32_t)alg)) != 0u;
}

static junq_status junq_service_now(junq_service *service, uint64_t *out_now)
{
    if (service->clock.now_ms == NULL) {
        junq_status status = junq_clock_system(&service->clock);

        if (status != JUNQ_OK) {
            return status;
        }
    }
    return junq_clock_now_ms(&service->clock, out_now);
}

static int junq_service_admitted(junq_service *service,
                                 const uint8_t route_id[JUNQ_ROUTE_ID_SIZE],
                                 uint64_t epoch)
{
    size_t i;

    for (i = 0u; i < JUNQ_SERVICE_ADMISSION_CACHE; i++) {
        if (service->admissions[i].used &&
            service->admissions[i].epoch == epoch &&
            memcmp(service->admissions[i].route_id, route_id,
                   JUNQ_ROUTE_ID_SIZE) == 0) {
            return 1;
        }
    }
    return 0;
}

static void junq_service_admit(junq_service *service,
                               const uint8_t route_id[JUNQ_ROUTE_ID_SIZE],
                               uint64_t epoch)
{
    junq_service_admission *entry =
        &service->admissions[service->admission_next];

    memcpy(entry->route_id, route_id, JUNQ_ROUTE_ID_SIZE);
    entry->epoch = epoch;
    entry->used = 1;
    service->admission_next =
        (service->admission_next + 1u) % JUNQ_SERVICE_ADMISSION_CACHE;
}

static uint64_t junq_service_choose_delay(const junq_service *service)
{
    uint64_t span = service->forward_delay_max_ms -
                    service->forward_delay_min_ms;
    uint8_t bytes[8];
    uint64_t value = 0u;
    size_t i;

    if (span == 0u) {
        return service->forward_delay_min_ms;
    }
    if (junq_random(bytes, sizeof(bytes)) != JUNQ_OK) {
        return service->forward_delay_min_ms;
    }
    for (i = 0u; i < sizeof(bytes); i++) {
        value = (value << 8) | (uint64_t)bytes[i];
    }
    if (span == UINT64_MAX) {
        return service->forward_delay_min_ms + value;
    }
    return service->forward_delay_min_ms + (value % (span + 1u));
}

static uint64_t junq_service_choose_budget_delay(
    const junq_service *service, uint8_t budget_ttl)
{
    unsigned shift;

    if (service->forward_delay_budget_ms == 0u) {
        return 0u;
    }
    if (budget_ttl <= 1u) {
        return service->forward_delay_budget_ms / 4u;
    }
    shift = (unsigned)(budget_ttl - 1u);
    if (shift >= 63u) {
        return 0u;
    }
    return service->forward_delay_budget_ms >> shift;
}

static junq_status junq_service_forward(junq_service *service,
                                        const junq_node_id *dst,
                                        uint32_t channel, const uint8_t *data,
                                        size_t len, uint64_t now_ms,
                                        uint8_t budget_ttl, int instant)
{
    junq_service_delayed *slot = NULL;
    uint64_t delay;
    size_t i;

    if ((service->forward_delay_budget_ms == 0u &&
         service->forward_delay_max_ms == 0u) ||
        channel == JUNQ_CHANNEL_CONTROL ||
        (instant != 0 && service->disable_instant == 0)) {
        return junq_transport_send(service->transport, dst, channel, data,
                                   len);
    }
    if (dst == NULL || (len != 0u && data == NULL) ||
        len > JUNQ_MAX_DATAGRAM) {
        return JUNQ_ERR_INVALID;
    }
    for (i = 0u; i < JUNQ_SERVICE_DELAY_QUEUE; i++) {
        if (!service->delayed[i].used) {
            slot = &service->delayed[i];
            break;
        }
    }
    if (slot == NULL) {
        service->stats.delay_drops++;
        return JUNQ_ERR_AGAIN;
    }
    delay = (service->forward_delay_budget_ms != 0u)
                ? junq_service_choose_budget_delay(service, budget_ttl)
                : junq_service_choose_delay(service);
    slot->used = 1;
    slot->next_hop = *dst;
    slot->channel = channel;
    slot->len = len;
    slot->due_ms = (delay > UINT64_MAX - now_ms)
                       ? UINT64_MAX
                       : now_ms + delay;
    if (len != 0u) {
        memcpy(slot->data, data, len);
    }
    service->stats.delayed++;
    return JUNQ_OK;
}

static junq_service_pow_rl *junq_service_pow_rl_find(
    junq_service *service, const junq_node_id *src)
{
    size_t i;

    for (i = 0u; i < JUNQ_SERVICE_POW_RL_SLOTS; i++) {
        if (service->pow_rl[i].used &&
            junq_node_id_equal(&service->pow_rl[i].node_id, src)) {
            return &service->pow_rl[i];
        }
    }
    return NULL;
}

static int junq_service_pow_blocked(junq_service *service,
                                    const junq_node_id *src,
                                    uint64_t now_ms)
{
    junq_service_pow_rl *entry = junq_service_pow_rl_find(service, src);

    if (entry == NULL || entry->blocked_until_ms == 0u) {
        return 0;
    }
    if (now_ms < entry->blocked_until_ms) {
        return 1;
    }
    memset(entry, 0, sizeof(*entry));
    return 0;
}

static void junq_service_pow_note_fail(junq_service *service,
                                       const junq_node_id *src,
                                       uint64_t now_ms)
{
    junq_service_pow_rl *entry = junq_service_pow_rl_find(service, src);

    if (entry == NULL) {
        entry = &service->pow_rl[service->pow_rl_next];
        service->pow_rl_next =
            (service->pow_rl_next + 1u) % JUNQ_SERVICE_POW_RL_SLOTS;
        memset(entry, 0, sizeof(*entry));
        entry->node_id = *src;
        entry->used = 1;
    }
    if (entry->window_start_ms == 0u ||
        now_ms < entry->window_start_ms ||
        now_ms - entry->window_start_ms > JUNQ_SERVICE_POW_RL_WINDOW_MS) {
        entry->window_start_ms = now_ms;
        entry->fails = 0u;
    }
    entry->fails++;
    if (entry->fails >= JUNQ_SERVICE_POW_RL_MAX_FAILS) {
        entry->blocked_until_ms = now_ms + JUNQ_SERVICE_POW_RL_BLOCK_MS;
        entry->fails = 0u;
    }
}

static void junq_service_pow_note_ok(junq_service *service,
                                     const junq_node_id *src)
{
    junq_service_pow_rl *entry = junq_service_pow_rl_find(service, src);

    if (entry != NULL) {
        memset(entry, 0, sizeof(*entry));
    }
}

static junq_status junq_service_pow_fail(junq_service *service,
                                         const junq_node_id *src,
                                         uint64_t now_ms,
                                         junq_status status)
{
    service->stats.pow_fail++;
    junq_service_pow_note_fail(service, src, now_ms);
    return status;
}

static junq_status junq_service_check_pow(
    junq_service *service, const junq_node_id *src,
    const junq_route_ticket *ticket, uint64_t now_ms)
{
    uint8_t seed[JUNQ_BEACON_SEED_SIZE];
    uint8_t latest_seed[JUNQ_BEACON_SEED_SIZE];
    uint64_t latest_epoch = 0u;
    int fallback = 0;
    junq_status status;

    if (!service->require_pow) {
        return JUNQ_OK;
    }
    if (junq_service_pow_blocked(service, src, now_ms)) {
        service->stats.pow_rate_limited++;
        service->stats.pow_fail++;
        return JUNQ_ERR_AGAIN;
    }
    if (service->beacon == NULL) {
        return junq_service_pow_fail(service, src, now_ms, JUNQ_ERR_POW);
    }
    if (!junq_pow_route_params_satisfy(service->pow_params_id,
                                       ticket->params_id) ||
        junq_pow_params_get(ticket->params_id) == NULL) {
        return junq_service_pow_fail(service, src, now_ms, JUNQ_ERR_POW);
    }
    status = junq_beacon_latest_seed(service->beacon, &latest_epoch,
                                     latest_seed, &fallback);
    if (status != JUNQ_OK || fallback != 0 ||
        !junq_pow_epoch_allowed(latest_epoch, ticket->epoch)) {
        return junq_service_pow_fail(service, src, now_ms, JUNQ_ERR_POW);
    }
    if (ticket->epoch == latest_epoch) {
        memcpy(seed, latest_seed, sizeof(seed));
        status = JUNQ_OK;
    } else {
        status = junq_beacon_seed_for_epoch(service->beacon, ticket->epoch,
                                            seed, &fallback);
    }
    if (status != JUNQ_OK || fallback != 0) {
        return junq_service_pow_fail(service, src, now_ms, JUNQ_ERR_POW);
    }
    if (junq_service_admitted(service, ticket->route_id, ticket->epoch)) {
        service->stats.pow_cached++;
        service->stats.pow_ok++;
        junq_service_pow_note_ok(service, src);
        return JUNQ_OK;
    }
    status = junq_pow_route_verify(ticket->params_id, seed, ticket->route_id,
                                   src->bytes, ticket->ticket);
    if (status != JUNQ_OK) {
        return junq_service_pow_fail(service, src, now_ms, JUNQ_ERR_POW);
    }
    junq_service_admit(service, ticket->route_id, ticket->epoch);
    service->stats.pow_ok++;
    junq_service_pow_note_ok(service, src);
    return JUNQ_OK;
}

static int junq_service_proxy_magic(const uint8_t *payload, size_t len)
{
    return len >= 4u && payload[0] == (uint8_t)JUNQ_PROXY_MAGIC0 &&
           payload[1] == (uint8_t)JUNQ_PROXY_MAGIC1 &&
           payload[2] == (uint8_t)JUNQ_PROXY_MAGIC2 &&
           payload[3] == (uint8_t)JUNQ_PROXY_MAGIC3;
}

static junq_status junq_service_deliver(junq_service *service,
                                        const junq_node_id *src,
                                        const uint8_t *circuit_id,
                                        const uint8_t *payload, size_t len,
                                        uint64_t now_ms)
{
    if (junq_service_proxy_magic(payload, len)) {
        junq_proxy_frame frame;
        size_t consumed = 0u;

        if (junq_proxy_frame_decode(payload, len, &frame, &consumed) !=
            JUNQ_OK) {
            service->stats.cells_dropped++;
            return JUNQ_ERR_INVALID;
        }
        if (frame.type == (uint8_t)JUNQ_PROXY_FRAME_COVER) {
            service->stats.cover_drops++;
            service->stats.proxy_cover_drops++;
            return JUNQ_OK;
        }
        if (service->on_proxy_frame == NULL) {
            service->stats.cells_dropped++;
            return JUNQ_ERR_STATE;
        }
        service->on_proxy_frame(service->ctx, src, circuit_id, payload, len,
                                now_ms);
        service->stats.proxy_frames_rx++;
        return JUNQ_OK;
    }
    if (len >= 4u && payload[0] == JUNQ_ENVELOPE_VERSION &&
        payload[3] == (uint8_t)JUNQ_ENVELOPE_COVER) {
        service->stats.cover_drops++;
        return JUNQ_OK;
    }
    if (service->on_envelope == NULL) {
        service->stats.cells_dropped++;
        return JUNQ_ERR_STATE;
    }
    service->on_envelope(service->ctx, src, payload, len, now_ms);
    service->stats.delivered++;
    return JUNQ_OK;
}

junq_status junq_service_on_cell(junq_service *service,
                                 const junq_node_id *src,
                                 const uint8_t *data, size_t len,
                                 uint64_t now_ms)
{
    junq_cell_header header;
    const uint8_t *cipher = NULL;
    size_t cipher_len = 0u;
    junq_cell cell;
    junq_onion_peeled peeled;
    junq_status status;

    if (service == NULL || src == NULL || data == NULL) {
        return JUNQ_ERR_INVALID;
    }
    if (service->beacon != NULL) {
        (void)junq_beacon_mix_entropy_sampled(service->beacon, data, len,
                                              now_ms);
    }
    service->stats.cells_rx++;

    status = junq_cell_parse(data, len, &header, &cipher, &cipher_len);
    if (status != JUNQ_OK) {
        service->stats.cells_dropped++;
        return status;
    }
    (void)cipher;
    (void)cipher_len;
    if ((header.flags & ~JUNQ_CELL_FLAG_INSTANT) != 0u) {
        service->stats.cells_dropped++;
        return JUNQ_ERR_INVALID;
    }
    if (!junq_service_cell_size_allowed(service, header.cell_size) ||
        !junq_service_kem_allowed(service, header.kem_alg)) {
        service->stats.cells_dropped++;
        return JUNQ_ERR_UNSUPPORTED;
    }

    if (header.type == JUNQ_CELL_COVER) {
        service->stats.cells_dropped++;
        return JUNQ_OK;
    }
    if (header.type != JUNQ_CELL_DATA) {
        service->stats.cells_dropped++;
        return JUNQ_ERR_UNSUPPORTED;
    }

    status = junq_replay_check(&service->cell_replay, header.cell_id, now_ms);
    if (status != JUNQ_OK) {
        if (status == JUNQ_ERR_REPLAY) {
            service->stats.replay_drops++;
        }
        service->stats.cells_dropped++;
        return status;
    }

    memcpy(cell.bytes, data, len);
    cell.len = len;
    status = junq_onion_peel(&service->identity, &cell, &peeled);
    if (status != JUNQ_OK) {
        if (status == JUNQ_ERR_TTL) {
            service->stats.ttl_drops++;
        }
        service->stats.cells_dropped++;
        return status;
    }

    if (peeled.has_ticket) {
        status = junq_service_check_pow(service, src, &peeled.ticket,
                                        now_ms);
        if (status != JUNQ_OK) {
            service->stats.cells_dropped++;
            return status;
        }
    }

    if (peeled.is_final) {
        return junq_service_deliver(service, src, NULL, peeled.payload,
                                    peeled.payload_len, now_ms);
    }

    if ((service->roles & JUNQ_ROLE_RELAY) == 0u) {
        service->stats.cells_dropped++;
        return JUNQ_ERR_ROLE;
    }
    status = junq_service_forward(
        service, &peeled.next_hop, JUNQ_CHANNEL_CELL,
        peeled.next_cell.bytes, peeled.next_cell.len, now_ms, header.ttl,
        (header.flags & JUNQ_CELL_FLAG_INSTANT) != 0u);
    if (status != JUNQ_OK) {
        service->stats.cells_dropped++;
        return status;
    }
    service->stats.cells_tx++;
    service->stats.forwarded++;
    return JUNQ_OK;
}

static uint16_t junq_service_rd16(const uint8_t *in)
{
    return (uint16_t)(((uint16_t)in[0] << 8) | (uint16_t)in[1]);
}

static junq_service_circuit *junq_service_circuit_find(
    junq_service *service, const uint8_t id[JUNQ_CIRCUIT_ID_SIZE],
    uint64_t now_ms)
{
    size_t i;

    for (i = 0u; i < JUNQ_SERVICE_MAX_CIRCUITS; i++) {
        junq_service_circuit *entry = &service->circuits[i];

        if (!entry->used ||
            memcmp(entry->id, id, JUNQ_CIRCUIT_ID_SIZE) != 0) {
            continue;
        }
        if (now_ms > entry->expires_ms) {
            memset(entry, 0, sizeof(*entry));
            return NULL;
        }
        return entry;
    }
    return NULL;
}

static void junq_service_circuit_store(
    junq_service *service, const uint8_t id[JUNQ_CIRCUIT_ID_SIZE],
    const junq_node_id *prev_hop, const junq_node_id *next_hop,
    const uint8_t key[JUNQ_KEY_SIZE],
    const uint8_t reverse_key[JUNQ_KEY_SIZE], uint8_t ttl, int final,
    const uint8_t *return_cell, size_t return_len, uint64_t now_ms,
    int instant)
{
    junq_service_circuit *entry = junq_service_circuit_find(service, id,
                                                            now_ms);
    size_t i;

    if (entry == NULL) {
        entry = NULL;
        for (i = 0u; i < JUNQ_SERVICE_MAX_CIRCUITS; i++) {
            if (!service->circuits[i].used) {
                entry = &service->circuits[i];
                break;
            }
        }
    }
    if (entry == NULL) {
        entry = &service->circuits[service->circuit_next];
        service->circuit_next =
            (service->circuit_next + 1u) % JUNQ_SERVICE_MAX_CIRCUITS;
    }
    memset(entry, 0, sizeof(*entry));
    memcpy(entry->id, id, JUNQ_CIRCUIT_ID_SIZE);
    if (prev_hop != NULL) {
        entry->prev_hop = *prev_hop;
    }
    entry->next_hop = *next_hop;
    memcpy(entry->key, key, JUNQ_KEY_SIZE);
    if (reverse_key != NULL) {
        memcpy(entry->reverse_key, reverse_key, JUNQ_KEY_SIZE);
    }
    entry->expires_ms = now_ms + JUNQ_SERVICE_CIRCUIT_TTL_MS;
    entry->ttl = ttl;
    entry->final = final;
    entry->instant = (instant != 0) ? 1 : 0;
    if (return_cell != NULL && return_len <= JUNQ_CELL_MAX_SIZE) {
        memcpy(entry->return_cell, return_cell, return_len);
        entry->return_len = return_len;
    }
    entry->used = 1;
}

static int junq_service_admission_take(
    junq_service *service, const uint8_t circuit_id[JUNQ_CIRCUIT_ID_SIZE],
    uint64_t now_ms)
{
    size_t i;

    for (i = 0u; i < JUNQ_SERVICE_MAX_ADMISSIONS; i++) {
        junq_service_pending_admission *entry =
            &service->pending_admissions[i];

        if (!entry->used ||
            memcmp(entry->circuit_id, circuit_id,
                   JUNQ_CIRCUIT_ID_SIZE) != 0) {
            continue;
        }
        if (now_ms > entry->expires_ms) {
            memset(entry, 0, sizeof(*entry));
            return 0;
        }
        memset(entry, 0, sizeof(*entry));
        return 1;
    }
    return 0;
}

static void junq_service_admission_store(
    junq_service *service, const uint8_t circuit_id[JUNQ_CIRCUIT_ID_SIZE],
    uint64_t expires_ms)
{
    junq_service_pending_admission *entry =
        &service->pending_admissions[service->pending_admission_next];

    memset(entry, 0, sizeof(*entry));
    memcpy(entry->circuit_id, circuit_id, JUNQ_CIRCUIT_ID_SIZE);
    entry->expires_ms = expires_ms;
    entry->used = 1;
    service->pending_admission_next =
        (service->pending_admission_next + 1u) % JUNQ_SERVICE_MAX_ADMISSIONS;
}

static junq_status junq_service_issue_admission(
    junq_service *service, const junq_node_id *next_hop,
    const uint8_t circuit_id[JUNQ_CIRCUIT_ID_SIZE], uint64_t now_ms)
{
    const junq_node_id *local_id;
    uint8_t digest[JUNQ_HASH_SIZE];
    uint8_t signature[JUNQ_HYBRID_SIGNATURE_SIZE];
    uint8_t message[JUNQ_CIRCUIT_ADMISSION_SIZE];
    uint64_t expires = now_ms + JUNQ_SERVICE_CIRCUIT_TTL_MS;
    junq_status status;

    local_id = junq_transport_local_id(service->transport);
    if (local_id == NULL) {
        return JUNQ_ERR_STATE;
    }
    status = junq_circuit_admission_digest(circuit_id, local_id, expires,
                                           digest);
    if (status != JUNQ_OK) {
        return status;
    }
    status = junq_identity_sign(&service->identity, digest, sizeof(digest),
                                signature);
    if (status != JUNQ_OK) {
        return status;
    }
    status = junq_circuit_admission_encode(circuit_id, local_id, expires,
                                           signature, message);
    if (status != JUNQ_OK) {
        return status;
    }
    return junq_transport_send(service->transport, next_hop,
                               JUNQ_CHANNEL_CONTROL, message,
                               sizeof(message));
}

static const junq_service_descriptor *junq_service_descriptor_find(
    const junq_service *service, const junq_node_id *node_id,
    uint64_t now_ms, int direct_only);

static int junq_service_reputation_permits(
    junq_service *service, const junq_node_id *node_id, uint64_t now_ms,
    int allow_tofu, junq_role_flags roles);
static void junq_service_reputation_reward(
    junq_service *service, const junq_node_id *node_id, uint64_t now_ms);
static int junq_service_reputation_penalize(
    junq_service *service, const junq_node_id *node_id, uint64_t now_ms);
static void junq_service_descriptor_remove(
    junq_service *service, const junq_node_id *node_id);

static junq_status junq_service_verify_admission(
    junq_service *service, const junq_node_id *src, const uint8_t *data,
    size_t len, uint64_t now_ms)
{
    uint8_t circuit_id[JUNQ_CIRCUIT_ID_SIZE];
    junq_node_id entry_node;
    uint64_t expires = 0u;
    uint8_t signature[JUNQ_HYBRID_SIGNATURE_SIZE];
    uint8_t digest[JUNQ_HASH_SIZE];
    const uint8_t *sign_pk = NULL;
    const junq_service_descriptor *descriptor = NULL;
    junq_status status;

    if (service->trusted_entry.enabled) {
        if (!junq_node_id_equal(src, &service->trusted_entry.node_id)) {
            return JUNQ_ERR_CRYPTO;
        }
        sign_pk = service->trusted_entry.sign_pk;
    } else {
        descriptor = junq_service_descriptor_find(service, src, now_ms, 1);
        if (descriptor == NULL ||
            (descriptor->roles & JUNQ_ROLE_RELAY) == 0u ||
            !junq_service_reputation_permits(service, src, now_ms, 0,
                                             descriptor->roles)) {
            return JUNQ_ERR_CRYPTO;
        }
        sign_pk = descriptor->sign_pk;
    }
    status = junq_circuit_admission_decode(data, len, circuit_id, &entry_node,
                                           &expires, signature);
    if (status != JUNQ_OK) {
        return status;
    }
    if (!junq_node_id_equal(&entry_node, src) || now_ms > expires) {
        return JUNQ_ERR_CRYPTO;
    }
    status = junq_circuit_admission_digest(circuit_id, &entry_node, expires,
                                           digest);
    if (status != JUNQ_OK) {
        return status;
    }
    status = junq_identity_verify(sign_pk, digest, sizeof(digest), signature);
    if (status == JUNQ_OK) {
        junq_service_admission_store(service, circuit_id, expires);
        if (descriptor != NULL) {
            junq_service_reputation_reward(service, src, now_ms);
        }
        return JUNQ_OK;
    }
    if (descriptor != NULL &&
        junq_service_reputation_penalize(service, src, now_ms)) {
        junq_service_descriptor_remove(service, src);
    }
    return status;
}

static int junq_service_descriptor_allowed(
    const junq_service *service, const junq_service_descriptor *descriptor)
{
    size_t i;

    if (!service->require_peer_policy) {
        return 1;
    }
    for (i = 0u; i < service->peer_policy_count; i++) {
        const junq_service_peer_policy *policy = &service->peer_policies[i];

        if (junq_node_id_equal(&policy->node_id, &descriptor->node_id)) {
            return (descriptor->roles & policy->required_roles) ==
                   policy->required_roles;
        }
    }
    return 0;
}

static void junq_service_descriptor_store(
    junq_service *service, const junq_service_descriptor *descriptor,
    const uint8_t raw[JUNQ_DESCRIPTOR_SIZE], uint64_t now_ms, int direct)
{
    junq_service_descriptor_entry *entry = NULL;
    size_t i;

    for (i = 0u; i < JUNQ_SERVICE_MAX_DESCRIPTORS; i++) {
        if (service->descriptors[i].used &&
            junq_node_id_equal(&service->descriptors[i].descriptor.node_id,
                               &descriptor->node_id)) {
            entry = &service->descriptors[i];
            break;
        }
    }
    if (entry == NULL) {
        for (i = 0u; i < JUNQ_SERVICE_MAX_DESCRIPTORS; i++) {
            if (!service->descriptors[i].used) {
                entry = &service->descriptors[i];
                break;
            }
        }
    }
    if (entry == NULL) {
        entry = &service->descriptors[service->descriptor_next];
        service->descriptor_next =
            (service->descriptor_next + 1u) % JUNQ_SERVICE_MAX_DESCRIPTORS;
    }
    if (entry->used && entry->direct && !direct) {
        return; /* never downgrade a direct descriptor to forwarded */
    }
    if (entry->used && now_ms <= entry->expires_ms &&
        (descriptor->seq < entry->descriptor.seq ||
         (descriptor->seq == entry->descriptor.seq &&
          descriptor->issued_ms < entry->descriptor.issued_ms))) {
        return; /* stale descriptor version */
    }
    memset(entry, 0, sizeof(*entry));
    entry->descriptor = *descriptor;
    if (raw != NULL) {
        memcpy(entry->raw, raw, JUNQ_DESCRIPTOR_SIZE);
    }
    entry->expires_ms = descriptor->expires_ms;
    entry->direct = direct ? 1 : 0;
    entry->used = 1;
    service->stats.descriptors++;
    (void)now_ms;
}

static const junq_service_descriptor_entry *junq_service_descriptor_entry_find(
    const junq_service *service, const junq_node_id *node_id,
    uint64_t now_ms, int direct_only)
{
    size_t i;

    for (i = 0u; i < JUNQ_SERVICE_MAX_DESCRIPTORS; i++) {
        const junq_service_descriptor_entry *entry = &service->descriptors[i];

        if (!entry->used ||
            !junq_node_id_equal(&entry->descriptor.node_id, node_id)) {
            continue;
        }
        if (now_ms > entry->expires_ms) {
            continue;
        }
        if (direct_only && !entry->direct) {
            continue;
        }
        return entry;
    }
    return NULL;
}

static const junq_service_descriptor *junq_service_descriptor_find(
    const junq_service *service, const junq_node_id *node_id,
    uint64_t now_ms, int direct_only)
{
    const junq_service_descriptor_entry *entry =
        junq_service_descriptor_entry_find(service, node_id, now_ms,
                                           direct_only);

    return (entry != NULL) ? &entry->descriptor : NULL;
}

junq_status junq_service_select_route(
    const junq_service *service, const junq_policy *policy,
    uint64_t now_ms, const junq_node_id *exclude, size_t exclude_count,
    junq_onion_route *out_route)
{
    typedef struct junq_route_candidate {
        junq_node_id node_id;
        uint8_t kem_pk[JUNQ_HYBRID_KEM_PUBLIC_SIZE];
        size_t kem_pk_len;
    } junq_route_candidate;
    junq_service_map_entry entries[JUNQ_SERVICE_MAX_DESCRIPTORS];
    junq_route_candidate candidates[JUNQ_SERVICE_MAX_DESCRIPTORS];
    const junq_node_id *local_id = NULL;
    size_t count;
    size_t eligible = 0u;
    size_t i;
    size_t j;

    if (service == NULL || policy == NULL || out_route == NULL ||
        (exclude_count != 0u && exclude == NULL) ||
        junq_policy_validate(policy) != JUNQ_OK ||
        policy->hop_count == 0u ||
        policy->hop_count > JUNQ_ONION_MAX_HOPS) {
        return JUNQ_ERR_INVALID;
    }
    local_id = junq_transport_local_id(service->transport);
    count = junq_service_map_snapshot(service, now_ms, entries,
                                      JUNQ_SERVICE_MAX_DESCRIPTORS);
    if (count > JUNQ_SERVICE_MAX_DESCRIPTORS) {
        count = JUNQ_SERVICE_MAX_DESCRIPTORS;
    }
    for (i = 0u; i < count; i++) {
        junq_service_descriptor descriptor;
        uint8_t kem_pk[JUNQ_HYBRID_KEM_PUBLIC_SIZE];
        size_t kem_pk_len = 0u;
        int skip = 0;

        if (entries[i].local ||
            (local_id != NULL &&
             junq_node_id_equal(&entries[i].node_id, local_id)) ||
            (entries[i].roles & JUNQ_ROLE_RELAY) == 0u) {
            continue;
        }
        for (j = 0u; j < exclude_count; j++) {
            if (junq_node_id_equal(&entries[i].node_id, &exclude[j])) {
                skip = 1;
                break;
            }
        }
        if (skip) {
            continue;
        }
        if (junq_service_descriptor_get(service, &entries[i].node_id, now_ms,
                                        &descriptor) != JUNQ_OK ||
            junq_descriptor_kem_pk_for(&descriptor, policy->onion_kem,
                                       kem_pk, sizeof(kem_pk),
                                       &kem_pk_len) != JUNQ_OK ||
            kem_pk_len > sizeof(candidates[0].kem_pk)) {
            continue;
        }
        candidates[eligible].node_id = entries[i].node_id;
        memcpy(candidates[eligible].kem_pk, kem_pk, kem_pk_len);
        candidates[eligible].kem_pk_len = kem_pk_len;
        eligible++;
    }
    if (eligible < policy->hop_count) {
        return JUNQ_ERR_NO_ROUTE;
    }
    for (i = eligible; i > 1u; i--) {
        uint32_t value = 0u;
        uint8_t bytes[4];
        junq_route_candidate swap;

        if (junq_random(bytes, sizeof(bytes)) != JUNQ_OK) {
            return JUNQ_ERR_CRYPTO;
        }
        value = ((uint32_t)bytes[0] << 24) | ((uint32_t)bytes[1] << 16) |
                ((uint32_t)bytes[2] << 8) | (uint32_t)bytes[3];
        j = (size_t)(value % (uint32_t)i);
        swap = candidates[i - 1u];
        candidates[i - 1u] = candidates[j];
        candidates[j] = swap;
    }
    memset(out_route, 0, sizeof(*out_route));
    out_route->hop_count = policy->hop_count;
    for (i = 0u; i < policy->hop_count; i++) {
        out_route->hops[i].node_id = candidates[i].node_id;
        memcpy(out_route->hops[i].kem_pk, candidates[i].kem_pk,
               candidates[i].kem_pk_len);
        out_route->hops[i].kem_pk_len = candidates[i].kem_pk_len;
    }
    return JUNQ_OK;
}

junq_status junq_service_descriptor_get_ex(
    const junq_service *service, const junq_node_id *node_id,
    uint64_t now_ms, junq_service_descriptor *out, int *out_direct)
{
    const junq_service_descriptor_entry *entry;

    if (service == NULL || node_id == NULL || out == NULL) {
        return JUNQ_ERR_INVALID;
    }
    entry = junq_service_descriptor_entry_find(service, node_id, now_ms, 0);
    if (entry == NULL) {
        return JUNQ_ERR_NOT_FOUND;
    }
    *out = entry->descriptor;
    if (out_direct != NULL) {
        *out_direct = entry->direct;
    }
    return JUNQ_OK;
}

junq_status junq_service_descriptor_get(
    const junq_service *service, const junq_node_id *node_id,
    uint64_t now_ms, junq_service_descriptor *out)
{
    return junq_service_descriptor_get_ex(service, node_id, now_ms, out,
                                          NULL);
}

size_t junq_service_map_snapshot(const junq_service *service, uint64_t now_ms,
                                 junq_service_map_entry *out, size_t max)
{
    const junq_node_id *local_id;
    size_t total = 0u;
    size_t i;

    if (service == NULL) {
        return 0u;
    }
    if (out == NULL || max == 0u) {
        max = 0u;
        out = NULL;
    }
    local_id = junq_transport_local_id(service->transport);
    if (local_id != NULL) {
        if (out != NULL && total < max) {
            memset(&out[total], 0, sizeof(out[total]));
            out[total].node_id = *local_id;
            out[total].roles = service->roles;
            out[total].direct = 1;
            out[total].local = 1;
            out[total].issued_ms = 0u;
            out[total].expires_ms = UINT64_MAX;
            out[total].port = service->advertise_port;
            memcpy(out[total].host, service->advertise_host,
                   sizeof(out[total].host));
        }
        total++;
    }
    for (i = 0u; i < JUNQ_SERVICE_MAX_DESCRIPTORS; i++) {
        const junq_service_descriptor_entry *entry = &service->descriptors[i];

        if (!entry->used || now_ms > entry->expires_ms) {
            continue;
        }
        if (local_id != NULL &&
            junq_node_id_equal(local_id, &entry->descriptor.node_id)) {
            continue;
        }
        if (out != NULL && total < max) {
            memset(&out[total], 0, sizeof(out[total]));
            out[total].node_id = entry->descriptor.node_id;
            out[total].roles = entry->descriptor.roles;
            out[total].direct = entry->direct;
            out[total].local = 0;
            out[total].issued_ms = entry->descriptor.issued_ms;
            out[total].expires_ms = entry->expires_ms;
            out[total].seq = entry->descriptor.seq;
            out[total].port = entry->descriptor.port;
            memcpy(out[total].host, entry->descriptor.host,
                   sizeof(out[total].host));
        }
        total++;
    }
    return total;
}

static void junq_service_descriptor_remove(
    junq_service *service, const junq_node_id *node_id)
{
    size_t i;

    for (i = 0u; i < JUNQ_SERVICE_MAX_DESCRIPTORS; i++) {
        junq_service_descriptor_entry *entry = &service->descriptors[i];

        if (entry->used &&
            junq_node_id_equal(&entry->descriptor.node_id, node_id)) {
            memset(entry, 0, sizeof(*entry));
            return;
        }
    }
}

static int junq_service_peer_policy_contains(
    const junq_service *service, const junq_node_id *node_id)
{
    size_t i;

    for (i = 0u; i < service->peer_policy_count; i++) {
        if (junq_node_id_equal(&service->peer_policies[i].node_id,
                               node_id)) {
            return 1;
        }
    }
    return 0;
}

static junq_service_reputation_entry *junq_service_reputation_lookup(
    junq_service *service, const junq_node_id *node_id, uint64_t now_ms)
{
    size_t i;

    for (i = 0u; i < JUNQ_SERVICE_MAX_REPUTATIONS; i++) {
        junq_service_reputation_entry *entry = &service->reputations[i];

        if (!entry->used ||
            !junq_node_id_equal(&entry->node_id, node_id)) {
            continue;
        }
        if (entry->expires_ms != 0u && now_ms > entry->expires_ms) {
            memset(entry, 0, sizeof(*entry));
            return NULL;
        }
        return entry;
    }
    return NULL;
}

static junq_service_reputation_entry *junq_service_reputation_put(
    junq_service *service, const junq_node_id *node_id, uint32_t score,
    uint64_t updated_ms, uint64_t expires_ms, int pinned)
{
    junq_service_reputation_entry *entry =
        junq_service_reputation_lookup(service, node_id, updated_ms);
    size_t i;

    if (entry == NULL) {
        for (i = 0u; i < JUNQ_SERVICE_MAX_REPUTATIONS; i++) {
            if (!service->reputations[i].used) {
                entry = &service->reputations[i];
                break;
            }
        }
    }
    if (entry == NULL) {
        entry = &service->reputations[service->reputation_next];
        service->reputation_next =
            (service->reputation_next + 1u) % JUNQ_SERVICE_MAX_REPUTATIONS;
    }
    memset(entry, 0, sizeof(*entry));
    entry->node_id = *node_id;
    entry->score = score;
    entry->updated_ms = updated_ms;
    entry->pinned = pinned ? 1 : 0;
    entry->expires_ms = expires_ms;
    entry->used = 1;
    return entry;
}

static junq_service_reputation_entry *junq_service_reputation_store(
    junq_service *service, const junq_node_id *node_id, uint32_t score,
    uint64_t now_ms, int pinned)
{
    uint64_t expires_ms = 0u;

    if (pinned && service->trust_pin_ttl_ms != 0u) {
        expires_ms = now_ms + service->trust_pin_ttl_ms;
    }
    return junq_service_reputation_put(service, node_id, score, now_ms,
                                      expires_ms, pinned);
}

static int junq_service_reputation_permits(
    junq_service *service, const junq_node_id *node_id, uint64_t now_ms,
    int allow_tofu, junq_role_flags roles)
{
    junq_service_reputation_entry *entry =
        junq_service_reputation_lookup(service, node_id, now_ms);

    if (entry != NULL) {
        return entry->score >= service->trust_min_score;
    }
    if (junq_service_peer_policy_contains(service, node_id)) {
        (void)junq_service_reputation_store(
            service, node_id, service->trust_initial_score, now_ms, 0);
        return service->trust_initial_score >= service->trust_min_score;
    }
    if (!allow_tofu || !service->tofu_trust ||
        (roles & JUNQ_ROLE_RELAY) == 0u ||
        service->trust_initial_score < service->trust_min_score) {
        return 0;
    }
    (void)junq_service_reputation_store(service, node_id,
                                        service->trust_initial_score, now_ms,
                                        1);
    service->stats.trust_pins++;
    return 1;
}

static void junq_service_reputation_reward(
    junq_service *service, const junq_node_id *node_id, uint64_t now_ms)
{
    junq_service_reputation_entry *entry =
        junq_service_reputation_lookup(service, node_id, now_ms);

    if (entry == NULL) {
        return;
    }
    if (entry->score < JUNQ_SERVICE_TRUST_MAX_SCORE) {
        entry->score++;
    }
    entry->updated_ms = now_ms;
}

static int junq_service_reputation_penalize(
    junq_service *service, const junq_node_id *node_id, uint64_t now_ms)
{
    junq_service_reputation_entry *entry =
        junq_service_reputation_lookup(service, node_id, now_ms);

    if (entry == NULL) {
        return 0;
    }
    entry->score = (entry->score > service->trust_penalty)
                       ? entry->score - service->trust_penalty
                       : 0u;
    entry->updated_ms = now_ms;
    service->stats.trust_penalties++;
    if (entry->pinned && entry->score < service->trust_min_score) {
        memset(entry, 0, sizeof(*entry));
        service->stats.trust_revocations++;
        return 1;
    }
    return 0;
}

junq_status junq_service_reputation_get(
    const junq_service *service, const junq_node_id *node_id,
    uint64_t now_ms, junq_service_reputation *out)
{
    size_t i;

    if (service == NULL || node_id == NULL || out == NULL) {
        return JUNQ_ERR_INVALID;
    }
    for (i = 0u; i < JUNQ_SERVICE_MAX_REPUTATIONS; i++) {
        const junq_service_reputation_entry *entry =
            &service->reputations[i];

        if (!entry->used ||
            !junq_node_id_equal(&entry->node_id, node_id)) {
            continue;
        }
        if (entry->expires_ms != 0u && now_ms > entry->expires_ms) {
            return JUNQ_ERR_NOT_FOUND;
        }
        memset(out, 0, sizeof(*out));
        out->node_id = entry->node_id;
        out->score = entry->score;
        out->updated_ms = entry->updated_ms;
        out->expires_ms = entry->expires_ms;
        out->pinned = entry->pinned;
        return JUNQ_OK;
    }
    return JUNQ_ERR_NOT_FOUND;
}

static uint64_t junq_service_add_ttl(uint64_t now_ms, uint64_t ttl_ms)
{
    return (ttl_ms > UINT64_MAX - now_ms) ? UINT64_MAX : now_ms + ttl_ms;
}

junq_status junq_service_trust_pin(junq_service *service,
                                   const junq_node_id *node_id,
                                   uint32_t score, uint64_t ttl_ms,
                                   uint64_t now_ms)
{
    uint64_t expires_ms = 0u;

    if (service == NULL || node_id == NULL ||
        junq_node_id_is_zero(node_id) ||
        score > JUNQ_SERVICE_TRUST_MAX_SCORE ||
        score < service->trust_min_score) {
        return JUNQ_ERR_INVALID;
    }
    if (ttl_ms == 0u) {
        ttl_ms = service->trust_pin_ttl_ms;
    }
    if (ttl_ms != 0u) {
        expires_ms = junq_service_add_ttl(now_ms, ttl_ms);
    }
    (void)junq_service_reputation_put(service, node_id, score, now_ms,
                                      expires_ms, 1);
    return JUNQ_OK;
}

junq_status junq_service_trust_revoke(junq_service *service,
                                      const junq_node_id *node_id)
{
    junq_service_reputation_entry *entry;

    if (service == NULL || node_id == NULL) {
        return JUNQ_ERR_INVALID;
    }
    entry = junq_service_reputation_lookup(service, node_id, 0u);
    if (entry == NULL) {
        return JUNQ_ERR_NOT_FOUND;
    }
    memset(entry, 0, sizeof(*entry));
    junq_service_descriptor_remove(service, node_id);
    return JUNQ_OK;
}

junq_status junq_service_trust_list(const junq_service *service,
                                    uint64_t now_ms,
                                    junq_service_reputation *out,
                                    size_t cap, size_t *count)
{
    size_t i;
    size_t written = 0u;

    if (service == NULL || count == NULL ||
        (cap != 0u && out == NULL)) {
        return JUNQ_ERR_INVALID;
    }
    for (i = 0u; i < JUNQ_SERVICE_MAX_REPUTATIONS; i++) {
        const junq_service_reputation_entry *entry =
            &service->reputations[i];

        if (!entry->used) {
            continue;
        }
        if (entry->expires_ms != 0u && now_ms > entry->expires_ms) {
            continue;
        }
        if (out != NULL && written < cap) {
            memset(&out[written], 0, sizeof(out[written]));
            out[written].node_id = entry->node_id;
            out[written].score = entry->score;
            out[written].updated_ms = entry->updated_ms;
            out[written].expires_ms = entry->expires_ms;
            out[written].pinned = entry->pinned;
        }
        written++;
    }
    *count = written;
    return (cap != 0u && written > cap) ? JUNQ_ERR_LIMIT : JUNQ_OK;
}

static int junq_service_parse_dec(const char *text, size_t len,
                                  uint64_t *out)
{
    uint64_t value = 0u;
    size_t i;

    if (text == NULL || out == NULL || len == 0u) {
        return 0;
    }
    for (i = 0u; i < len; i++) {
        uint64_t digit;

        if (text[i] < '0' || text[i] > '9') {
            return 0;
        }
        digit = (uint64_t)(text[i] - '0');
        if (value > (UINT64_MAX - digit) / 10u) {
            return 0;
        }
        value = value * 10u + digit;
    }
    *out = value;
    return 1;
}

junq_status junq_service_trust_export(const junq_service *service,
                                      uint64_t now_ms, uint8_t *out,
                                      size_t cap, size_t *out_len)
{
    static const char header[] = "JRPT1\n";
    size_t pos = sizeof(header) - 1u;
    size_t i;

    if (service == NULL || out == NULL || out_len == NULL ||
        cap < sizeof(header) - 1u) {
        return JUNQ_ERR_INVALID;
    }
    memcpy(out, header, sizeof(header) - 1u);
    for (i = 0u; i < JUNQ_SERVICE_MAX_REPUTATIONS; i++) {
        const junq_service_reputation_entry *entry =
            &service->reputations[i];
        char hex[JUNQ_NODE_ID_TEXT_SIZE];
        char line[112];
        int line_len;

        if (!entry->used) {
            continue;
        }
        if (entry->expires_ms != 0u && now_ms > entry->expires_ms) {
            continue;
        }
        if (junq_node_id_to_hex(&entry->node_id, hex) != JUNQ_OK) {
            continue;
        }
        line_len = snprintf(line, sizeof(line), "%s %u %llu %u\n", hex,
                            (unsigned)entry->score,
                            (unsigned long long)entry->expires_ms,
                            entry->pinned ? 1u : 0u);
        if (line_len <= 0 || (size_t)line_len >= sizeof(line) ||
            pos + (size_t)line_len > cap) {
            return JUNQ_ERR_LIMIT;
        }
        memcpy(out + pos, line, (size_t)line_len);
        pos += (size_t)line_len;
    }
    *out_len = pos;
    return JUNQ_OK;
}

junq_status junq_service_trust_import(junq_service *service,
                                      const uint8_t *data, size_t len,
                                      uint64_t now_ms)
{
    struct parsed_entry {
        junq_node_id node_id;
        uint32_t score;
        uint64_t expires_ms;
        int pinned;
    } parsed[JUNQ_SERVICE_MAX_REPUTATIONS];
    static const char header[] = "JRPT1\n";
    size_t count = 0u;
    size_t pos = sizeof(header) - 1u;
    size_t i;

    if (service == NULL || data == NULL ||
        len < sizeof(header) - 1u || len > JUNQ_SERVICE_TRUST_EXPORT_MAX ||
        memcmp(data, header, sizeof(header) - 1u) != 0) {
        return JUNQ_ERR_INVALID;
    }
    while (pos < len) {
        const uint8_t *line = data + pos;
        const uint8_t *nl = memchr(line, '\n', len - pos);
        char line_buf[112];
        char *tokens[4];
        size_t token_count = 0u;
        size_t line_len;
        char *p;
        char hex[JUNQ_NODE_ID_TEXT_SIZE];
        uint64_t score = 0u;
        uint64_t expires = 0u;
        uint64_t pinned = 0u;

        if (nl == NULL || count >= JUNQ_SERVICE_MAX_REPUTATIONS) {
            return JUNQ_ERR_INVALID;
        }
        line_len = (size_t)(nl - line);
        if (line_len == 0u || line_len >= sizeof(line_buf)) {
            return JUNQ_ERR_INVALID;
        }
        memcpy(line_buf, line, line_len);
        line_buf[line_len] = '\0';
        p = line_buf;
        while (*p != '\0') {
            if (*p == ' ' || token_count >= 4u) {
                return JUNQ_ERR_INVALID;
            }
            tokens[token_count++] = p;
            while (*p != '\0' && *p != ' ') {
                p++;
            }
            if (*p == ' ') {
                *p = '\0';
                p++;
                if (*p == '\0') {
                    return JUNQ_ERR_INVALID;
                }
            }
        }
        if (token_count != 4u ||
            strlen(tokens[0]) != JUNQ_NODE_ID_HEX_SIZE ||
            !junq_service_parse_dec(tokens[1], strlen(tokens[1]), &score) ||
            !junq_service_parse_dec(tokens[2], strlen(tokens[2]), &expires) ||
            !junq_service_parse_dec(tokens[3], strlen(tokens[3]), &pinned) ||
            score > JUNQ_SERVICE_TRUST_MAX_SCORE || pinned > 1u ||
            (pinned == 0u && expires != 0u)) {
            return JUNQ_ERR_INVALID;
        }
        memcpy(hex, tokens[0], JUNQ_NODE_ID_HEX_SIZE);
        hex[JUNQ_NODE_ID_HEX_SIZE] = '\0';
        if (junq_node_id_from_hex(&parsed[count].node_id, hex) != JUNQ_OK ||
            junq_node_id_is_zero(&parsed[count].node_id)) {
            return JUNQ_ERR_INVALID;
        }
        parsed[count].score = (uint32_t)score;
        parsed[count].expires_ms = expires;
        parsed[count].pinned = (int)pinned;
        count++;
        pos += line_len + 1u;
    }
    memset(service->reputations, 0, sizeof(service->reputations));
    service->reputation_next = 0u;
    for (i = 0u; i < count; i++) {
        if (parsed[i].expires_ms != 0u && now_ms > parsed[i].expires_ms) {
            continue;
        }
        (void)junq_service_reputation_put(
            service, &parsed[i].node_id, parsed[i].score, now_ms,
            parsed[i].expires_ms, parsed[i].pinned);
    }
    return JUNQ_OK;
}

junq_status junq_service_forward_descriptors(junq_service *service,
                                             const junq_node_id *dst,
                                             uint64_t now_ms)
{
    size_t i;

    if (service == NULL || dst == NULL) {
        return JUNQ_ERR_INVALID;
    }
    for (i = 0u; i < JUNQ_SERVICE_MAX_DESCRIPTORS; i++) {
        junq_service_descriptor_entry *entry = &service->descriptors[i];
        junq_status status;

        if (!entry->used || now_ms > entry->expires_ms) {
            continue;
        }
        status = junq_transport_send(service->transport, dst,
                                     JUNQ_CHANNEL_CONTROL, entry->raw,
                                     JUNQ_DESCRIPTOR_SIZE);
        if (status != JUNQ_OK) {
            return status;
        }
    }
    return JUNQ_OK;
}

static void junq_service_wr64(uint8_t *out, uint64_t value)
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

static uint64_t junq_service_rd64(const uint8_t *in)
{
    return ((uint64_t)in[0] << 56) | ((uint64_t)in[1] << 48) |
           ((uint64_t)in[2] << 40) | ((uint64_t)in[3] << 32) |
           ((uint64_t)in[4] << 24) | ((uint64_t)in[5] << 16) |
           ((uint64_t)in[6] << 8) | (uint64_t)in[7];
}

static junq_service_latency *junq_service_latency_find(
    junq_service *service, const junq_node_id *node_id)
{
    size_t i;

    for (i = 0u; i < JUNQ_SERVICE_MAX_LATENCIES; i++) {
        if (service->latencies[i].used &&
            junq_node_id_equal(&service->latencies[i].node_id, node_id)) {
            return &service->latencies[i];
        }
    }
    for (i = 0u; i < JUNQ_SERVICE_MAX_LATENCIES; i++) {
        if (!service->latencies[i].used) {
            memset(&service->latencies[i], 0,
                   sizeof(service->latencies[i]));
            service->latencies[i].used = 1;
            service->latencies[i].node_id = *node_id;
            return &service->latencies[i];
        }
    }
    service->latencies[service->next_ping_id % JUNQ_SERVICE_MAX_LATENCIES]
        .used = 0;
    return NULL;
}

junq_status junq_service_ping(junq_service *service,
                              const junq_node_id *dst, uint64_t now_ms)
{
    junq_service_latency *entry;
    uint8_t message[JUNQ_SERVICE_PING_SIZE];
    uint64_t request_id;

    if (service == NULL || dst == NULL || junq_node_id_is_zero(dst)) {
        return JUNQ_ERR_INVALID;
    }
    entry = junq_service_latency_find(service, dst);
    if (entry == NULL) {
        return JUNQ_ERR_LIMIT;
    }
    request_id = ++service->next_ping_id;
    if (request_id == 0u) {
        request_id = ++service->next_ping_id;
    }
    entry->sent_ms = now_ms;
    entry->pending_id = request_id;
    entry->pending = 1;
    message[0] = 'J';
    message[1] = 'P';
    message[2] = 'P';
    message[3] = '1';
    junq_service_wr64(message + 4u, request_id);
    return junq_transport_send(service->transport, dst, JUNQ_CHANNEL_CONTROL,
                               message, sizeof(message));
}

junq_status junq_service_latency_get(const junq_service *service,
                                     const junq_node_id *node_id,
                                     uint64_t now_ms, uint32_t *out_rtt_ms,
                                     uint64_t *out_sample_ms)
{
    size_t i;

    if (service == NULL || node_id == NULL || out_rtt_ms == NULL) {
        return JUNQ_ERR_INVALID;
    }
    for (i = 0u; i < JUNQ_SERVICE_MAX_LATENCIES; i++) {
        const junq_service_latency *entry = &service->latencies[i];

        if (!entry->used || entry->samples == 0u ||
            !junq_node_id_equal(&entry->node_id, node_id)) {
            continue;
        }
        *out_rtt_ms = entry->rtt_ms;
        if (out_sample_ms != NULL) {
            *out_sample_ms = entry->sample_ms;
        }
        (void)now_ms;
        return JUNQ_OK;
    }
    return JUNQ_ERR_NOT_FOUND;
}

static junq_status junq_service_map_subject(const junq_node_id *requester,
                                            const junq_node_id *responder,
                                            uint8_t out[JUNQ_HASH_SIZE])
{
    static const uint8_t domain[] = "junq-map-request-v1";
    uint8_t input[sizeof(domain) - 1u + 2u * JUNQ_NODE_ID_SIZE];
    size_t pos = 0u;

    if (requester == NULL || responder == NULL || out == NULL) {
        return JUNQ_ERR_INVALID;
    }
    memcpy(input + pos, domain, sizeof(domain) - 1u);
    pos += sizeof(domain) - 1u;
    memcpy(input + pos, requester->bytes, JUNQ_NODE_ID_SIZE);
    pos += JUNQ_NODE_ID_SIZE;
    memcpy(input + pos, responder->bytes, JUNQ_NODE_ID_SIZE);
    return junq_sha256(input, sizeof(input), out);
}

junq_status junq_service_request_map(junq_service *service,
                                     const junq_node_id *dst)
{
    static const uint8_t request[4] = {'J', 'M', 'R', '1'};

    if (service == NULL || dst == NULL || junq_node_id_is_zero(dst)) {
        return JUNQ_ERR_INVALID;
    }
    return junq_transport_send(service->transport, dst, JUNQ_CHANNEL_CONTROL,
                               request, sizeof(request));
}

junq_status junq_service_request_map_pow(junq_service *service,
                                         const junq_node_id *dst)
{
    const junq_node_id *local_id;
    uint8_t seed[JUNQ_BEACON_SEED_SIZE];
    uint8_t subject[JUNQ_HASH_SIZE];
    uint8_t nonce[JUNQ_POW_ANTISYBIL_NONCE_SIZE];
    uint8_t ticket[JUNQ_HASH_SIZE];
    uint8_t message[JUNQ_SERVICE_MAP_POW_SIZE];
    uint64_t epoch = 0u;
    int fallback = 0;
    junq_status status;

    if (service == NULL || dst == NULL || junq_node_id_is_zero(dst) ||
        service->beacon == NULL) {
        return JUNQ_ERR_INVALID;
    }
    local_id = junq_transport_local_id(service->transport);
    if (local_id == NULL) {
        return JUNQ_ERR_STATE;
    }
    status = junq_beacon_latest_seed(service->beacon, &epoch, seed,
                                     &fallback);
    if (status != JUNQ_OK || fallback != 0) {
        return (status == JUNQ_OK) ? JUNQ_ERR_STATE : status;
    }
    status = junq_service_map_subject(local_id, dst, subject);
    if (status != JUNQ_OK) {
        return status;
    }
    status = junq_random(nonce, sizeof(nonce));
    if (status != JUNQ_OK) {
        return status;
    }
    status = junq_pow_antisysbil_mint(service->control_pow_params_id,
                                      JUNQ_POW_SCOPE_CONTROL, seed, subject,
                                      service->control_pow_difficulty, nonce,
                                      ticket);
    if (status != JUNQ_OK) {
        return status;
    }
    memset(message, 0, sizeof(message));
    message[0] = 'J';
    message[1] = 'M';
    message[2] = 'P';
    message[3] = '2';
    message[4] = service->control_pow_params_id;
    message[5] = service->control_pow_difficulty;
    junq_service_wr64(message + 6u, epoch);
    memcpy(message + 14u, nonce, sizeof(nonce));
    memcpy(message + 14u + sizeof(nonce), ticket, sizeof(ticket));
    return junq_transport_send(service->transport, dst, JUNQ_CHANNEL_CONTROL,
                               message, sizeof(message));
}

junq_status junq_service_publish_descriptor(junq_service *service,
                                            const junq_node_id *dst,
                                            uint64_t now_ms)
{
    const junq_node_id *local_id;
    uint8_t data[JUNQ_DESCRIPTOR_SIZE];
    junq_status status;

    if (service == NULL || dst == NULL) {
        return JUNQ_ERR_INVALID;
    }
    local_id = junq_transport_local_id(service->transport);
    if (local_id == NULL) {
        return JUNQ_ERR_STATE;
    }
    if (now_ms > service->descriptor_seq) {
        service->descriptor_seq = now_ms;
    } else {
        service->descriptor_seq++;
    }
    status = junq_descriptor_create_v3(
        &service->identity, local_id, service->roles, now_ms,
        now_ms + JUNQ_SERVICE_DESCRIPTOR_TTL_MS, service->descriptor_seq,
        service->advertise_host, service->advertise_port, data);
    if (status != JUNQ_OK) {
        return status;
    }
    return junq_transport_send(service->transport, dst,
                               JUNQ_CHANNEL_CONTROL, data, sizeof(data));
}

static junq_status junq_service_circuit_setup(
    junq_service *service, const junq_node_id *src, const uint8_t *data,
    size_t len, uint64_t now_ms)
{
    junq_circuit_setup_header header;
    const uint8_t *cipher = NULL;
    size_t cipher_len = 0u;
    uint8_t plaintext[JUNQ_CELL_MAX_CIPHER];
    uint8_t shared[JUNQ_KEY_SIZE];
    uint8_t setup_key[JUNQ_KEY_SIZE];
    uint8_t setup_nonce[JUNQ_NONCE_SIZE];
    uint8_t data_key[JUNQ_KEY_SIZE];
    uint8_t reverse_key[JUNQ_KEY_SIZE];
    size_t ct_len;
    size_t header_size;
    size_t plaintext_len;
    size_t base;
    size_t ticket_off;
    size_t inner_off;
    uint16_t inner_len;
    uint16_t return_len = 0u;
    const uint8_t *return_cell = NULL;
    uint8_t flags;
    junq_node_id next_hop;
    uint8_t next_ttl;
    const uint8_t *kem_sk;
    size_t kem_sk_len = 0u;
    junq_status status;

    status = junq_circuit_setup_parse(data, len, &header, &cipher,
                                      &cipher_len);
    if (status != JUNQ_OK) {
        service->stats.circuit_drops++;
        return status;
    }
    if (!junq_service_kem_allowed(service, header.kem_alg)) {
        service->stats.circuit_drops++;
        return JUNQ_ERR_UNSUPPORTED;
    }
    ct_len = junq_kem_ciphertext_size(header.kem_alg);
    header_size = junq_circuit_setup_header_size(header.kem_alg);
    kem_sk = junq_identity_kem_sk_for(&service->identity, header.kem_alg,
                                      &kem_sk_len);
    if (ct_len == 0u || header_size == 0u || kem_sk == NULL ||
        kem_sk_len != junq_kem_secret_size(header.kem_alg)) {
        service->stats.circuit_drops++;
        return JUNQ_ERR_UNSUPPORTED;
    }
    status = junq_kem_decaps_alg(header.kem_alg, kem_sk, header.kem_ct,
                                 shared);
    if (status != JUNQ_OK) {
        service->stats.circuit_drops++;
        return status;
    }
    status = junq_circuit_derive_setup(header.cell_id, header.kem_ct, ct_len,
                                       shared, setup_key, setup_nonce);
    if (status == JUNQ_OK) {
        status = junq_circuit_derive_data_key(header.cell_id, header.kem_ct,
                                              ct_len, shared, data_key);
    }
    if (status == JUNQ_OK) {
        status = junq_circuit_derive_reverse_key(
            header.cell_id, header.kem_ct, ct_len, shared, reverse_key);
    }
    junq_secure_zero(shared, sizeof(shared));
    if (status != JUNQ_OK) {
        service->stats.circuit_drops++;
        return status;
    }
    plaintext_len = sizeof(plaintext);
    status = junq_aead_open(setup_key, setup_nonce, data, header_size, cipher,
                            cipher_len, plaintext, &plaintext_len);
    junq_secure_zero(setup_key, sizeof(setup_key));
    junq_secure_zero(setup_nonce, sizeof(setup_nonce));
    if (status != JUNQ_OK) {
        junq_secure_zero(data_key, sizeof(data_key));
        service->stats.circuit_drops++;
        return status;
    }
    base = 82u + ct_len;
    ticket_off = base + 2u;
    if (plaintext_len < base + 2u) {
        junq_secure_zero(data_key, sizeof(data_key));
        junq_secure_zero(plaintext, sizeof(plaintext));
        service->stats.circuit_drops++;
        return JUNQ_ERR_INVALID;
    }
    memcpy(next_hop.bytes, plaintext, JUNQ_NODE_ID_SIZE);
    next_ttl = plaintext[32];
    flags = plaintext[33];
    inner_len = junq_service_rd16(plaintext + base);
    inner_off = ticket_off +
                ((flags & 1u) ? JUNQ_CIRCUIT_TICKET_SIZE : 0u);
    if ((flags & ~(1u | 2u | JUNQ_CIRCUIT_SETUP_FLAG_INSTANT)) != 0u ||
        inner_off + (size_t)inner_len > plaintext_len) {
        junq_secure_zero(data_key, sizeof(data_key));
        junq_secure_zero(plaintext, sizeof(plaintext));
        service->stats.circuit_drops++;
        return JUNQ_ERR_INVALID;
    }
    if ((flags & 2u) != 0u) {
        size_t return_off = inner_off + inner_len;

        if (!junq_node_id_is_zero(&next_hop) ||
            return_off + 2u > plaintext_len) {
            junq_secure_zero(data_key, sizeof(data_key));
            junq_secure_zero(plaintext, sizeof(plaintext));
            service->stats.circuit_drops++;
            return JUNQ_ERR_INVALID;
        }
        return_len = junq_service_rd16(plaintext + return_off);
        if (return_off + 2u + (size_t)return_len > plaintext_len ||
            return_len > JUNQ_CELL_MAX_SIZE) {
            junq_secure_zero(data_key, sizeof(data_key));
            junq_secure_zero(plaintext, sizeof(plaintext));
            service->stats.circuit_drops++;
            return JUNQ_ERR_INVALID;
        }
        return_cell = plaintext + return_off + 2u;
    }
    if (service->trusted_entry.enabled) {
        if (!junq_node_id_equal(src, &service->trusted_entry.node_id) ||
            !junq_service_admission_take(service, header.circuit_id, now_ms)) {
            junq_secure_zero(data_key, sizeof(data_key));
            junq_secure_zero(plaintext, sizeof(plaintext));
            service->stats.circuit_drops++;
            return JUNQ_ERR_CRYPTO;
        }
    } else {
        const junq_service_descriptor *src_descriptor =
            junq_service_descriptor_find(service, src, now_ms, 1);

        if (src_descriptor != NULL &&
            (src_descriptor->roles & JUNQ_ROLE_RELAY) != 0u) {
            /*
             * Relay-role peers normally enter via signed admission. If they
             * carry a route ticket (e.g. a leaf node that fetched the entry
             * relay's finalized seed), verify it when PoW is required.
             */
            if (service->require_pow && (flags & 1u) != 0u) {
                junq_route_ticket ticket;

                status = junq_route_ticket_decode(plaintext + ticket_off,
                                                  &ticket);
                if (status != JUNQ_OK ||
                    memcmp(ticket.route_id, header.circuit_id,
                           JUNQ_CIRCUIT_ID_SIZE) != 0) {
                    junq_secure_zero(data_key, sizeof(data_key));
                    junq_secure_zero(plaintext, sizeof(plaintext));
                    service->stats.circuit_drops++;
                    return JUNQ_ERR_POW;
                }
                status = junq_service_check_pow(service, src, &ticket,
                                                now_ms);
                if (status != JUNQ_OK) {
                    junq_secure_zero(data_key, sizeof(data_key));
                    junq_secure_zero(plaintext, sizeof(plaintext));
                    service->stats.circuit_drops++;
                    return status;
                }
            }
            if (!junq_service_admission_take(service, header.circuit_id,
                                             now_ms)) {
                junq_secure_zero(data_key, sizeof(data_key));
                junq_secure_zero(plaintext, sizeof(plaintext));
                service->stats.circuit_drops++;
                return JUNQ_ERR_CRYPTO;
            }
        } else {
            junq_route_ticket ticket;

            if ((flags & 1u) == 0u) {
                junq_secure_zero(data_key, sizeof(data_key));
                junq_secure_zero(plaintext, sizeof(plaintext));
                service->stats.circuit_drops++;
                return JUNQ_ERR_POW;
            }
            status = junq_route_ticket_decode(plaintext + ticket_off, &ticket);
            if (status != JUNQ_OK ||
                memcmp(ticket.route_id, header.circuit_id,
                       JUNQ_CIRCUIT_ID_SIZE) != 0) {
                junq_secure_zero(data_key, sizeof(data_key));
                junq_secure_zero(plaintext, sizeof(plaintext));
                service->stats.circuit_drops++;
                return JUNQ_ERR_POW;
            }
            status = junq_service_check_pow(service, src, &ticket, now_ms);
            if (status != JUNQ_OK) {
                junq_secure_zero(data_key, sizeof(data_key));
                junq_secure_zero(plaintext, sizeof(plaintext));
                service->stats.circuit_drops++;
                return status;
            }
        }
    }
    junq_service_circuit_store(
        service, header.circuit_id, src, &next_hop, data_key, reverse_key,
        next_ttl, junq_node_id_is_zero(&next_hop), return_cell, return_len,
        now_ms, (flags & JUNQ_CIRCUIT_SETUP_FLAG_INSTANT) != 0u);
    junq_secure_zero(reverse_key, sizeof(reverse_key));
    service->stats.circuit_setups++;
    junq_secure_zero(data_key, sizeof(data_key));
    if (junq_node_id_is_zero(&next_hop)) {
        junq_node_id client_id;

        if (header.ttl != 1u) {
            junq_secure_zero(plaintext, sizeof(plaintext));
            service->stats.circuit_drops++;
            return JUNQ_ERR_TTL;
        }
        memcpy(client_id.bytes, plaintext + 34u, JUNQ_NODE_ID_SIZE);
        if (return_cell != NULL && return_len != 0u) {
            status = junq_service_forward(
                service, src, JUNQ_CHANNEL_CELL, return_cell, return_len,
                now_ms, 0u,
                (flags & JUNQ_CIRCUIT_SETUP_FLAG_INSTANT) != 0u);
            if (status == JUNQ_OK) {
                junq_secure_zero(plaintext, sizeof(plaintext));
                return JUNQ_OK;
            }
        }
        if (!junq_node_id_is_zero(&client_id)) {
            uint8_t ready[JUNQ_CIRCUIT_READY_SIZE];

            if (junq_circuit_ready_encode(header.circuit_id, 1u, ready) ==
                JUNQ_OK) {
                (void)junq_transport_send(service->transport, &client_id,
                                          JUNQ_CHANNEL_CONTROL, ready,
                                          sizeof(ready));
            }
        }
        junq_secure_zero(plaintext, sizeof(plaintext));
        return JUNQ_OK;
    }
    if ((service->roles & JUNQ_ROLE_RELAY) == 0u ||
        header.ttl <= 1u || next_ttl == 0u ||
        next_ttl != (uint8_t)(header.ttl - 1u) ||
        inner_len < 1u || inner_len > JUNQ_CIRCUIT_MAX_CELL) {
        junq_secure_zero(plaintext, sizeof(plaintext));
        service->stats.circuit_drops++;
        return JUNQ_ERR_TTL;
    }
    status = junq_service_issue_admission(service, &next_hop,
                                          header.circuit_id, now_ms);
    if (status == JUNQ_OK) {
        junq_circuit_setup_header inner_header;
        const uint8_t *inner_cipher = NULL;
        size_t inner_cipher_len = 0u;
        junq_circuit_cell padded;

        status = junq_circuit_setup_parse(plaintext + inner_off, inner_len,
                                          &inner_header, &inner_cipher,
                                          &inner_cipher_len);
        if (status == JUNQ_OK) {
            status = junq_circuit_setup_create(
                &padded, header.cell_size, &inner_header, inner_cipher,
                inner_cipher_len);
        }
        if (status == JUNQ_OK) {
            status = junq_service_forward(
                service, &next_hop, JUNQ_CHANNEL_CIRCUIT, padded.bytes,
                padded.len, now_ms, header.ttl,
                (flags & JUNQ_CIRCUIT_SETUP_FLAG_INSTANT) != 0u);
        }
    }
    junq_secure_zero(plaintext, sizeof(plaintext));
    if (status != JUNQ_OK) {
        service->stats.circuit_drops++;
        return status;
    }
    return JUNQ_OK;
}

static junq_status junq_service_apply_rekey(
    junq_service *service, junq_service_circuit *entry,
    const uint8_t *payload, size_t payload_len, uint64_t now_ms,
    const uint8_t **ack_cell, size_t *ack_len)
{
    junq_circuit_rekey_info info;
    const uint8_t *kem_sk;
    size_t kem_sk_len = 0u;
    uint8_t shared[JUNQ_KEY_SIZE];
    uint8_t new_key[JUNQ_KEY_SIZE];
    junq_status status;

    if (ack_cell != NULL) {
        *ack_cell = NULL;
    }
    if (ack_len != NULL) {
        *ack_len = 0u;
    }
    status = junq_circuit_rekey_parse(payload, payload_len, &info);
    if (status != JUNQ_OK) {
        return status;
    }
    if ((info.flags & ~JUNQ_CIRCUIT_REKEY_FLAG_ACK) != 0u) {
        return JUNQ_ERR_INVALID;
    }
    if (!junq_service_kem_allowed(service, info.alg)) {
        return JUNQ_ERR_UNSUPPORTED;
    }
    kem_sk = junq_identity_kem_sk_for(&service->identity, info.alg,
                                      &kem_sk_len);
    if (kem_sk == NULL ||
        kem_sk_len != junq_kem_secret_size(info.alg)) {
        return JUNQ_ERR_UNSUPPORTED;
    }
    status = junq_kem_decaps_alg(info.alg, kem_sk, info.kem_ct, shared);
    if (status != JUNQ_OK) {
        return status;
    }
    status = junq_circuit_derive_data_key(info.cell_id, info.kem_ct,
                                          info.kem_ct_len, shared, new_key);
    junq_secure_zero(shared, sizeof(shared));
    if (status != JUNQ_OK) {
        return status;
    }
    if ((info.flags & JUNQ_CIRCUIT_REKEY_FLAG_ACK) != 0u) {
        uint16_t return_len;

        if (info.extra_len < 2u) {
            junq_secure_zero(new_key, sizeof(new_key));
            return JUNQ_ERR_INVALID;
        }
        return_len = junq_service_rd16(info.extra);
        if (info.extra_len != 2u + (size_t)return_len ||
            return_len > JUNQ_CELL_MAX_SIZE) {
            junq_secure_zero(new_key, sizeof(new_key));
            return JUNQ_ERR_INVALID;
        }
        if (ack_cell != NULL) {
            *ack_cell = info.extra + 2u;
        }
        if (ack_len != NULL) {
            *ack_len = return_len;
        }
    }
    if (memcmp(entry->key, new_key, JUNQ_KEY_SIZE) != 0) {
        memcpy(entry->prev_key, entry->key, JUNQ_KEY_SIZE);
        entry->prev_until_ms =
            now_ms + JUNQ_SERVICE_CIRCUIT_REKEY_GRACE_MS;
        memcpy(entry->key, new_key, JUNQ_KEY_SIZE);
    }
    junq_secure_zero(new_key, sizeof(new_key));
    return JUNQ_OK;
}

static junq_status junq_service_circuit_data(
    junq_service *service, const junq_node_id *src, const uint8_t *data,
    size_t len, uint64_t now_ms)
{
    junq_circuit_data_header header;
    const uint8_t *cipher = NULL;
    size_t cipher_len = 0u;
    junq_service_circuit *entry;
    uint8_t plaintext[JUNQ_CELL_MAX_CIPHER];
    uint8_t nonce[JUNQ_NONCE_SIZE];
    size_t plaintext_len = sizeof(plaintext);
    size_t inner_len;
    junq_node_id next_hop;
    uint8_t next_ttl;
    junq_status status;

    status = junq_circuit_data_parse(data, len, &header, &cipher,
                                     &cipher_len);
    if (status != JUNQ_OK) {
        service->stats.circuit_drops++;
        return status;
    }
    entry = junq_service_circuit_find(service, header.circuit_id, now_ms);
    if (entry == NULL || header.ttl == 0u) {
        service->stats.circuit_drops++;
        return JUNQ_ERR_NOT_FOUND;
    }
    status = junq_circuit_data_nonce(header.circuit_id, header.seq, nonce);
    if (status != JUNQ_OK) {
        service->stats.circuit_drops++;
        return status;
    }
    status = junq_aead_open(entry->key, nonce, data,
                            JUNQ_CIRCUIT_DATA_COMMON, cipher, cipher_len,
                            plaintext, &plaintext_len);
    if (status != JUNQ_OK && entry->prev_until_ms >= now_ms) {
        plaintext_len = sizeof(plaintext);
        status = junq_aead_open(entry->prev_key, nonce, data,
                                JUNQ_CIRCUIT_DATA_COMMON, cipher, cipher_len,
                                plaintext, &plaintext_len);
    }
    if (status != JUNQ_OK) {
        service->stats.circuit_drops++;
        return status;
    }
    if (plaintext_len < JUNQ_CIRCUIT_DATA_LAYER_COMMON) {
        junq_secure_zero(plaintext, sizeof(plaintext));
        service->stats.circuit_drops++;
        return JUNQ_ERR_INVALID;
    }
    memcpy(next_hop.bytes, plaintext, JUNQ_NODE_ID_SIZE);
    next_ttl = plaintext[32];
    inner_len = junq_service_rd16(plaintext + 33u);
    if (JUNQ_CIRCUIT_DATA_LAYER_COMMON + inner_len > plaintext_len) {
        junq_secure_zero(plaintext, sizeof(plaintext));
        service->stats.circuit_drops++;
        return JUNQ_ERR_INVALID;
    }
    if ((header.flags &
         ~(JUNQ_CIRCUIT_DATA_FLAG_CLOSE | JUNQ_CIRCUIT_DATA_FLAG_REKEY)) !=
            0u ||
        ((header.flags & JUNQ_CIRCUIT_DATA_FLAG_CLOSE) != 0u &&
         (header.flags & JUNQ_CIRCUIT_DATA_FLAG_REKEY) != 0u)) {
        junq_secure_zero(plaintext, sizeof(plaintext));
        service->stats.circuit_drops++;
        return JUNQ_ERR_INVALID;
    }
    if ((header.flags & JUNQ_CIRCUIT_DATA_FLAG_REKEY) != 0u &&
        junq_node_id_is_zero(&next_hop)) {
        const uint8_t *ack_cell = NULL;
        size_t ack_len = 0u;

        if (header.ttl != 1u ||
            junq_service_apply_rekey(service, entry,
                                     plaintext + JUNQ_CIRCUIT_DATA_LAYER_COMMON,
                                     inner_len, now_ms, &ack_cell,
                                     &ack_len) != JUNQ_OK) {
            junq_secure_zero(plaintext, sizeof(plaintext));
            service->stats.circuit_drops++;
            return JUNQ_ERR_INVALID;
        }
        if (ack_cell != NULL && ack_len != 0u) {
            status = junq_service_forward(
                service, src, JUNQ_CHANNEL_CELL, ack_cell, ack_len, now_ms,
                0u, entry->instant);
            if (status != JUNQ_OK) {
                junq_secure_zero(plaintext, sizeof(plaintext));
                service->stats.circuit_drops++;
                return status;
            }
        }
        service->stats.circuit_rekeys++;
        junq_secure_zero(plaintext, sizeof(plaintext));
        return JUNQ_OK;
    }
    if ((header.flags & JUNQ_CIRCUIT_DATA_FLAG_CLOSE) != 0u) {
        memset(entry, 0, sizeof(*entry));
        service->stats.circuit_closes++;
        if (junq_node_id_is_zero(&next_hop)) {
            if (header.ttl != 1u) {
                junq_secure_zero(plaintext, sizeof(plaintext));
                service->stats.circuit_drops++;
                return JUNQ_ERR_TTL;
            }
            junq_secure_zero(plaintext, sizeof(plaintext));
            return JUNQ_OK;
        }
        if ((service->roles & JUNQ_ROLE_RELAY) == 0u ||
            header.ttl <= 1u || next_ttl == 0u ||
            next_ttl != (uint8_t)(header.ttl - 1u)) {
            junq_secure_zero(plaintext, sizeof(plaintext));
            service->stats.circuit_drops++;
            return JUNQ_ERR_TTL;
        }
        {
            junq_circuit_data_header next_header;
            junq_circuit_cell next_cell;

            memset(&next_header, 0, sizeof(next_header));
            next_header.flags = JUNQ_CIRCUIT_DATA_FLAG_CLOSE;
            memcpy(next_header.circuit_id, header.circuit_id,
                   JUNQ_CIRCUIT_ID_SIZE);
            next_header.seq = header.seq + 1u;
            next_header.ttl = next_ttl;
            next_header.cell_size = header.cell_size;
            status = junq_circuit_data_create(
                &next_cell, header.cell_size, &next_header,
                plaintext + JUNQ_CIRCUIT_DATA_LAYER_COMMON, inner_len);
            if (status == JUNQ_OK) {
                status = junq_service_forward(
                    service, &next_hop, JUNQ_CHANNEL_CIRCUIT,
                    next_cell.bytes, next_cell.len, now_ms, header.ttl,
                    entry->instant);
            }
        }
        junq_secure_zero(plaintext, sizeof(plaintext));
        return status;
    }

    if (junq_node_id_is_zero(&next_hop)) {
        if (header.ttl != 1u) {
            junq_secure_zero(plaintext, sizeof(plaintext));
            service->stats.circuit_drops++;
            return JUNQ_ERR_TTL;
        }
        service->stats.circuit_cells++;
        status = junq_service_deliver(
            service, src, header.circuit_id,
            plaintext + JUNQ_CIRCUIT_DATA_LAYER_COMMON, inner_len, now_ms);
        junq_secure_zero(plaintext, sizeof(plaintext));
        return status;
    }
    if ((service->roles & JUNQ_ROLE_RELAY) == 0u ||
        header.ttl <= 1u || next_ttl == 0u ||
        next_ttl != (uint8_t)(header.ttl - 1u)) {
        junq_secure_zero(plaintext, sizeof(plaintext));
        service->stats.circuit_drops++;
        return JUNQ_ERR_TTL;
    }
    {
        junq_circuit_data_header next_header;
        junq_circuit_cell next_cell;

        memset(&next_header, 0, sizeof(next_header));
        next_header.flags = header.flags;
        memcpy(next_header.circuit_id, header.circuit_id,
               JUNQ_CIRCUIT_ID_SIZE);
        next_header.seq = header.seq + 1u;
        next_header.ttl = next_ttl;
        next_header.cell_size = header.cell_size;
        status = junq_circuit_data_create(
            &next_cell, header.cell_size, &next_header,
            plaintext + JUNQ_CIRCUIT_DATA_LAYER_COMMON, inner_len);
        if (status == JUNQ_OK) {
            status = junq_service_forward(
                service, &next_hop, JUNQ_CHANNEL_CIRCUIT, next_cell.bytes,
                next_cell.len, now_ms, header.ttl, entry->instant);
        }
    }
    service->stats.circuit_cells++;
    junq_secure_zero(plaintext, sizeof(plaintext));
    if (status != JUNQ_OK) {
        service->stats.circuit_drops++;
    }
    return status;
}

static junq_status junq_service_reverse_packet(
    junq_service *service, const junq_node_id *src, const uint8_t *data,
    size_t len, uint64_t now_ms)
{
    uint8_t circuit_id[JUNQ_CIRCUIT_ID_SIZE];
    uint8_t wrapped[JUNQ_CIRCUIT_REVERSE_MAX];
    size_t wrapped_len = 0u;
    junq_service_circuit *entry;
    junq_status status;

    if (service == NULL || src == NULL || data == NULL ||
        len < JUNQ_CIRCUIT_REVERSE_HEADER_SIZE ||
        len > JUNQ_CIRCUIT_REVERSE_MAX) {
        return JUNQ_ERR_INVALID;
    }
    if (data[0] != (uint8_t)JUNQ_CIRCUIT_REVERSE_MAGIC0 ||
        data[1] != (uint8_t)JUNQ_CIRCUIT_REVERSE_MAGIC1 ||
        data[2] != (uint8_t)JUNQ_CIRCUIT_REVERSE_MAGIC2 ||
        data[3] != (uint8_t)JUNQ_CIRCUIT_REVERSE_MAGIC3) {
        return JUNQ_ERR_INVALID;
    }
    memcpy(circuit_id, data + 4u, JUNQ_CIRCUIT_ID_SIZE);
    entry = junq_service_circuit_find(service, circuit_id, now_ms);
    if (entry == NULL) {
        if (service->on_reverse_circuit != NULL) {
            service->on_reverse_circuit(service->ctx, src, data, len,
                                        now_ms);
            return JUNQ_OK;
        }
        service->stats.circuit_drops++;
        return JUNQ_ERR_NOT_FOUND;
    }
    if (entry->final || junq_node_id_is_zero(&entry->next_hop) ||
        !junq_node_id_equal(src, &entry->next_hop)) {
        service->stats.circuit_drops++;
        return JUNQ_ERR_CRYPTO;
    }
    status = junq_circuit_reverse_wrap(entry->id, entry->reverse_key, data,
                                       len, wrapped, sizeof(wrapped),
                                       &wrapped_len);
    if (status != JUNQ_OK) {
        service->stats.circuit_drops++;
        return status;
    }
    status = junq_service_forward(
        service, &entry->prev_hop, JUNQ_CHANNEL_CIRCUIT, wrapped, wrapped_len,
        now_ms, 0u, entry->instant);
    if (status != JUNQ_OK) {
        service->stats.circuit_drops++;
        return status;
    }
    service->stats.circuit_cells++;
    return JUNQ_OK;
}

junq_status junq_service_circuit_send_reverse(
    junq_service *service, const uint8_t circuit_id[16],
    const uint8_t *frame, size_t frame_len, uint64_t now_ms)
{
    junq_service_circuit *entry;
    uint8_t wrapped[JUNQ_CIRCUIT_REVERSE_MAX];
    size_t wrapped_len = 0u;
    junq_status status;

    if (service == NULL || circuit_id == NULL || frame == NULL ||
        frame_len == 0u) {
        return JUNQ_ERR_INVALID;
    }
    entry = junq_service_circuit_find(service, circuit_id, now_ms);
    if (entry == NULL) {
        return JUNQ_ERR_NOT_FOUND;
    }
    if (!entry->final) {
        return JUNQ_ERR_ROLE;
    }
    status = junq_circuit_reverse_wrap(entry->id, entry->reverse_key, frame,
                                       frame_len, wrapped, sizeof(wrapped),
                                       &wrapped_len);
    if (status != JUNQ_OK) {
        return status;
    }
    return junq_service_forward(
        service, &entry->prev_hop, JUNQ_CHANNEL_CIRCUIT, wrapped, wrapped_len,
        now_ms, 0u, entry->instant);
}

static junq_status junq_service_on_circuit(
    junq_service *service, const junq_node_id *src, const uint8_t *data,
    size_t len, uint64_t now_ms)
{
    if (data == NULL || len < 4u) {
        return JUNQ_ERR_INVALID;
    }
    if (data[0] == (uint8_t)JUNQ_CIRCUIT_REVERSE_MAGIC0 &&
        data[1] == (uint8_t)JUNQ_CIRCUIT_REVERSE_MAGIC1 &&
        data[2] == (uint8_t)JUNQ_CIRCUIT_REVERSE_MAGIC2 &&
        data[3] == (uint8_t)JUNQ_CIRCUIT_REVERSE_MAGIC3) {
        return junq_service_reverse_packet(service, src, data, len, now_ms);
    }
    if (data[0] == (uint8_t)JUNQ_CIRCUIT_SETUP_MAGIC0 &&
        data[1] == (uint8_t)JUNQ_CIRCUIT_SETUP_MAGIC1 &&
        data[2] == (uint8_t)JUNQ_CIRCUIT_SETUP_MAGIC2 &&
        data[3] == (uint8_t)JUNQ_CIRCUIT_SETUP_MAGIC3) {
        return junq_service_circuit_setup(service, src, data, len, now_ms);
    }
    if (data[0] == (uint8_t)JUNQ_CIRCUIT_DATA_MAGIC0 &&
        data[1] == (uint8_t)JUNQ_CIRCUIT_DATA_MAGIC1 &&
        data[2] == (uint8_t)JUNQ_CIRCUIT_DATA_MAGIC2 &&
        data[3] == (uint8_t)JUNQ_CIRCUIT_DATA_MAGIC3) {
        return junq_service_circuit_data(service, src, data, len, now_ms);
    }
    return JUNQ_ERR_INVALID;
}

static void junq_service_recv(void *ctx, const junq_node_id *src,
                              uint32_t channel, const uint8_t *data,
                              size_t len)
{
    junq_service *service = (junq_service *)ctx;
    uint64_t now_ms = 0u;

    if (service == NULL || src == NULL || data == NULL) {
        return;
    }
    if (junq_service_now(service, &now_ms) != JUNQ_OK) {
        now_ms = 0u;
    }
    if (channel == JUNQ_CHANNEL_CONTROL) {
        if (len == JUNQ_DESCRIPTOR_SIZE && data[0] == 'J' &&
            data[1] == 'D' && data[2] == 'S' && data[3] == '3') {
            junq_service_descriptor descriptor;

            if (junq_descriptor_verify(data, now_ms, &descriptor) ==
                JUNQ_OK) {
                int direct =
                    junq_node_id_equal(src, &descriptor.node_id) ? 1 : 0;

                if (junq_service_descriptor_allowed(service, &descriptor) &&
                    junq_service_reputation_permits(
                        service, &descriptor.node_id, now_ms,
                        direct || service->tofu_transitive,
                        descriptor.roles) &&
                    (direct || service->allow_transitive_descriptors)) {
                    junq_service_descriptor_store(service, &descriptor, data,
                                                  now_ms, direct);
                }
            }
            return;
        }
        if (len == JUNQ_SERVICE_PING_SIZE && data[0] == 'J' &&
            data[1] == 'P' && data[2] == 'P' && data[3] == '1') {
            uint8_t reply[JUNQ_SERVICE_PING_SIZE];

            memcpy(reply, data, sizeof(reply));
            reply[3] = '2';
            (void)junq_transport_send(service->transport, src,
                                      JUNQ_CHANNEL_CONTROL, reply,
                                      sizeof(reply));
            return;
        }
        if (len == JUNQ_SERVICE_PING_SIZE && data[0] == 'J' &&
            data[1] == 'P' && data[2] == 'P' && data[3] == '2') {
            junq_service_latency *entry = NULL;
            uint64_t request_id = junq_service_rd64(data + 4u);
            size_t i;

            for (i = 0u; i < JUNQ_SERVICE_MAX_LATENCIES; i++) {
                if (service->latencies[i].used &&
                    junq_node_id_equal(&service->latencies[i].node_id,
                                       src)) {
                    entry = &service->latencies[i];
                    break;
                }
            }
            if (entry != NULL && entry->pending &&
                entry->pending_id == request_id &&
                now_ms >= entry->sent_ms) {
                uint64_t delta = now_ms - entry->sent_ms;
                uint32_t sample = delta > UINT32_MAX ? UINT32_MAX
                                                     : (uint32_t)delta;

                entry->rtt_ms =
                    entry->samples == 0u
                        ? sample
                        : (uint32_t)(((uint64_t)entry->rtt_ms * 3u + sample) /
                                     4u);
                entry->samples++;
                entry->sample_ms = now_ms;
                entry->pending = 0;
            }
            return;
        }
        if (len == 4u && data[0] == 'J' && data[1] == 'M' &&
            data[2] == 'R' && data[3] == '1') {
            service->stats.map_requests++;
            (void)junq_service_publish_descriptor(service, src, now_ms);
            (void)junq_service_forward_descriptors(service, src, now_ms);
            service->stats.map_served++;
            return;
        }
        if (len == JUNQ_SERVICE_MAP_POW_SIZE && data[0] == 'J' &&
            data[1] == 'M' && data[2] == 'P' && data[3] == '2') {
            const junq_node_id *local_id;
            uint8_t subject[JUNQ_HASH_SIZE];
            uint8_t seed[JUNQ_BEACON_SEED_SIZE];
            uint8_t latest_seed[JUNQ_BEACON_SEED_SIZE];
            uint64_t epoch;
            uint64_t latest_epoch = 0u;
            uint8_t params_id = data[4];
            uint8_t difficulty = data[5];
            int fallback = 0;
            junq_status status;

            service->stats.map_requests++;
            if (junq_service_pow_blocked(service, src, now_ms)) {
                service->stats.pow_rate_limited++;
                service->stats.map_pow_rejected++;
                return;
            }
            local_id = junq_transport_local_id(service->transport);
            epoch = junq_service_rd64(data + 6u);
            if (service->beacon == NULL || local_id == NULL ||
                params_id != service->control_pow_params_id ||
                difficulty < service->control_pow_difficulty ||
                difficulty > JUNQ_POW_ANTISYBIL_MAX_BITS ||
                junq_service_map_subject(src, local_id, subject) != JUNQ_OK) {
                service->stats.map_pow_rejected++;
                junq_service_pow_note_fail(service, src, now_ms);
                return;
            }
            status = junq_beacon_latest_seed(service->beacon, &latest_epoch,
                                             latest_seed, &fallback);
            if (status != JUNQ_OK || fallback != 0 ||
                !junq_pow_epoch_allowed(latest_epoch, epoch)) {
                service->stats.map_pow_rejected++;
                junq_service_pow_note_fail(service, src, now_ms);
                return;
            }
            if (epoch == latest_epoch) {
                memcpy(seed, latest_seed, sizeof(seed));
                status = JUNQ_OK;
            } else {
                status = junq_beacon_seed_for_epoch(service->beacon, epoch,
                                                    seed, &fallback);
            }
            if (status != JUNQ_OK || fallback != 0 ||
                junq_pow_antisysbil_verify(
                    params_id, JUNQ_POW_SCOPE_CONTROL, seed, subject,
                    difficulty, data + 14u,
                    data + 14u + JUNQ_POW_ANTISYBIL_NONCE_SIZE) != JUNQ_OK) {
                service->stats.map_pow_rejected++;
                junq_service_pow_note_fail(service, src, now_ms);
                return;
            }
            junq_service_pow_note_ok(service, src);
            (void)junq_service_publish_descriptor(service, src, now_ms);
            (void)junq_service_forward_descriptors(service, src, now_ms);
            service->stats.map_served++;
            return;
        }
        if (len == JUNQ_CIRCUIT_ADMISSION_SIZE && data[0] == 'J' &&
            data[1] == 'C' && data[2] == 'A' && data[3] == '2') {
            (void)junq_service_verify_admission(service, src, data, len,
                                                now_ms);
            return;
        }
        if (len == JUNQ_CIRCUIT_READY_SIZE && data[0] == 'J' &&
            data[1] == 'C' && data[2] == 'A' && data[3] == '1') {
            uint8_t circuit_id[JUNQ_CIRCUIT_ID_SIZE];
            uint8_t status = 0u;

            if (junq_circuit_ready_decode(data, len, circuit_id,
                                          &status) == JUNQ_OK &&
                service->on_circuit_ready != NULL) {
                service->on_circuit_ready(service->ctx, src, circuit_id,
                                          status);
            }
            return;
        }
        if (len == JUNQ_SERVICE_ROUTE_CHECK_SIZE && data[0] == 'J' &&
            data[1] == 'R' && data[2] == 'C' && data[3] == '1') {
            junq_node_id target;
            junq_service_map_entry entries[64];
            size_t count;
            size_t i;
            int reachable = 0;
            const junq_node_id *local_id =
                junq_transport_local_id(service->transport);

            memcpy(target.bytes, data + 12u, JUNQ_NODE_ID_SIZE);
            if (local_id != NULL && junq_node_id_equal(&target, local_id)) {
                reachable = 1;
            } else if (!junq_node_id_is_zero(&target)) {
                /*
                 * For a 3-hop circuit the exit will only accept the
                 * previous hop's admission when it has a direct descriptor
                 * from us; requiring a direct descriptor from the target
                 * gives the same trust view on the relay side.
                 */
                count = junq_service_map_snapshot(service, now_ms, entries,
                                                  64u);
                if (count > 64u) {
                    count = 64u;
                }
                for (i = 0u; i < count; i++) {
                    if (!entries[i].local && entries[i].direct &&
                        junq_node_id_equal(&entries[i].node_id, &target)) {
                        reachable = 1;
                        break;
                    }
                }
            }
            {
                uint8_t reply[JUNQ_SERVICE_ROUTE_REPLY_SIZE];

                memcpy(reply, data, 12u);
                reply[0] = 'J';
                reply[1] = 'R';
                reply[2] = 'A';
                reply[3] = '1';
                memcpy(reply + 12u, target.bytes, JUNQ_NODE_ID_SIZE);
                reply[44] = (uint8_t)(reachable ? 1 : 0);
                (void)junq_transport_send(service->transport, src,
                                          JUNQ_CHANNEL_CONTROL, reply,
                                          sizeof(reply));
            }
            return;
        }
        if (service->on_control != NULL) {
            service->on_control(service->ctx, src, data, len, now_ms);
        }
        if (service->beacon != NULL) {
            (void)junq_beacon_mix_entropy(service->beacon, data, len, now_ms);
            (void)junq_beacon_on_message(service->beacon, src, data, len);
        }
        return;
    }
    if (channel == JUNQ_CHANNEL_CIRCUIT) {
        if (service->beacon != NULL) {
            (void)junq_beacon_mix_entropy_sampled(service->beacon, data, len,
                                                  now_ms);
        }
        (void)junq_service_on_circuit(service, src, data, len, now_ms);
        return;
    }
    if (channel != JUNQ_CHANNEL_CELL) {
        return;
    }
    (void)junq_service_on_cell(service, src, data, len, now_ms);
}

junq_service *junq_service_new(const junq_service_config *config)
{
    junq_service *service;

    if (config == NULL || config->identity == NULL ||
        !junq_identity_is_complete(config->identity) ||
        config->transport == NULL ||
        (junq_roles_validate_client(config->roles) != JUNQ_OK &&
         junq_roles_validate_service(config->roles) != JUNQ_OK) ||
        (config->require_pow != 0 && config->beacon == NULL) ||
        (config->require_pow != 0 &&
         junq_pow_params_get(config->pow_params_id) == NULL) ||
        (config->control_pow_params_id != 0u &&
         junq_pow_params_get(config->control_pow_params_id) == NULL) ||
        config->control_pow_difficulty > JUNQ_POW_ANTISYBIL_MAX_BITS ||
        (config->disable_forward_delay == 0 &&
         (config->forward_delay_min_ms != 0u ||
          config->forward_delay_max_ms != 0u) &&
         (config->forward_delay_max_ms == 0u ||
          config->forward_delay_min_ms >
              config->forward_delay_max_ms))) {
        return NULL;
    }
    service = (junq_service *)calloc(1u, sizeof(*service));
    if (service == NULL) {
        return NULL;
    }
    service->identity = *config->identity;
    service->transport = config->transport;
    service->roles = config->roles;
    service->beacon = config->beacon;
    service->pow_params_id = config->pow_params_id;
    service->require_pow = (config->require_pow != 0) ? 1 : 0;
    service->disable_instant = (config->disable_instant != 0) ? 1 : 0;
    service->control_pow_params_id =
        config->control_pow_params_id != 0u
            ? config->control_pow_params_id
            : JUNQ_POW_PARAMS_CONTROL;
    service->control_pow_difficulty =
        config->control_pow_difficulty != 0u
            ? config->control_pow_difficulty
            : JUNQ_SERVICE_DEFAULT_CONTROL_POW_DIFFICULTY;
    service->allowed_cell_sizes = config->allowed_cell_sizes;
    service->allowed_onion_kems = config->allowed_onion_kems;
    service->trusted_entry = config->trusted_entry;
    service->allow_transitive_descriptors =
        (config->allow_transitive_descriptors != 0) ? 1 : 0;
    service->tofu_transitive = (config->tofu_transitive != 0) ? 1 : 0;
    if (config->advertise_port != 0u) {
        size_t host_len;

        if (config->advertise_host == NULL) {
            junq_secure_zero(&service->identity, sizeof(service->identity));
            free(service);
            return NULL;
        }
        host_len = strlen(config->advertise_host);
        if (host_len == 0u || host_len >= JUNQ_DESCRIPTOR_HOST_MAX) {
            junq_secure_zero(&service->identity, sizeof(service->identity));
            free(service);
            return NULL;
        }
        memcpy(service->advertise_host, config->advertise_host, host_len);
        service->advertise_port = config->advertise_port;
    }
    if (config->disable_forward_delay != 0) {
        service->forward_delay_min_ms = 0u;
        service->forward_delay_max_ms = 0u;
        service->forward_delay_budget_ms = 0u;
    } else if (config->forward_delay_min_ms == 0u &&
               config->forward_delay_max_ms == 0u) {
        service->forward_delay_min_ms =
            JUNQ_SERVICE_FORWARD_DELAY_MIN_MS;
        service->forward_delay_max_ms =
            JUNQ_SERVICE_FORWARD_DELAY_MAX_MS;
    } else {
        service->forward_delay_min_ms = config->forward_delay_min_ms;
        service->forward_delay_max_ms = config->forward_delay_max_ms;
    }
    if (config->disable_forward_delay == 0) {
        service->forward_delay_budget_ms = config->forward_delay_budget_ms;
    }
    if (config->peer_policy_count > JUNQ_SERVICE_MAX_PEER_POLICIES ||
        (config->peer_policy_count != 0u && config->peer_policies == NULL)) {
        junq_secure_zero(&service->identity, sizeof(service->identity));
        free(service);
        return NULL;
    }
    if (config->peer_policy_count != 0u) {
        memcpy(service->peer_policies, config->peer_policies,
               config->peer_policy_count * sizeof(config->peer_policies[0]));
    }
    service->peer_policy_count = config->peer_policy_count;
    service->require_peer_policy =
        (config->require_peer_policy != 0) ? 1 : 0;
    service->tofu_trust = (config->tofu_trust != 0) ? 1 : 0;
    service->trust_min_score = config->trust_min_score;
    service->trust_initial_score =
        (config->trust_initial_score != 0u)
            ? config->trust_initial_score
            : JUNQ_SERVICE_TRUST_INITIAL_DEFAULT;
    service->trust_penalty = (config->trust_penalty != 0u)
                                 ? config->trust_penalty
                                 : JUNQ_SERVICE_TRUST_PENALTY_DEFAULT;
    service->trust_pin_ttl_ms =
        (config->trust_pin_ttl_ms != 0u)
            ? config->trust_pin_ttl_ms
            : JUNQ_SERVICE_TRUST_PIN_TTL_MS;
    if (service->trusted_entry.enabled &&
        (junq_node_id_is_zero(&service->trusted_entry.node_id) ||
         service->trusted_entry.sign_pk_len !=
             JUNQ_HYBRID_SIGN_PUBLIC_SIZE)) {
        junq_secure_zero(&service->identity, sizeof(service->identity));
        free(service);
        return NULL;
    }
    service->clock = config->clock;
    service->on_envelope = config->on_envelope;
    service->on_proxy_frame = config->on_proxy_frame;
    service->on_reverse_circuit = config->on_reverse_circuit;
    service->on_circuit_ready = config->on_circuit_ready;
    service->on_control = config->on_control;
    service->ctx = config->ctx;
    junq_replay_init(&service->cell_replay, JUNQ_REPLAY_DEFAULT_TTL_MS);

    if (junq_transport_set_recv(service->transport, junq_service_recv,
                                service) != JUNQ_OK) {
        junq_secure_zero(&service->identity, sizeof(service->identity));
        free(service);
        return NULL;
    }
    return service;
}

void junq_service_free(junq_service *service)
{
    if (service == NULL) {
        return;
    }
    if (service->transport != NULL) {
        (void)junq_transport_set_recv(service->transport, NULL, NULL);
    }
    junq_secure_zero(&service->identity, sizeof(service->identity));
    free(service);
}

const junq_service_stats *junq_service_stats_get(const junq_service *service)
{
    return (service != NULL) ? &service->stats : NULL;
}

junq_status junq_service_tick(junq_service *service, uint64_t now_ms)
{
    size_t i;

    if (service == NULL) {
        return JUNQ_ERR_INVALID;
    }
    for (i = 0u; i < JUNQ_SERVICE_DELAY_QUEUE; i++) {
        junq_service_delayed *slot = &service->delayed[i];
        junq_status status;

        if (!slot->used || slot->due_ms > now_ms) {
            continue;
        }
        status = junq_transport_send(service->transport, &slot->next_hop,
                                     slot->channel, slot->data, slot->len);
        if (status == JUNQ_ERR_AGAIN) {
            continue;
        }
        if (status != JUNQ_OK) {
            service->stats.delay_drops++;
        }
        slot->used = 0;
        slot->len = 0u;
    }
    return JUNQ_OK;
}
