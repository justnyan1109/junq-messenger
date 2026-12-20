#include "junq/client.h"

#include <stdlib.h>
#include <string.h>

#include "circuit/circuit_wire.h"
#include "junq/circuit.h"
#include "junq/envelope.h"
#include "junq/pow.h"
#include "junq/proxy.h"

#define JUNQ_CLIENT_DEFAULT_TTL_MS 60000u
#define JUNQ_CLIENT_DEFAULT_BATCH_MAX 8u
#define JUNQ_CLIENT_MAX_BATCH_MIN 64u
#define JUNQ_CLIENT_DEFAULT_REOPEN_BURST 4u
#define JUNQ_CLIENT_DEFAULT_REOPEN_REFILL_MS 60000u

static void junq_client_wr16(uint8_t *out, uint16_t value)
{
    out[0] = (uint8_t)(value >> 8);
    out[1] = (uint8_t)value;
}

static junq_status junq_client_build_return_envelope(
    junq_client *client, const junq_onion_route *route, size_t used_hops,
    const uint8_t *payload, size_t payload_len, uint64_t now_ms,
    junq_cell *out_cell);

typedef struct junq_client_queued {
    junq_node_id first_hop;
    junq_cell cell;
} junq_client_queued;

struct junq_client {
    junq_identity identity;
    junq_transport *transport;
    junq_beacon *beacon;
    junq_policy policy;
    uint8_t pow_params_id;
    uint64_t ttl_ms;
    uint64_t batch_interval_ms;
    uint32_t batch_min;
    uint32_t batch_max;
    int cover_enabled;
    junq_onion_route cover_route;
    uint64_t next_batch_ms;
    junq_client_queued queue[JUNQ_CLIENT_QUEUE];
    size_t queue_head;
    size_t queue_count;
    uint32_t reopen_burst;
    uint32_t reopen_tokens;
    uint64_t reopen_refill_ms;
    uint64_t reopen_last_ms;
    int instant;
    int has_pow_seed;
    uint64_t pow_seed_epoch;
    uint8_t pow_seed[JUNQ_BEACON_SEED_SIZE];
    junq_client_stats stats;
};

static junq_status junq_client_pow_seed(junq_client *client,
                                        uint64_t *out_epoch,
                                        uint8_t out_seed[JUNQ_BEACON_SEED_SIZE])
{
    int fallback = 0;
    junq_status status;

    if (client->has_pow_seed) {
        *out_epoch = client->pow_seed_epoch;
        memcpy(out_seed, client->pow_seed, JUNQ_BEACON_SEED_SIZE);
        return JUNQ_OK;
    }
    status = junq_beacon_latest_seed(client->beacon, out_epoch, out_seed,
                                     &fallback);
    (void)fallback;
    return status;
}

junq_client *junq_client_new(const junq_client_config *config)
{
    junq_client *client;

    if (config == NULL || config->identity == NULL ||
        !junq_identity_is_complete(config->identity) ||
        config->transport == NULL || config->beacon == NULL ||
        junq_pow_params_get(config->pow_params_id) == NULL) {
        return NULL;
    }
    client = (junq_client *)calloc(1u, sizeof(*client));
    if (client == NULL) {
        return NULL;
    }
    client->identity = *config->identity;
    client->transport = config->transport;
    client->beacon = config->beacon;
    client->policy = config->policy;
    if (client->policy.cell_size == 0u) {
        junq_policy_default(&client->policy);
    }
    if (junq_policy_validate(&client->policy) != JUNQ_OK) {
        junq_secure_zero(&client->identity, sizeof(client->identity));
        free(client);
        return NULL;
    }
    client->pow_params_id = config->pow_params_id;
    client->ttl_ms = (config->ttl_ms == 0u) ? JUNQ_CLIENT_DEFAULT_TTL_MS
                                            : config->ttl_ms;
    client->reopen_burst = (config->reopen_burst == 0u)
                               ? JUNQ_CLIENT_DEFAULT_REOPEN_BURST
                               : config->reopen_burst;
    client->reopen_refill_ms =
        (config->reopen_refill_ms == 0u)
            ? JUNQ_CLIENT_DEFAULT_REOPEN_REFILL_MS
            : config->reopen_refill_ms;
    client->reopen_tokens = client->reopen_burst;
    client->instant = (config->instant != 0) ? 1 : 0;
    client->has_pow_seed = (config->has_pow_seed != 0) ? 1 : 0;
    client->pow_seed_epoch = config->pow_seed_epoch;
    memcpy(client->pow_seed, config->pow_seed, sizeof(client->pow_seed));
    if (config->batch_interval_ms != 0u) {
        client->batch_interval_ms = config->batch_interval_ms;
        client->batch_max = (config->batch_max == 0u)
                                ? JUNQ_CLIENT_DEFAULT_BATCH_MAX
                                : config->batch_max;
        client->batch_min = (config->batch_min == 0u)
                                ? client->batch_max
                                : config->batch_min;
        if (client->batch_max > JUNQ_CLIENT_QUEUE ||
            client->batch_min > JUNQ_CLIENT_MAX_BATCH_MIN) {
            junq_secure_zero(&client->identity, sizeof(client->identity));
            free(client);
            return NULL;
        }
        client->cover_enabled = (config->cover_enabled != 0) ? 1 : 0;
        if (client->cover_enabled) {
            if (config->cover_route.hop_count == 0u ||
                config->cover_route.hop_count != client->policy.hop_count) {
                junq_secure_zero(&client->identity, sizeof(client->identity));
                free(client);
                return NULL;
            }
            client->cover_route = config->cover_route;
        }
        if (!client->cover_enabled && client->batch_min > client->batch_max) {
            client->batch_min = client->batch_max;
        }
        /*
         * Constant-rate cover: never emit more than batch_min cells per tick,
         * otherwise real traffic creates a visible burst above the cover
         * baseline.
         */
        if (client->cover_enabled && client->batch_max > client->batch_min) {
            junq_secure_zero(&client->identity, sizeof(client->identity));
            free(client);
            return NULL;
        }
    }
    return client;
}

void junq_client_free(junq_client *client)
{
    if (client != NULL) {
        junq_secure_zero(&client->identity, sizeof(client->identity));
        free(client);
    }
}

junq_status junq_client_send_onion(
    junq_client *client, const junq_onion_route *route,
    const junq_identity *recipient, const uint8_t *message,
    size_t message_len, uint64_t now_ms,
    uint8_t out_route_id[JUNQ_ROUTE_ID_SIZE])
{
    const junq_node_id *local_id;
    uint8_t seed[JUNQ_BEACON_SEED_SIZE];
    uint8_t envelope[JUNQ_ENVELOPE_MAX_SIZE];
    size_t envelope_len = 0u;
    junq_route_ticket ticket;
    junq_cell cell;
    uint64_t epoch = 0u;
    uint64_t expires;
    int fallback = 0;
    junq_status status;

    if (client == NULL || route == NULL || recipient == NULL ||
        !junq_identity_has_public(recipient) ||
        (message == NULL && message_len != 0u) ||
        message_len > junq_policy_max_message(&client->policy) ||
        route->hop_count == 0u || route->hop_count > JUNQ_ONION_MAX_HOPS ||
        route->hop_count != client->policy.hop_count) {
        return JUNQ_ERR_INVALID;
    }
    if (client->batch_interval_ms != 0u &&
        client->queue_count >= JUNQ_CLIENT_QUEUE) {
        return JUNQ_ERR_AGAIN;
    }
    local_id = junq_transport_local_id(client->transport);
    if (local_id == NULL) {
        return JUNQ_ERR_STATE;
    }
    status = junq_client_pow_seed(client, &epoch, seed);
    if (status != JUNQ_OK) {
        return status;
    }
    (void)fallback;

    memset(&ticket, 0, sizeof(ticket));
    status = junq_random(ticket.route_id, JUNQ_ROUTE_ID_SIZE);
    if (status != JUNQ_OK) {
        return status;
    }
    ticket.epoch = epoch;
    ticket.params_id = client->pow_params_id;
    status = junq_pow_route_ticket(ticket.params_id, seed, ticket.route_id,
                                   local_id->bytes, ticket.ticket);
    if (status != JUNQ_OK) {
        return status;
    }

    expires = (client->ttl_ms > UINT64_MAX - now_ms)
                  ? 0u
                  : now_ms + client->ttl_ms;
    status = junq_envelope_seal(&client->identity, recipient, &client->policy,
                                JUNQ_ENVELOPE_DATA, 0u, message, message_len,
                                now_ms, expires, NULL, envelope,
                                sizeof(envelope), &envelope_len);
    if (status != JUNQ_OK) {
        return status;
    }
    status = junq_onion_build_ex(
        route, &client->policy, envelope, envelope_len, &ticket,
        client->instant ? JUNQ_CELL_FLAG_INSTANT : 0u, &cell);
    if (status != JUNQ_OK) {
        return status;
    }
    if (client->batch_interval_ms != 0u) {
        junq_client_queued *slot =
            &client->queue[(client->queue_head + client->queue_count) %
                           JUNQ_CLIENT_QUEUE];

        slot->first_hop = route->hops[0].node_id;
        slot->cell = cell;
        client->queue_count++;
        client->stats.queued++;
        if (out_route_id != NULL) {
            memcpy(out_route_id, ticket.route_id, JUNQ_ROUTE_ID_SIZE);
        }
        return JUNQ_OK;
    }
    status = junq_transport_send(client->transport, &route->hops[0].node_id,
                                 JUNQ_CHANNEL_CELL, cell.bytes, cell.len);
    if (status == JUNQ_OK) {
        client->stats.sent++;
        if (out_route_id != NULL) {
            memcpy(out_route_id, ticket.route_id, JUNQ_ROUTE_ID_SIZE);
        }
    }
    return status;
}

junq_status junq_client_send_cover(junq_client *client,
                                   const junq_onion_route *route,
                                   uint64_t now_ms,
                                   uint8_t out_route_id[JUNQ_ROUTE_ID_SIZE])
{
    uint8_t envelope[JUNQ_ENVELOPE_MAX_SIZE];
    size_t envelope_len;
    junq_cell cell;
    junq_status status;

    (void)now_ms;
    if (client == NULL || route == NULL || route->hop_count == 0u ||
        route->hop_count > JUNQ_ONION_MAX_HOPS ||
        route->hop_count != client->policy.hop_count) {
        return JUNQ_ERR_INVALID;
    }
    envelope_len = junq_policy_envelope_size(&client->policy);
    if (envelope_len == 0u || envelope_len > sizeof(envelope) ||
        envelope_len > junq_policy_max_envelope(&client->policy)) {
        return JUNQ_ERR_LIMIT;
    }
    status = junq_random(envelope, envelope_len);
    if (status != JUNQ_OK) {
        return status;
    }
    envelope[0] = JUNQ_ENVELOPE_VERSION;
    envelope[1] = (uint8_t)client->policy.e2e_kem;
    envelope[2] = (uint8_t)client->policy.e2e_sig;
    envelope[3] = (uint8_t)JUNQ_ENVELOPE_COVER;
    status = junq_onion_build_ex(
        route, &client->policy, envelope, envelope_len, NULL,
        client->instant ? JUNQ_CELL_FLAG_INSTANT : 0u, &cell);
    if (status != JUNQ_OK) {
        return status;
    }
    if (out_route_id != NULL) {
        status = junq_random(out_route_id, JUNQ_ROUTE_ID_SIZE);
        if (status != JUNQ_OK) {
            return status;
        }
    }
    status = junq_transport_send(client->transport, &route->hops[0].node_id,
                                 JUNQ_CHANNEL_CELL, cell.bytes, cell.len);
    if (status == JUNQ_OK) {
        client->stats.cover_sent++;
    }
    return status;
}

junq_status junq_client_tick(junq_client *client, uint64_t now_ms)
{
    uint32_t sent = 0u;
    junq_status last = JUNQ_OK;

    if (client == NULL) {
        return JUNQ_ERR_INVALID;
    }
    if (client->batch_interval_ms == 0u) {
        return JUNQ_OK;
    }
    if (client->next_batch_ms == 0u) {
        client->next_batch_ms = now_ms + client->batch_interval_ms;
        return JUNQ_OK;
    }
    if (now_ms < client->next_batch_ms) {
        return JUNQ_OK;
    }

    while (client->queue_count != 0u && sent < client->batch_max) {
        junq_client_queued *item = &client->queue[client->queue_head];
        junq_status status = junq_transport_send(
            client->transport, &item->first_hop, JUNQ_CHANNEL_CELL,
            item->cell.bytes, item->cell.len);

        if (status == JUNQ_OK) {
            client->stats.sent++;
        } else {
            client->stats.dropped++;
            last = status;
        }
        client->queue_head =
            (client->queue_head + 1u) % JUNQ_CLIENT_QUEUE;
        client->queue_count--;
        sent++;
    }
    if (client->cover_enabled) {
        while (sent < client->batch_min) {
            uint8_t cover_route_id[JUNQ_ROUTE_ID_SIZE];
            junq_status status = junq_client_send_cover(
                client, &client->cover_route, now_ms, cover_route_id);

            if (status != JUNQ_OK) {
                client->stats.dropped++;
                last = status;
            }
            sent++;
        }
    }
    client->next_batch_ms = now_ms + client->batch_interval_ms;
    return last;
}

const junq_client_stats *junq_client_stats_get(const junq_client *client)
{
    return (client != NULL) ? &client->stats : NULL;
}

static junq_status junq_client_circuit_send_data(
    junq_client *client, junq_circuit *circuit, uint16_t flags,
    const uint8_t *envelope, size_t envelope_len)
{
    uint8_t plaintext[JUNQ_CELL_MAX_CIPHER];
    uint8_t buf1[JUNQ_CELL_MAX_CIPHER];
    uint8_t buf2[JUNQ_CELL_MAX_CIPHER];
    uint8_t aad[JUNQ_CIRCUIT_DATA_COMMON];
    size_t aad_len = 0u;
    uint8_t nonce[JUNQ_NONCE_SIZE];
    const uint8_t *inner = envelope;
    size_t inner_len = envelope_len;
    uint8_t *work = buf1;
    junq_circuit_cell out_cell;
    size_t n = circuit->policy.hop_count;
    size_t idx;
    junq_status status = JUNQ_OK;

    if (n == 0u || n > JUNQ_CIRCUIT_MAX_HOPS) {
        return JUNQ_ERR_INVALID;
    }
    for (idx = n; idx-- > 0u;) {
        junq_circuit_data_header header;
        size_t ttl = n - idx;
        size_t plaintext_len = JUNQ_CIRCUIT_DATA_LAYER_COMMON + inner_len;
        size_t cipher_len = plaintext_len + JUNQ_TAG_SIZE;

        if (plaintext_len > sizeof(plaintext) ||
            JUNQ_CIRCUIT_DATA_COMMON + cipher_len > circuit->policy.cell_size) {
            status = JUNQ_ERR_LIMIT;
            goto cleanup;
        }
        memset(plaintext, 0, plaintext_len);
        if (idx + 1u < n) {
            memcpy(plaintext, circuit->route.hops[idx + 1u].node_id.bytes,
                   JUNQ_NODE_ID_SIZE);
            plaintext[32] = (uint8_t)(ttl - 1u);
        }
        junq_client_wr16(plaintext + 33u, (uint16_t)inner_len);
        if (inner_len != 0u) {
            memcpy(plaintext + JUNQ_CIRCUIT_DATA_LAYER_COMMON, inner,
                   inner_len);
        }

        memset(&header, 0, sizeof(header));
        header.flags = flags;
        memcpy(header.circuit_id, circuit->circuit_id,
               JUNQ_CIRCUIT_ID_SIZE);
        header.seq = circuit->next_seq + idx;
        header.ttl = (uint8_t)ttl;
        header.cell_size = circuit->policy.cell_size;
        status = junq_circuit_data_header_encode(
            &header, (uint16_t)cipher_len, aad, &aad_len);
        if (status != JUNQ_OK) {
            goto cleanup;
        }
        status = junq_circuit_data_nonce(circuit->circuit_id, header.seq,
                                         nonce);
        if (status != JUNQ_OK) {
            goto cleanup;
        }
        status = junq_aead_seal(circuit->data_key[idx], nonce, aad, aad_len,
                                plaintext, plaintext_len, work, &cipher_len);
        if (status != JUNQ_OK) {
            goto cleanup;
        }
        if (idx == 0u) {
            status = junq_circuit_data_create(
                &out_cell, circuit->policy.cell_size, &header, work,
                cipher_len);
            if (status != JUNQ_OK) {
                goto cleanup;
            }
        } else {
            inner = work;
            inner_len = cipher_len;
            work = (work == buf1) ? buf2 : buf1;
        }
    }
    status = junq_transport_send(client->transport,
                                 &circuit->route.hops[0].node_id,
                                 JUNQ_CHANNEL_CIRCUIT, out_cell.bytes,
                                 out_cell.len);
    if (status == JUNQ_OK) {
        circuit->next_seq += n;
    }

cleanup:
    junq_secure_zero(plaintext, sizeof(plaintext));
    junq_secure_zero(buf1, sizeof(buf1));
    junq_secure_zero(buf2, sizeof(buf2));
    junq_secure_zero(nonce, sizeof(nonce));
    return status;
}

static junq_status junq_client_send_rekey_cell(
    junq_client *client, junq_circuit *circuit, size_t hop_idx)
{
    const junq_circuit_rekey_state *state = &circuit->rekey;
    junq_kem_alg alg = circuit->policy.onion_kem;
    size_t ct_len = junq_kem_ciphertext_size(alg);
    uint8_t rekey[JUNQ_CIRCUIT_REKEY_MAX_SIZE + 2u + JUNQ_CELL_MAX_SIZE];
    uint8_t extra[2u + JUNQ_CELL_MAX_SIZE];
    uint8_t ack_payload[JUNQ_CIRCUIT_REKEY_ACK_PAYLOAD_SIZE];
    uint8_t plaintext[JUNQ_CELL_MAX_CIPHER];
    uint8_t buf1[JUNQ_CELL_MAX_CIPHER];
    uint8_t buf2[JUNQ_CELL_MAX_CIPHER];
    uint8_t aad[JUNQ_CIRCUIT_DATA_COMMON];
    size_t aad_len = 0u;
    uint8_t nonce[JUNQ_NONCE_SIZE];
    const uint8_t *inner = NULL;
    size_t inner_len = 0u;
    uint8_t *work = buf1;
    junq_cell return_cell;
    junq_circuit_cell out_cell;
    size_t extra_len = 0u;
    size_t rekey_len = 0u;
    size_t offset;
    size_t idx;
    junq_status status;

    if (client == NULL || circuit == NULL ||
        hop_idx >= state->hops || state->hops == 0u ||
        state->hops != circuit->policy.hop_count || ct_len == 0u) {
        return JUNQ_ERR_INVALID;
    }
    status = junq_circuit_rekey_ack_encode(
        circuit->circuit_id, state->generation, (uint8_t)hop_idx,
        ack_payload);
    if (status != JUNQ_OK) {
        return status;
    }
    memset(&return_cell, 0, sizeof(return_cell));
    status = junq_client_build_return_envelope(
        client, &circuit->route, hop_idx + 1u, ack_payload,
        sizeof(ack_payload), state->started_ms, &return_cell);
    if (status != JUNQ_OK) {
        return status;
    }
    junq_client_wr16(extra, (uint16_t)return_cell.len);
    memcpy(extra + 2u, return_cell.bytes, return_cell.len);
    extra_len = 2u + return_cell.len;
    status = junq_circuit_rekey_encode(
        alg, JUNQ_CIRCUIT_REKEY_FLAG_ACK,
        state->cell_id[hop_idx], state->kem_ct[hop_idx], ct_len,
        extra, extra_len, rekey, sizeof(rekey), &rekey_len);
    if (status != JUNQ_OK) {
        return status;
    }

    offset = hop_idx * (hop_idx + 1u) / 2u;
    inner = rekey;
    inner_len = rekey_len;
    for (idx = hop_idx + 1u; idx-- > 0u;) {
        junq_circuit_data_header header;
        size_t ttl = hop_idx + 1u - idx;
        size_t plaintext_len = JUNQ_CIRCUIT_DATA_LAYER_COMMON + inner_len;
        size_t cipher_len = plaintext_len + JUNQ_TAG_SIZE;

        if (plaintext_len > sizeof(plaintext) ||
            JUNQ_CIRCUIT_DATA_COMMON + cipher_len >
                circuit->policy.cell_size) {
            status = JUNQ_ERR_LIMIT;
            goto cleanup;
        }
        memset(plaintext, 0, plaintext_len);
        if (idx < hop_idx) {
            memcpy(plaintext,
                   circuit->route.hops[idx + 1u].node_id.bytes,
                   JUNQ_NODE_ID_SIZE);
            plaintext[32] = (uint8_t)(ttl - 1u);
        }
        junq_client_wr16(plaintext + 33u, (uint16_t)inner_len);
        memcpy(plaintext + JUNQ_CIRCUIT_DATA_LAYER_COMMON, inner, inner_len);

        memset(&header, 0, sizeof(header));
        header.flags = JUNQ_CIRCUIT_DATA_FLAG_REKEY;
        memcpy(header.circuit_id, circuit->circuit_id,
               JUNQ_CIRCUIT_ID_SIZE);
        header.seq = state->seq_base + offset + idx;
        header.ttl = (uint8_t)ttl;
        header.cell_size = circuit->policy.cell_size;
        status = junq_circuit_data_header_encode(
            &header, (uint16_t)cipher_len, aad, &aad_len);
        if (status != JUNQ_OK) {
            goto cleanup;
        }
        status = junq_circuit_data_nonce(circuit->circuit_id, header.seq,
                                         nonce);
        if (status != JUNQ_OK) {
            goto cleanup;
        }
        status = junq_aead_seal(circuit->data_key[idx], nonce, aad, aad_len,
                                plaintext, plaintext_len, work, &cipher_len);
        if (status != JUNQ_OK) {
            goto cleanup;
        }
        if (idx == 0u) {
            status = junq_circuit_data_create(
                &out_cell, circuit->policy.cell_size, &header, work,
                cipher_len);
            if (status != JUNQ_OK) {
                goto cleanup;
            }
        } else {
            inner = work;
            inner_len = cipher_len;
            work = (work == buf1) ? buf2 : buf1;
        }
    }
    status = junq_transport_send(client->transport,
                                 &circuit->route.hops[0].node_id,
                                 JUNQ_CHANNEL_CIRCUIT, out_cell.bytes,
                                 out_cell.len);

cleanup:
    junq_secure_zero(rekey, sizeof(rekey));
    junq_secure_zero(extra, sizeof(extra));
    junq_secure_zero(ack_payload, sizeof(ack_payload));
    junq_secure_zero(plaintext, sizeof(plaintext));
    junq_secure_zero(buf1, sizeof(buf1));
    junq_secure_zero(buf2, sizeof(buf2));
    junq_secure_zero(nonce, sizeof(nonce));
    return status;
}

junq_status junq_circuit_rekey(junq_client *client, junq_circuit *circuit,
                               uint64_t now_ms)
{
    junq_kem_alg alg;
    size_t ct_len;
    uint8_t shared[JUNQ_KEY_SIZE];
    size_t n;
    size_t idx;
    junq_status status = JUNQ_OK;

    if (client == NULL || circuit == NULL || !circuit->active ||
        !circuit->ready || now_ms > circuit->expires_ms) {
        return JUNQ_ERR_INVALID;
    }
    if (circuit->rekey.pending) {
        return JUNQ_ERR_STATE;
    }
    n = circuit->policy.hop_count;
    if (n == 0u || n > JUNQ_CIRCUIT_MAX_HOPS ||
        n != circuit->route.hop_count) {
        return JUNQ_ERR_INVALID;
    }
    alg = circuit->policy.onion_kem;
    ct_len = junq_kem_ciphertext_size(alg);
    if (ct_len == 0u) {
        return JUNQ_ERR_UNSUPPORTED;
    }
    memset(&circuit->rekey, 0, sizeof(circuit->rekey));
    circuit->rekey.hops = (uint8_t)n;
    circuit->rekey.generation = circuit->key_generation + 1u;
    circuit->rekey.seq_base = circuit->next_seq;
    circuit->rekey.started_ms = now_ms;
    circuit->rekey.deadline_ms = now_ms + JUNQ_CIRCUIT_REKEY_RETRY_MS;

    memset(shared, 0, sizeof(shared));
    for (idx = 0u; idx < n; idx++) {
        if (circuit->route.hops[idx].kem_pk_len !=
            junq_kem_public_size(alg)) {
            status = JUNQ_ERR_INVALID;
            goto fail;
        }
        status = junq_random(circuit->rekey.cell_id[idx],
                             JUNQ_CELL_ID_SIZE);
        if (status != JUNQ_OK) {
            goto fail;
        }
        status = junq_kem_encaps_alg(alg,
                                     circuit->route.hops[idx].kem_pk,
                                     circuit->rekey.kem_ct[idx], shared);
        if (status != JUNQ_OK) {
            goto fail;
        }
        status = junq_circuit_derive_data_key(
            circuit->rekey.cell_id[idx], circuit->rekey.kem_ct[idx], ct_len,
            shared, circuit->rekey.key[idx]);
        if (status != JUNQ_OK) {
            goto fail;
        }
    }
    circuit->rekey.pending = 1;
    circuit->next_seq += (uint64_t)n * (uint64_t)(n + 1u) / 2u;
    for (idx = 0u; idx < n; idx++) {
        status = junq_client_send_rekey_cell(client, circuit, idx);
        if (status != JUNQ_OK) {
            goto fail;
        }
    }
    junq_secure_zero(shared, sizeof(shared));
    return JUNQ_OK;

fail:
    junq_secure_zero(shared, sizeof(shared));
    junq_secure_zero(&circuit->rekey, sizeof(circuit->rekey));
    return status;
}

static uint64_t junq_client_reopen_backoff(uint32_t attempts)
{
    uint64_t backoff = JUNQ_CIRCUIT_REOPEN_BACKOFF_MS;

    while (attempts > 1u && backoff < JUNQ_CIRCUIT_REOPEN_BACKOFF_MAX_MS) {
        backoff = (backoff > JUNQ_CIRCUIT_REOPEN_BACKOFF_MAX_MS / 2u)
                      ? JUNQ_CIRCUIT_REOPEN_BACKOFF_MAX_MS
                      : backoff * 2u;
        attempts--;
    }
    return backoff;
}

static int junq_client_reopen_consume(junq_client *client, uint64_t now_ms)
{
    if (client->reopen_tokens < client->reopen_burst) {
        if (client->reopen_last_ms == 0u) {
            client->reopen_last_ms = now_ms;
        } else if (now_ms > client->reopen_last_ms) {
            uint64_t elapsed = now_ms - client->reopen_last_ms;
            uint64_t add = elapsed / client->reopen_refill_ms;

            if (add > 0u) {
                uint64_t total =
                    (uint64_t)client->reopen_tokens + add;

                client->reopen_tokens =
                    (total > client->reopen_burst)
                        ? client->reopen_burst
                        : (uint32_t)total;
                client->reopen_last_ms +=
                    add * client->reopen_refill_ms;
            }
        }
    } else {
        client->reopen_last_ms = now_ms;
    }
    if (client->reopen_tokens == 0u) {
        client->stats.reopen_rate_limited++;
        return 0;
    }
    client->reopen_tokens--;
    return 1;
}

static junq_status junq_client_circuit_reopen(junq_client *client,
                                              junq_circuit *circuit,
                                              uint64_t now_ms)
{
    junq_circuit backup;
    junq_onion_route route;
    int auto_reopen;
    junq_status status;

    if (now_ms < circuit->next_reopen_ms) {
        return JUNQ_OK;
    }
    if (!junq_client_reopen_consume(client, now_ms)) {
        circuit->next_reopen_ms =
            (client->reopen_refill_ms > UINT64_MAX - now_ms)
                ? UINT64_MAX
                : now_ms + client->reopen_refill_ms;
        return JUNQ_ERR_AGAIN;
    }
    backup = *circuit;
    route = circuit->route;
    auto_reopen = circuit->auto_reopen;
    status = junq_circuit_open(client, &route, now_ms, circuit);
    if (status != JUNQ_OK) {
        uint32_t attempts = backup.reopen_attempts + 1u;
        uint64_t backoff = junq_client_reopen_backoff(attempts);

        *circuit = backup;
        circuit->reopen_attempts = attempts;
        circuit->next_reopen_ms =
            (backoff > UINT64_MAX - now_ms) ? UINT64_MAX
                                            : now_ms + backoff;
        junq_secure_zero(&backup, sizeof(backup));
        client->stats.reopen_failures++;
        return status;
    }
    junq_secure_zero(&backup, sizeof(backup));
    circuit->auto_reopen = auto_reopen;
    circuit->reopen_attempts = 0u;
    circuit->next_reopen_ms = 0u;
    client->stats.reopens++;
    return JUNQ_OK;
}

junq_status junq_circuit_tick(junq_client *client, junq_circuit *circuit,
                              uint64_t now_ms)
{
    size_t idx;
    junq_status status;

    if (client == NULL || circuit == NULL) {
        return JUNQ_ERR_INVALID;
    }
    if (!circuit->active) {
        return circuit->auto_reopen
                   ? junq_client_circuit_reopen(client, circuit, now_ms)
                   : JUNQ_ERR_INVALID;
    }
    if (!circuit->ready) {
        if (!circuit->auto_reopen) {
            return JUNQ_ERR_INVALID;
        }
        if (circuit->ready_deadline_ms != 0u &&
            now_ms < circuit->ready_deadline_ms) {
            return JUNQ_OK;
        }
        if (circuit->ready_deadline_ms != 0u) {
            uint32_t attempts = circuit->reopen_attempts + 1u;
            uint64_t backoff = junq_client_reopen_backoff(attempts);

            circuit->ready_deadline_ms = 0u;
            circuit->reopen_attempts = attempts;
            circuit->next_reopen_ms =
                (backoff > UINT64_MAX - now_ms) ? UINT64_MAX
                                                : now_ms + backoff;
            client->stats.ready_timeouts++;
            return JUNQ_ERR_TIMEOUT;
        }
        if (circuit->reopen_attempts == 0u) {
            return JUNQ_ERR_INVALID;
        }
        if (now_ms < circuit->next_reopen_ms) {
            return JUNQ_OK;
        }
        return junq_client_circuit_reopen(client, circuit, now_ms);
    }
    circuit->ready_deadline_ms = 0u;
    if (now_ms > circuit->expires_ms) {
        return circuit->auto_reopen
                   ? junq_client_circuit_reopen(client, circuit, now_ms)
                   : JUNQ_ERR_INVALID;
    }
    if (circuit->rekey.pending) {
        if (now_ms < circuit->rekey.deadline_ms) {
            return JUNQ_OK;
        }
        if (circuit->rekey.retries >= JUNQ_CIRCUIT_REKEY_MAX_RETRIES) {
            junq_secure_zero(&circuit->rekey, sizeof(circuit->rekey));
            if (circuit->auto_reopen) {
                return junq_client_circuit_reopen(client, circuit, now_ms);
            }
            circuit->next_rekey_ms =
                now_ms + JUNQ_CIRCUIT_REKEY_INTERVAL_MS;
            return JUNQ_ERR_TIMEOUT;
        }
        circuit->rekey.retries++;
        circuit->rekey.deadline_ms = now_ms + JUNQ_CIRCUIT_REKEY_RETRY_MS;
        for (idx = 0u; idx < circuit->rekey.hops; idx++) {
            status = junq_client_send_rekey_cell(client, circuit, idx);
            if (status != JUNQ_OK) {
                return status;
            }
        }
        return JUNQ_OK;
    }
    if (now_ms >= circuit->next_rekey_ms) {
        status = junq_circuit_rekey(client, circuit, now_ms);
        if (status != JUNQ_OK) {
            if (circuit->auto_reopen) {
                return junq_client_circuit_reopen(client, circuit, now_ms);
            }
            circuit->next_rekey_ms =
                now_ms + JUNQ_CIRCUIT_REKEY_INTERVAL_MS;
        }
        return status;
    }
    return JUNQ_OK;
}

void junq_circuit_set_auto_reopen(junq_circuit *circuit, int enabled)
{
    if (circuit != NULL) {
        circuit->auto_reopen = (enabled != 0) ? 1 : 0;
    }
}

junq_status junq_circuit_on_rekey_ack(junq_circuit *circuit,
                                      const uint8_t *payload,
                                      size_t payload_len, uint64_t now_ms)
{
    uint8_t circuit_id[JUNQ_CIRCUIT_ID_SIZE];
    uint64_t generation = 0u;
    uint8_t hop = 0u;
    uint32_t mask;
    size_t n;

    if (circuit == NULL || payload == NULL || !circuit->rekey.pending ||
        junq_circuit_rekey_ack_decode(payload, payload_len, circuit_id,
                                      &generation, &hop) != JUNQ_OK ||
        memcmp(circuit_id, circuit->circuit_id, JUNQ_CIRCUIT_ID_SIZE) != 0u ||
        generation != circuit->rekey.generation ||
        hop >= circuit->rekey.hops) {
        return JUNQ_ERR_INVALID;
    }
    circuit->rekey.acked |= 1u << hop;
    mask = (1u << circuit->rekey.hops) - 1u;
    if (circuit->rekey.acked != mask) {
        return JUNQ_OK;
    }
    n = circuit->rekey.hops;
    if (n == 0u || n > JUNQ_CIRCUIT_MAX_HOPS) {
        return JUNQ_ERR_INVALID;
    }
    memcpy(circuit->data_key, circuit->rekey.key, n * JUNQ_KEY_SIZE);
    circuit->key_generation = (uint32_t)generation;
    junq_secure_zero(&circuit->rekey, sizeof(circuit->rekey));
    circuit->next_rekey_ms = now_ms + JUNQ_CIRCUIT_REKEY_INTERVAL_MS;
    return JUNQ_OK;
}

static junq_status junq_client_build_return_envelope(
    junq_client *client, const junq_onion_route *route, size_t used_hops,
    const uint8_t *payload, size_t payload_len, uint64_t now_ms,
    junq_cell *out_cell)
{
    junq_policy return_policy;
    junq_onion_route return_route;
    junq_identity *identity = &client->identity;
    uint8_t envelope[JUNQ_ENVELOPE_MAX_SIZE];
    size_t envelope_len = 0u;
    const junq_node_id *local_id;
    size_t n = used_hops;
    size_t i;
    junq_status status;

    if (client == NULL || route == NULL || payload == NULL ||
        out_cell == NULL || n == 0u || n > route->hop_count ||
        n > JUNQ_CIRCUIT_MAX_HOPS) {
        return JUNQ_ERR_INVALID;
    }
    local_id = junq_transport_local_id(client->transport);
    if (local_id == NULL) {
        return JUNQ_ERR_STATE;
    }
    memset(&return_policy, 0, sizeof(return_policy));
    return_policy.onion_kem = JUNQ_KEM_X25519;
    return_policy.e2e_kem = JUNQ_KEM_X25519;
    return_policy.e2e_sig = JUNQ_SIG_ED25519;
    return_policy.cell_size = 4096u;
    return_policy.plaintext_size = 512u;
    return_policy.hop_count = (uint8_t)n;

    memset(&return_route, 0, sizeof(return_route));
    return_route.hop_count = n;
    for (i = 0u; i + 1u < n; i++) {
        size_t src_idx = n - 2u - i;

        return_route.hops[i].node_id = route->hops[src_idx].node_id;
        memcpy(return_route.hops[i].kem_pk, route->hops[src_idx].kem_pk,
               JUNQ_KEY_SIZE);
        return_route.hops[i].kem_pk_len = JUNQ_KEY_SIZE;
    }
    return_route.hops[n - 1u].node_id = *local_id;
    memcpy(return_route.hops[n - 1u].kem_pk, identity->kem_pk,
           JUNQ_KEY_SIZE);
    return_route.hops[n - 1u].kem_pk_len = JUNQ_KEY_SIZE;

    status = junq_envelope_seal(
        identity, identity, &return_policy, JUNQ_ENVELOPE_CONTROL, 0u,
        payload, payload_len, now_ms, 0u, NULL, envelope, sizeof(envelope),
        &envelope_len);
    if (status != JUNQ_OK) {
        return status;
    }
    return junq_onion_build_ex(
        &return_route, &return_policy, envelope, envelope_len, NULL,
        client->instant ? JUNQ_CELL_FLAG_INSTANT : 0u, out_cell);
}

static junq_status junq_client_build_return_ack(
    junq_client *client, const junq_onion_route *route,
    const uint8_t circuit_id[JUNQ_CIRCUIT_ID_SIZE], uint64_t now_ms,
    junq_cell *out_cell)
{
    return junq_client_build_return_envelope(
        client, route, route->hop_count, circuit_id, JUNQ_CIRCUIT_ID_SIZE,
        now_ms, out_cell);
}

static junq_status junq_circuit_open_internal(
    junq_client *client, const junq_onion_route *route, uint64_t now_ms,
    const uint8_t circuit_id_in[JUNQ_CIRCUIT_ID_SIZE],
    junq_circuit *out_circuit)
{
    uint8_t kem_ct[JUNQ_CIRCUIT_MAX_HOPS][JUNQ_HYBRID_KEM_CIPHERTEXT_SIZE];
    uint8_t shared[JUNQ_CIRCUIT_MAX_HOPS][JUNQ_KEY_SIZE];
    uint8_t cell_id[JUNQ_CIRCUIT_MAX_HOPS][JUNQ_CELL_ID_SIZE];
    uint8_t setup_key[JUNQ_CIRCUIT_MAX_HOPS][JUNQ_KEY_SIZE];
    uint8_t setup_nonce[JUNQ_CIRCUIT_MAX_HOPS][JUNQ_NONCE_SIZE];
    uint8_t plaintext[JUNQ_CELL_MAX_CIPHER];
    uint8_t cipher_buf[JUNQ_CELL_MAX_CIPHER];
    uint8_t aad[JUNQ_CIRCUIT_SETUP_MAX_HEADER];
    size_t aad_len = 0u;
    junq_circuit_cell cell_a;
    junq_circuit_cell cell_b;
    junq_circuit_cell *inner_cell = NULL;
    junq_circuit_cell *work = &cell_a;
    junq_cell return_cell;
    junq_route_ticket ticket;
    const junq_node_id *local_id;
    uint8_t seed[JUNQ_BEACON_SEED_SIZE];
    uint64_t epoch = 0u;
    size_t ct_len;
    size_t n;
    size_t idx;
    int fallback = 0;
    junq_status status;

    if (client == NULL || route == NULL || out_circuit == NULL ||
        route->hop_count == 0u || route->hop_count > JUNQ_CIRCUIT_MAX_HOPS ||
        route->hop_count != client->policy.hop_count) {
        return JUNQ_ERR_INVALID;
    }
    status = junq_policy_validate(&client->policy);
    if (status != JUNQ_OK) {
        return status;
    }
    ct_len = junq_kem_ciphertext_size(client->policy.onion_kem);
    if (ct_len == 0u) {
        return JUNQ_ERR_UNSUPPORTED;
    }
    for (idx = 0u; idx < route->hop_count; idx++) {
        if (junq_node_id_is_zero(&route->hops[idx].node_id) ||
            route->hops[idx].kem_pk_len !=
                junq_kem_public_size(client->policy.onion_kem)) {
            return JUNQ_ERR_INVALID;
        }
    }
    local_id = junq_transport_local_id(client->transport);
    if (local_id == NULL) {
        return JUNQ_ERR_STATE;
    }
    status = junq_client_pow_seed(client, &epoch, seed);
    if (status != JUNQ_OK) {
        return status;
    }
    (void)fallback;

    if (circuit_id_in != NULL) {
        static const uint8_t zero_id[JUNQ_CIRCUIT_ID_SIZE] = {0u};

        if (memcmp(circuit_id_in, zero_id, JUNQ_CIRCUIT_ID_SIZE) == 0) {
            return JUNQ_ERR_INVALID;
        }
    }
    memset(out_circuit, 0, sizeof(*out_circuit));
    if (circuit_id_in != NULL) {
        memcpy(out_circuit->circuit_id, circuit_id_in,
               JUNQ_CIRCUIT_ID_SIZE);
    } else {
        status = junq_random(out_circuit->circuit_id,
                             JUNQ_CIRCUIT_ID_SIZE);
        if (status != JUNQ_OK) {
            return status;
        }
    }
    out_circuit->route = *route;
    out_circuit->policy = client->policy;
    out_circuit->expires_ms = now_ms + JUNQ_CIRCUIT_DEFAULT_TTL_MS;
    out_circuit->next_seq = 0u;
    out_circuit->next_rekey_ms =
        now_ms + JUNQ_CIRCUIT_REKEY_INTERVAL_MS;
    out_circuit->ready_deadline_ms =
        now_ms + JUNQ_CIRCUIT_READY_TIMEOUT_MS;

    memset(&ticket, 0, sizeof(ticket));
    memcpy(ticket.route_id, out_circuit->circuit_id, JUNQ_CIRCUIT_ID_SIZE);
    ticket.epoch = epoch;
    ticket.params_id = client->pow_params_id;
    status = junq_pow_route_ticket(ticket.params_id, seed, ticket.route_id,
                                   local_id->bytes, ticket.ticket);
    if (status != JUNQ_OK) {
        return status;
    }
    memset(&return_cell, 0, sizeof(return_cell));
    status = junq_client_build_return_ack(client, route,
                                          out_circuit->circuit_id, now_ms,
                                          &return_cell);
    if (status != JUNQ_OK) {
        return status;
    }

    n = route->hop_count;
    for (idx = 0u; idx < n; idx++) {
        status = junq_kem_encaps_alg(client->policy.onion_kem,
                                     route->hops[idx].kem_pk, kem_ct[idx],
                                     shared[idx]);
        if (status != JUNQ_OK) {
            goto cleanup;
        }
        status = junq_random(cell_id[idx], JUNQ_CELL_ID_SIZE);
        if (status != JUNQ_OK) {
            goto cleanup;
        }
        status = junq_circuit_derive_setup(cell_id[idx], kem_ct[idx], ct_len,
                                           shared[idx], setup_key[idx],
                                           setup_nonce[idx]);
        if (status != JUNQ_OK) {
            goto cleanup;
        }
        status = junq_circuit_derive_data_key(cell_id[idx], kem_ct[idx],
                                              ct_len, shared[idx],
                                              out_circuit->data_key[idx]);
        if (status != JUNQ_OK) {
            goto cleanup;
        }
        status = junq_circuit_derive_reverse_key(
            cell_id[idx], kem_ct[idx], ct_len, shared[idx],
            out_circuit->reverse_key[idx]);
        if (status != JUNQ_OK) {
            goto cleanup;
        }
    }

    for (idx = n; idx-- > 0u;) {
        junq_circuit_setup_header header;
        size_t ttl = n - idx;
        int with_ticket = (idx == 0u);
        int with_return = (idx + 1u == n && return_cell.len != 0u);
        size_t base = 82u + ct_len;
        size_t ticket_off = base + 2u;
        size_t inner_off = ticket_off +
                           (with_ticket ? JUNQ_CIRCUIT_TICKET_SIZE : 0u);
        size_t inner_len = (inner_cell != NULL) ? inner_cell->len : 0u;
        size_t return_block = with_return ? (2u + return_cell.len) : 0u;
        size_t plaintext_len = inner_off + inner_len + return_block;
        size_t cipher_len = plaintext_len + JUNQ_TAG_SIZE;

        if (plaintext_len > sizeof(plaintext) ||
            junq_circuit_setup_header_size(client->policy.onion_kem) +
                    cipher_len >
                JUNQ_CIRCUIT_MAX_CELL) {
            status = JUNQ_ERR_LIMIT;
            goto cleanup;
        }
        memset(plaintext, 0, plaintext_len);
        if (idx + 1u < n) {
            memcpy(plaintext, route->hops[idx + 1u].node_id.bytes,
                   JUNQ_NODE_ID_SIZE);
            plaintext[32] = (uint8_t)(ttl - 1u);
            plaintext[33] = (uint8_t)(
                (with_ticket ? 1u : 0u) | (with_return ? 2u : 0u) |
                (client->instant ? JUNQ_CIRCUIT_SETUP_FLAG_INSTANT : 0u));
            if (return_cell.len == 0u) {
                memcpy(plaintext + 34u, local_id->bytes, JUNQ_NODE_ID_SIZE);
            }
            memcpy(plaintext + 66u, cell_id[idx + 1u], JUNQ_CELL_ID_SIZE);
            memcpy(plaintext + 82u, kem_ct[idx + 1u], ct_len);
        } else {
            plaintext[33] = (uint8_t)(
                (with_ticket ? 1u : 0u) | (with_return ? 2u : 0u) |
                (client->instant ? JUNQ_CIRCUIT_SETUP_FLAG_INSTANT : 0u));
            if (return_cell.len == 0u) {
                memcpy(plaintext + 34u, local_id->bytes, JUNQ_NODE_ID_SIZE);
            }
        }
        junq_client_wr16(plaintext + base, (uint16_t)inner_len);
        if (with_ticket) {
            status = junq_route_ticket_encode(
                &ticket, plaintext + ticket_off);
            if (status != JUNQ_OK) {
                goto cleanup;
            }
        }
        if (inner_cell != NULL) {
            memcpy(plaintext + inner_off, inner_cell->bytes, inner_len);
        }
        if (with_return) {
            junq_client_wr16(plaintext + inner_off + inner_len,
                             (uint16_t)return_cell.len);
            memcpy(plaintext + inner_off + inner_len + 2u,
                   return_cell.bytes, return_cell.len);
        }

        memset(&header, 0, sizeof(header));
        header.kem_alg = client->policy.onion_kem;
        memcpy(header.cell_id, cell_id[idx], JUNQ_CELL_ID_SIZE);
        memcpy(header.circuit_id, out_circuit->circuit_id,
               JUNQ_CIRCUIT_ID_SIZE);
        header.ttl = (uint8_t)ttl;
        header.cell_size = client->policy.cell_size;
        memcpy(header.kem_ct, kem_ct[idx], ct_len);
        status = junq_circuit_setup_header_encode(
            &header, (uint16_t)cipher_len, aad, &aad_len);
        if (status != JUNQ_OK) {
            goto cleanup;
        }
        status = junq_aead_seal(setup_key[idx], setup_nonce[idx], aad,
                                aad_len, plaintext, plaintext_len, cipher_buf,
                                &cipher_len);
        if (status != JUNQ_OK) {
            goto cleanup;
        }
        if (idx == 0u) {
            status = junq_circuit_setup_create(work, header.cell_size,
                                               &header, cipher_buf,
                                               cipher_len);
        } else {
            status = junq_circuit_setup_create_raw(work, &header, cipher_buf,
                                                   cipher_len);
        }
        if (status != JUNQ_OK) {
            goto cleanup;
        }
        inner_cell = work;
        work = (work == &cell_a) ? &cell_b : &cell_a;
    }

    status = junq_transport_send(client->transport, &route->hops[0].node_id,
                                 JUNQ_CHANNEL_CIRCUIT, inner_cell->bytes,
                                 inner_cell->len);
    if (status == JUNQ_OK) {
        out_circuit->active = 1;
    }

cleanup:
    junq_secure_zero(shared, sizeof(shared));
    junq_secure_zero(setup_key, sizeof(setup_key));
    junq_secure_zero(setup_nonce, sizeof(setup_nonce));
    junq_secure_zero(plaintext, sizeof(plaintext));
    junq_secure_zero(cipher_buf, sizeof(cipher_buf));
    junq_secure_zero(cell_a.bytes, sizeof(cell_a.bytes));
    junq_secure_zero(cell_b.bytes, sizeof(cell_b.bytes));
    return status;
}

junq_status junq_circuit_open(junq_client *client,
                             const junq_onion_route *route, uint64_t now_ms,
                             junq_circuit *out_circuit)
{
    return junq_circuit_open_internal(client, route, now_ms, NULL,
                                      out_circuit);
}

junq_status junq_circuit_open_with_id(junq_client *client,
                                      const junq_onion_route *route,
                                      uint64_t now_ms,
                                      const uint8_t circuit_id[16],
                                      junq_circuit *out_circuit)
{
    if (circuit_id == NULL) {
        return JUNQ_ERR_INVALID;
    }
    return junq_circuit_open_internal(client, route, now_ms, circuit_id,
                                      out_circuit);
}

junq_status junq_circuit_send(junq_client *client, junq_circuit *circuit,
                              const junq_identity *recipient,
                              const uint8_t *message, size_t message_len,
                              uint64_t now_ms)
{
    uint8_t envelope[JUNQ_ENVELOPE_MAX_SIZE];
    size_t envelope_len = 0u;
    uint64_t expires;
    junq_status status;

    if (client == NULL || circuit == NULL || recipient == NULL ||
        !circuit->active || !circuit->ready ||
        now_ms > circuit->expires_ms ||
        !junq_identity_has_public(recipient) ||
        (message == NULL && message_len != 0u) ||
        message_len > junq_policy_max_message(&circuit->policy)) {
        return JUNQ_ERR_INVALID;
    }
    expires = (client->ttl_ms > UINT64_MAX - now_ms)
                  ? 0u
                  : now_ms + client->ttl_ms;
    status = junq_envelope_seal(&client->identity, recipient, &circuit->policy,
                                JUNQ_ENVELOPE_DATA, 0u, message, message_len,
                                now_ms, expires, NULL, envelope,
                                sizeof(envelope), &envelope_len);
    if (status != JUNQ_OK) {
        return status;
    }
    return junq_client_circuit_send_data(client, circuit, 0u, envelope,
                                         envelope_len);
}

junq_status junq_circuit_send_proxy(junq_client *client,
                                    junq_circuit *circuit,
                                    const uint8_t *frame, size_t frame_len,
                                    uint64_t now_ms)
{
    junq_proxy_frame parsed;
    size_t consumed = 0u;

    if (client == NULL || circuit == NULL || frame == NULL ||
        frame_len == 0u || !circuit->active || !circuit->ready ||
        now_ms > circuit->expires_ms ||
        junq_proxy_frame_decode(frame, frame_len, &parsed, &consumed) !=
            JUNQ_OK) {
        return JUNQ_ERR_INVALID;
    }
    return junq_client_circuit_send_data(client, circuit, 0u, frame,
                                         frame_len);
}

junq_status junq_circuit_send_cover(junq_client *client,
                                    junq_circuit *circuit, uint64_t now_ms)
{
    uint8_t envelope[JUNQ_ENVELOPE_MAX_SIZE];
    size_t envelope_len;
    junq_status status;

    if (client == NULL || circuit == NULL || !circuit->active ||
        !circuit->ready || now_ms > circuit->expires_ms) {
        return JUNQ_ERR_INVALID;
    }
    envelope_len = junq_policy_envelope_size(&circuit->policy);
    if (envelope_len == 0u || envelope_len > sizeof(envelope)) {
        return JUNQ_ERR_LIMIT;
    }
    status = junq_random(envelope, envelope_len);
    if (status != JUNQ_OK) {
        return status;
    }
    envelope[0] = JUNQ_ENVELOPE_VERSION;
    envelope[1] = (uint8_t)circuit->policy.e2e_kem;
    envelope[2] = (uint8_t)circuit->policy.e2e_sig;
    envelope[3] = (uint8_t)JUNQ_ENVELOPE_COVER;
    return junq_client_circuit_send_data(client, circuit, 0u, envelope,
                                         envelope_len);
}

junq_status junq_circuit_close(junq_client *client, junq_circuit *circuit,
                               uint64_t now_ms)
{
    junq_status status;

    if (client == NULL || circuit == NULL || !circuit->active ||
        !circuit->ready || now_ms > circuit->expires_ms) {
        return JUNQ_ERR_INVALID;
    }
    status = junq_client_circuit_send_data(client, circuit, 1u, NULL, 0u);
    if (status == JUNQ_OK) {
        circuit->active = 0;
        circuit->ready = 0;
        circuit->auto_reopen = 0;
        circuit->ready_deadline_ms = 0u;
    }
    return status;
}

int junq_circuit_is_ready(const junq_circuit *circuit)
{
    return (circuit != NULL) ? circuit->ready : 0;
}

junq_status junq_circuit_reverse_open(const junq_circuit *circuit,
                                      const uint8_t *packet,
                                      size_t packet_len, uint8_t *out,
                                      size_t cap, size_t *out_len)
{
    uint8_t buf_a[JUNQ_CIRCUIT_REVERSE_MAX];
    uint8_t buf_b[JUNQ_CIRCUIT_REVERSE_MAX];
    const uint8_t *current = packet;
    size_t current_len = packet_len;
    uint8_t *work = buf_a;
    size_t n;
    size_t idx;
    junq_status status;

    if (circuit == NULL || packet == NULL || out == NULL ||
        out_len == NULL || packet_len == 0u ||
        packet_len > JUNQ_CIRCUIT_REVERSE_MAX) {
        return JUNQ_ERR_INVALID;
    }
    n = circuit->route.hop_count;
    if (n == 0u || n > JUNQ_CIRCUIT_MAX_HOPS ||
        n > circuit->policy.hop_count) {
        return JUNQ_ERR_INVALID;
    }
    for (idx = 0u; idx < n; idx++) {
        size_t inner_len = 0u;

        status = junq_circuit_reverse_unwrap(
            circuit->circuit_id, circuit->reverse_key[idx], current,
            current_len, work, JUNQ_CIRCUIT_REVERSE_MAX, &inner_len);
        if (status != JUNQ_OK) {
            junq_secure_zero(buf_a, sizeof(buf_a));
            junq_secure_zero(buf_b, sizeof(buf_b));
            return status;
        }
        if (idx + 1u == n) {
            if (inner_len > cap) {
                junq_secure_zero(buf_a, sizeof(buf_a));
                junq_secure_zero(buf_b, sizeof(buf_b));
                return JUNQ_ERR_LIMIT;
            }
            if (inner_len != 0u) {
                memcpy(out, work, inner_len);
            }
            *out_len = inner_len;
            junq_secure_zero(buf_a, sizeof(buf_a));
            junq_secure_zero(buf_b, sizeof(buf_b));
            return JUNQ_OK;
        }
        current = work;
        current_len = inner_len;
        work = (work == buf_a) ? buf_b : buf_a;
    }
    junq_secure_zero(buf_a, sizeof(buf_a));
    junq_secure_zero(buf_b, sizeof(buf_b));
    return JUNQ_ERR_CRYPTO;
}
