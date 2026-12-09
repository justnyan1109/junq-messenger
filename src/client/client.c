#include "junq/client.h"

#include <stdlib.h>
#include <string.h>

#include "junq/envelope.h"
#include "junq/pow.h"

#define JUNQ_CLIENT_DEFAULT_TTL_MS 60000u
#define JUNQ_CLIENT_DEFAULT_BATCH_MAX 8u
#define JUNQ_CLIENT_MAX_BATCH_MIN 64u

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
    junq_client_stats stats;
};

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
        !junq_identity_is_complete(recipient) ||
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
    status = junq_beacon_latest_seed(client->beacon, &epoch, seed, &fallback);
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
    status = junq_onion_build(route, &client->policy, envelope, envelope_len,
                              &ticket, &cell);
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
    status = junq_onion_build(route, &client->policy, envelope, envelope_len,
                              NULL, &cell);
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
