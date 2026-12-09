#include "junq/client.h"

#include <stdlib.h>
#include <string.h>

#include "junq/envelope.h"
#include "junq/pow.h"

#define JUNQ_CLIENT_DEFAULT_TTL_MS 60000u

struct junq_client {
    junq_identity identity;
    junq_transport *transport;
    junq_beacon *beacon;
    uint8_t pow_params_id;
    uint64_t ttl_ms;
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
    client->pow_params_id = config->pow_params_id;
    client->ttl_ms = (config->ttl_ms == 0u) ? JUNQ_CLIENT_DEFAULT_TTL_MS
                                            : config->ttl_ms;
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
    const uint8_t recipient_kem_pk[JUNQ_HYBRID_KEM_PUBLIC_SIZE],
    const uint8_t *message, size_t message_len, uint64_t now_ms,
    uint8_t out_route_id[JUNQ_ROUTE_ID_SIZE])
{
    const junq_node_id *local_id;
    uint8_t seed[JUNQ_BEACON_SEED_SIZE];
    uint8_t envelope[JUNQ_ENVELOPE_SIZE];
    junq_route_ticket ticket;
    junq_cell cell;
    uint64_t epoch = 0u;
    uint64_t expires;
    int fallback = 0;
    junq_status status;

    if (client == NULL || route == NULL || recipient_kem_pk == NULL ||
        (message == NULL && message_len != 0u) ||
        message_len > JUNQ_ENVELOPE_MAX_MESSAGE ||
        route->hop_count == 0u || route->hop_count > JUNQ_ONION_MAX_HOPS) {
        return JUNQ_ERR_INVALID;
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
    status = junq_envelope_seal(&client->identity, recipient_kem_pk,
                                JUNQ_ENVELOPE_DATA, 0u, message, message_len,
                                now_ms, expires, NULL, envelope);
    if (status != JUNQ_OK) {
        return status;
    }
    status = junq_onion_build(route, envelope, sizeof(envelope), &ticket,
                              &cell);
    if (status != JUNQ_OK) {
        return status;
    }
    status = junq_transport_send(client->transport, &route->hops[0].node_id,
                                 JUNQ_CHANNEL_CELL, cell.bytes,
                                 JUNQ_CELL_SIZE);
    if (status == JUNQ_OK && out_route_id != NULL) {
        memcpy(out_route_id, ticket.route_id, JUNQ_ROUTE_ID_SIZE);
    }
    return status;
}
