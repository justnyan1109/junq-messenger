#ifndef JUNQ_CLIENT_H
#define JUNQ_CLIENT_H

#include <stddef.h>
#include <stdint.h>

#include "junq/beacon.h"
#include "junq/identity.h"
#include "junq/onion.h"
#include "junq/policy.h"
#include "junq/transport.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct junq_client_config {
    const junq_identity *identity; /* borrowed, copied */
    junq_transport *transport;     /* borrowed */
    junq_beacon *beacon;           /* borrowed, must have a finalized seed */
    junq_policy policy;            /* zero-initialized => PQ default */
    uint8_t pow_params_id;
    uint64_t ttl_ms;               /* 0 => 60000 */
} junq_client_config;

typedef struct junq_client junq_client;

junq_client *junq_client_new(const junq_client_config *config);
void junq_client_free(junq_client *client);

/*
 * Seals an envelope, pays the route with one Argon2id ticket, builds the
 * 1..3 hop onion and sends the first cell to route->hops[0]. out_route_id may
 * be NULL. The caller must have a finalized seed in the beacon ring.
 */
junq_status junq_client_send_onion(
    junq_client *client, const junq_onion_route *route,
    const junq_identity *recipient, const uint8_t *message,
    size_t message_len, uint64_t now_ms,
    uint8_t out_route_id[JUNQ_ROUTE_ID_SIZE]);

/*
 * Sends a valid onion cell of the same size as policy data cells, but with a
 * COVER envelope. Intermediate relays peel/forward it exactly like DATA; the
 * final service drops it. No Argon2id ticket is attached (cover is cheap).
 */
junq_status junq_client_send_cover(junq_client *client,
                                   const junq_onion_route *route,
                                   uint64_t now_ms,
                                   uint8_t out_route_id[JUNQ_ROUTE_ID_SIZE]);

#ifdef __cplusplus
}
#endif

#endif /* JUNQ_CLIENT_H */
