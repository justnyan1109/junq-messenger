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

#define JUNQ_CLIENT_QUEUE 16u

typedef struct junq_client_stats {
    uint64_t queued;
    uint64_t sent;
    uint64_t dropped;
    uint64_t cover_sent;
    uint64_t reopens;
    uint64_t reopen_failures;
    uint64_t ready_timeouts;
    uint64_t reopen_rate_limited;
} junq_client_stats;

typedef struct junq_client_config {
    const junq_identity *identity; /* borrowed, copied */
    junq_transport *transport;     /* borrowed */
    junq_beacon *beacon;           /* borrowed, must have a finalized seed */
    junq_policy policy;            /* zero-initialized => PQ default */
    uint8_t pow_params_id;
    uint64_t ttl_ms;               /* 0 => 60000 */

    /* Batching: 0 interval sends immediately. */
    uint64_t batch_interval_ms;
    uint32_t batch_min;            /* total cells per tick, including cover */
    uint32_t batch_max;            /* real cells per tick */

    /* Optional cover fill for batching. */
    int cover_enabled;
    junq_onion_route cover_route;

    /* Reopen rate limit: zero => burst 4, one token per 60 s. */
    uint32_t reopen_burst;
    uint64_t reopen_refill_ms;

    /* Request zero relay forwarding delay for this client's circuits. */
    int instant;

    /*
     * Optional externally verified finalized seed for route-ticket PoW
     * (e.g. a leaf node that fetches the entry relay's seed over control).
     * Zero has_pow_seed keeps using beacon's latest seed.
     */
    int has_pow_seed;
    uint64_t pow_seed_epoch;
    uint8_t pow_seed[JUNQ_BEACON_SEED_SIZE];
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

/*
 * Flushes a batch when batch_interval_ms is non-zero. Sends up to batch_max
 * queued real cells, then fills with cover up to batch_min. Call regularly
 * from the same loop as transport polling.
 */
junq_status junq_client_tick(junq_client *client, uint64_t now_ms);

const junq_client_stats *junq_client_stats_get(const junq_client *client);

#ifdef __cplusplus
}
#endif

#endif /* JUNQ_CLIENT_H */
