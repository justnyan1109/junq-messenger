#ifndef JUNQ_SERVICE_H
#define JUNQ_SERVICE_H

#include <stddef.h>
#include <stdint.h>

#include "junq/beacon.h"
#include "junq/clock.h"
#include "junq/descriptor.h"
#include "junq/identity.h"
#include "junq/replay.h"
#include "junq/roles.h"
#include "junq/transport.h"

#ifdef __cplusplus
extern "C" {
#endif

#define JUNQ_SERVICE_ADMISSION_CACHE 32u

typedef struct junq_service_stats {
    uint64_t cells_rx;
    uint64_t cells_tx;
    uint64_t cells_dropped;
    uint64_t replay_drops;
    uint64_t ttl_drops;
    uint64_t pow_ok;
    uint64_t pow_fail;
    uint64_t forwarded;
    uint64_t delivered;
    uint64_t cover_drops;
    uint64_t circuit_setups;
    uint64_t circuit_cells;
    uint64_t circuit_closes;
    uint64_t circuit_drops;
    uint64_t circuit_rekeys;
    uint64_t descriptors;
} junq_service_stats;

/*
 * Called on the final hop with the fixed envelope. The service does not
 * decrypt it; a local client does. prev_hop is the transport source of the
 * cell (the previous relay), not the envelope sender.
 */
typedef void (*junq_service_envelope_fn)(void *ctx,
                                         const junq_node_id *prev_hop,
                                         const uint8_t *envelope, size_t len,
                                         uint64_t now_ms);

typedef void (*junq_service_circuit_ready_fn)(
    void *ctx, const junq_node_id *src,
    const uint8_t circuit_id[16], uint8_t status);

/*
 * Static v0 admission chain. If enabled, this service only accepts a circuit
 * setup forwarded by this exact predecessor, and verifies its signed hop
 * admission with the pinned hybrid signing key. Entry relays leave it
 * disabled and require the Argon2id route ticket.
 */
typedef struct junq_service_trusted_entry {
    int enabled;
    junq_node_id node_id;
    uint8_t sign_pk[JUNQ_HYBRID_SIGN_PUBLIC_SIZE];
    size_t sign_pk_len;
} junq_service_trusted_entry;

#define JUNQ_SERVICE_MAX_PEER_POLICIES 64u

typedef struct junq_service_peer_policy {
    junq_node_id node_id;
    junq_role_flags required_roles;
} junq_service_peer_policy;

typedef struct junq_service_config {
    const junq_identity *identity; /* borrowed, copied */
    junq_transport *transport;     /* borrowed, recv callback is owned */
    junq_role_flags roles;
    junq_beacon *beacon;           /* borrowed, optional */
    uint8_t pow_params_id;
    int require_pow;
    /*
     * Optional whitelists. Zero means "all supported". Cell-size bits:
     * 1=4096, 2=8192, 4=16384. KEM bits: 1<<alg.
     */
    uint32_t allowed_cell_sizes;
    uint32_t allowed_onion_kems;
    junq_service_trusted_entry trusted_entry;
    int allow_transitive_descriptors;
    /*
     * Optional descriptor allow-list. When require_peer_policy is set, a
     * descriptor is accepted only if node_id matches an entry and its roles
     * contain required_roles.
     */
    const junq_service_peer_policy *peer_policies;
    size_t peer_policy_count;
    int require_peer_policy;
    junq_clock clock;              /* zero-initialized => system clock */
    junq_service_envelope_fn on_envelope;
    junq_service_circuit_ready_fn on_circuit_ready;
    void *ctx;
} junq_service_config;

typedef struct junq_service junq_service;

junq_service *junq_service_new(const junq_service_config *config);
void junq_service_free(junq_service *service);

/* Direct ingress, also used by tests. */
junq_status junq_service_on_cell(junq_service *service,
                                 const junq_node_id *src,
                                 const uint8_t *data, size_t len,
                                 uint64_t now_ms);

const junq_service_stats *junq_service_stats_get(const junq_service *service);

/* Publishes this service's signed descriptor to dst on the control channel. */
junq_status junq_service_publish_descriptor(junq_service *service,
                                            const junq_node_id *dst,
                                            uint64_t now_ms);

/* Returns a cached, verified descriptor (direct or forwarded). */
junq_status junq_service_descriptor_get(
    const junq_service *service, const junq_node_id *node_id,
    uint64_t now_ms, junq_service_descriptor *out);

/* Same, plus direct=1 for a directly received descriptor. */
junq_status junq_service_descriptor_get_ex(
    const junq_service *service, const junq_node_id *node_id,
    uint64_t now_ms, junq_service_descriptor *out, int *out_direct);

/*
 * Forwards all live cached descriptors to dst. Received forwarded
 * descriptors are accepted for discovery only when allow_transitive_descriptors
 * is set; they are never used to verify hop admission.
 */
junq_status junq_service_forward_descriptors(junq_service *service,
                                             const junq_node_id *dst,
                                             uint64_t now_ms);

#ifdef __cplusplus
}
#endif

#endif /* JUNQ_SERVICE_H */
