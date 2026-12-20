#ifndef JUNQ_SERVICE_H
#define JUNQ_SERVICE_H

#include <stddef.h>
#include <stdint.h>

#include "junq/beacon.h"
#include "junq/clock.h"
#include "junq/descriptor.h"
#include "junq/identity.h"
#include "junq/onion.h"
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
    uint64_t pow_cached;
    uint64_t pow_rate_limited;
    uint64_t forwarded;
    uint64_t delayed;
    uint64_t delay_drops;
    uint64_t delivered;
    uint64_t cover_drops;
    uint64_t circuit_setups;
    uint64_t circuit_cells;
    uint64_t circuit_closes;
    uint64_t circuit_drops;
    uint64_t circuit_rekeys;
    uint64_t descriptors;
    uint64_t map_requests;
    uint64_t map_served;
    uint64_t map_pow_rejected;
    uint64_t trust_pins;
    uint64_t trust_penalties;
    uint64_t trust_revocations;
    uint64_t proxy_frames_rx;
    uint64_t proxy_cover_drops;
} junq_service_stats;

#define JUNQ_SERVICE_TRUST_MAX_SCORE 1000u
#define JUNQ_SERVICE_MAX_REPUTATIONS 64u

typedef struct junq_service_reputation {
    junq_node_id node_id;
    uint32_t score;
    uint64_t updated_ms;
    uint64_t expires_ms; /* 0 = static policy entry, never expires */
    int pinned;          /* learned at runtime (TOFU), not from config */
} junq_service_reputation;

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
 * Route reachability probe (control channel):
 *   JRC1 || request_id(8, BE) || target_node_id(32)
 * A relay that sees target in its transport map replies:
 *   JRA1 || request_id(8, BE) || target_node_id(32) || status(1)
 * with status=1 when reachable. Replies are delivered to on_control.
 */
#define JUNQ_SERVICE_ROUTE_CHECK_SIZE 44u
#define JUNQ_SERVICE_ROUTE_REPLY_SIZE 45u

typedef void (*junq_service_control_fn)(void *ctx, const junq_node_id *src,
                                        const uint8_t *data, size_t len,
                                        uint64_t now_ms);

/*
 * Receives a decoded-valid proxy frame payload delivered by the exit hop of
 * an onion circuit. COVER frames never reach this callback (dropped inside
 * the service). frame is the raw junq_proxy_frame encoding; the callback may
 * decode/dispatch it through a junq_proxy_registry.
 */
typedef void (*junq_service_proxy_fn)(void *ctx, const junq_node_id *prev_hop,
                                      const uint8_t circuit_id[16],
                                      const uint8_t *frame, size_t len,
                                      uint64_t now_ms);

/*
 * Receives a reverse-path circuit packet (magic JCR1) at the client node.
 * The application/client unwraps it with junq_circuit_reverse_open() using
 * the circuit's reverse keys to obtain the opaque payload (for example, a
 * junq_proxy_frame).
 */
typedef void (*junq_service_reverse_fn)(void *ctx,
                                        const junq_node_id *prev_hop,
                                        const uint8_t *packet, size_t len,
                                        uint64_t now_ms);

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
     * Anti-Sybil PoW for map-snapshot control requests. params_id 0 selects
     * JUNQ_POW_PARAMS_CONTROL; difficulty 0 selects 4 leading zero bits.
     */
    uint8_t control_pow_params_id;
    uint8_t control_pow_difficulty;
    /*
     * Optional whitelists. Zero means "all supported". Cell-size bits:
     * 1=4096, 2=8192, 4=16384. KEM bits: 1<<alg.
     */
    uint32_t allowed_cell_sizes;
    uint32_t allowed_onion_kems;
    junq_service_trusted_entry trusted_entry;
    int allow_transitive_descriptors;
    /*
     * Allow TOFU pinning of valid forwarded descriptors as well as direct
     * ones. This populates the service map from gossip without making the
     * forwarded node eligible as an admission-verified relay (admission still
     * requires a direct descriptor).
     */
    int tofu_transitive;
    /* Optional endpoint published in this service's signed descriptor. */
    const char *advertise_host;
    uint16_t advertise_port;
    /*
     * Optional descriptor allow-list. When require_peer_policy is set, a
     * descriptor is accepted only if node_id matches an entry and its roles
     * contain required_roles.
     */
    const junq_service_peer_policy *peer_policies;
    size_t peer_policy_count;
    int require_peer_policy;
    /*
     * Dynamic trust. Direct relay descriptors from unknown nodes are pinned
     * (TOFU) when tofu_trust is set and no peer policy matched. Scores start
     * at trust_initial_score; below trust_min_score the node is rejected and
     * runtime pins are revoked. Zero fields use the defaults (1/3/10 min).
     */
    int tofu_trust;
    uint32_t trust_min_score;
    uint32_t trust_initial_score;
    uint32_t trust_penalty;
    uint64_t trust_pin_ttl_ms;
    /*
     * Per-hop randomized forwarding delay for onion/circuit cells. Each
     * relay independently samples a uniform delay in [min,max] and queues
     * the outgoing cell until junq_service_tick() reaches its due time.
     * Both fields zero use the secure defaults 1000..3000 ms. Set
     * disable_forward_delay to bypass delays in deterministic unit tests.
     */
    uint64_t forward_delay_min_ms;
    uint64_t forward_delay_max_ms;
    /*
     * Optional route delay budget mode: when non-zero, per-hop forwarding
     * delay is derived from the remaining TTL instead of sampling
     * [min,max] independently. For a cell with remaining TTL t>1 the hop
     * delay is budget >> (t-1); other forwarded packets (reverse/control
     * paths) get budget/4. The geometric split guarantees that the sum over
     * the whole route stays <= budget for any hop count (3 hops: 1/4+1/2,
     * 5 hops: 1/16+1/8+1/4+1/2). Set 0 to use the classic per-hop mode.
     */
    uint64_t forward_delay_budget_ms;
    int disable_forward_delay;
    /*
     * When non-zero, ignore client instant flags: setup/data/reverse/return
     * cells are forwarded through the regular delay policy. Zero preserves
     * the client-requested zero-delay path.
     */
    int disable_instant;
    junq_clock clock;              /* zero-initialized => system clock */
    junq_service_envelope_fn on_envelope;
    junq_service_proxy_fn on_proxy_frame;
    junq_service_reverse_fn on_reverse_circuit;
    junq_service_circuit_ready_fn on_circuit_ready;
    junq_service_control_fn on_control;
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

/*
 * Flushes delayed forwarding cells whose random delay has elapsed. Call it
 * regularly from the same event loop as transport polling (the mesh wrapper
 * does this automatically for an attached service).
 */
junq_status junq_service_tick(junq_service *service, uint64_t now_ms);

/* Publishes this service's signed descriptor to dst on the control channel. */
junq_status junq_service_publish_descriptor(junq_service *service,
                                            const junq_node_id *dst,
                                            uint64_t now_ms);

/* Returns a cached, verified descriptor (direct or forwarded). */
junq_status junq_service_descriptor_get(
    const junq_service *service, const junq_node_id *node_id,
    uint64_t now_ms, junq_service_descriptor *out);

/*
 * Full service-node map view: local node first (local=1) followed by all live
 * remote descriptors. Returns the total number of live entries; writes at most
 * max entries to out. out may be NULL when max==0 to query the count.
 */
typedef struct junq_service_map_entry {
    junq_node_id node_id;
    junq_role_flags roles;
    int direct;  /* received directly from the node itself */
    int local;   /* this service's own entry */
    uint64_t issued_ms;
    uint64_t expires_ms;
    uint64_t seq;
    uint16_t port;
    char host[JUNQ_DESCRIPTOR_HOST_MAX];
} junq_service_map_entry;

size_t junq_service_map_snapshot(const junq_service *service, uint64_t now_ms,
                                 junq_service_map_entry *out, size_t max);

/*
 * Selects policy->hop_count distinct relay-capable service nodes from the
 * live full map (never the local node, never duplicates, and skipping
 * exclude entries), shuffles the candidates with CSPRNG and fills
 * out_route with node ids and onion KEM public keys for policy->onion_kem.
 * Returns JUNQ_ERR_NO_ROUTE when fewer than hop_count eligible relays exist.
 */
junq_status junq_service_select_route(
    const junq_service *service, const junq_policy *policy,
    uint64_t now_ms, const junq_node_id *exclude, size_t exclude_count,
    junq_onion_route *out_route);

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

/*
 * Asks a service node for its current service-map snapshot. The node replies
 * on the control channel with its own signed descriptor and every live cached
 * descriptor (one datagram each); the local service verifies and stores them
 * through the normal trust/gossip path. Call junq_service_map_snapshot() after
 * polling the transport.
 */
junq_status junq_service_request_map(junq_service *service,
                                     const junq_node_id *dst);

/*
 * Same map snapshot request, protected by an anti-Sybil Argon2id ticket
 * bound to the current finalized beacon seed, scope CONTROL and
 * (requester_id, responder_id). Requires service->beacon with a finalized
 * seed; the responder verifies against its own beacon and configured
 * control_pow_* parameters before sending descriptors.
 */
junq_status junq_service_request_map_pow(junq_service *service,
                                         const junq_node_id *dst);

/* Control-channel RTT probe and observed latency table. */
junq_status junq_service_ping(junq_service *service,
                              const junq_node_id *dst, uint64_t now_ms);

/*
 * Origin-side reverse proxy send: wraps frame bytes with this circuit's
 * reverse key and sends them back along the circuit path (prev_hop chain) to
 * the client. The circuit entry must be a final exit (next_hop zero), still
 * active at now_ms. Returns JUNQ_ERR_NOT_FOUND for unknown/expired circuit.
 */
junq_status junq_service_circuit_send_reverse(
    junq_service *service, const uint8_t circuit_id[16],
    const uint8_t *frame, size_t frame_len, uint64_t now_ms);
junq_status junq_service_latency_get(const junq_service *service,
                                     const junq_node_id *node_id,
                                     uint64_t now_ms, uint32_t *out_rtt_ms,
                                     uint64_t *out_sample_ms);

/* Returns the current dynamic trust score for a peer, if any. */
junq_status junq_service_reputation_get(
    const junq_service *service, const junq_node_id *node_id,
    uint64_t now_ms, junq_service_reputation *out);

/*
 * Manual trust management. pin() creates/refreshes a runtime entry with the
 * given score and TTL (0 => service trust_pin_ttl_ms). revoke() removes the
 * entry and any cached descriptor. list() fills up to cap live entries and
 * writes the number written to *count.
 */
junq_status junq_service_trust_pin(junq_service *service,
                                   const junq_node_id *node_id,
                                   uint32_t score, uint64_t ttl_ms,
                                   uint64_t now_ms);
junq_status junq_service_trust_revoke(junq_service *service,
                                      const junq_node_id *node_id);
junq_status junq_service_trust_list(const junq_service *service,
                                    uint64_t now_ms,
                                    junq_service_reputation *out,
                                    size_t cap, size_t *count);

#define JUNQ_SERVICE_TRUST_EXPORT_MAX \
    (16u + JUNQ_SERVICE_MAX_REPUTATIONS * 112u)

/*
 * Text persistence for dynamic trust. Format:
 *   JRPT1\n
 *   <64 hex> <score> <expires_ms> <pinned>\n
 * import() is transactional: malformed input leaves the table unchanged.
 */
junq_status junq_service_trust_export(const junq_service *service,
                                      uint64_t now_ms, uint8_t *out,
                                      size_t cap, size_t *out_len);
junq_status junq_service_trust_import(junq_service *service,
                                      const uint8_t *data, size_t len,
                                      uint64_t now_ms);

#ifdef __cplusplus
}
#endif

#endif /* JUNQ_SERVICE_H */
