#ifndef JUNQ_SERVICE_POLICY_H
#define JUNQ_SERVICE_POLICY_H

#include <stddef.h>

#include "junq/config.h"
#include "junq/service.h"
#include "junq/status.h"

#ifdef __cplusplus
extern "C" {
#endif

#define JUNQ_SERVICE_POLICY_MAX_PEERS 64u

typedef struct junq_service_policy_store {
    junq_service_peer_policy peers[JUNQ_SERVICE_POLICY_MAX_PEERS];
    size_t peer_count;
    int require_peer_policy;
    int allow_transitive_descriptors;
    int tofu_trust;
    int tofu_transitive;
    uint32_t trust_min_score;
    uint32_t trust_initial_score;
    uint32_t trust_penalty;
    uint64_t trust_pin_ttl_ms;
} junq_service_policy_store;

void junq_service_policy_store_init(junq_service_policy_store *store);

/*
 * Reads:
 *   trust.require_peer_policy = 0|1
 *   trust.allow_transitive   = 0|1
 *   trust.tofu               = 0|1
 *   trust.tofu_transitive    = 0|1
 *   trust.min_score          = u32
 *   trust.initial_score      = u32
 *   trust.penalty            = u32
 *   trust.pin_ttl_ms         = u64
 *   trust.peer.N             = <64 hex node id>:relay[,storage,beacon,federation]
 *
 * N is 0..63. CLIENT role is not allowed in a peer policy.
 */
junq_status junq_service_policy_load(junq_service_policy_store *store,
                                     const junq_config *config);

#ifdef __cplusplus
}
#endif

#endif /* JUNQ_SERVICE_POLICY_H */
