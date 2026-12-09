#ifndef JUNQ_ONION_H
#define JUNQ_ONION_H

#include <stddef.h>
#include <stdint.h>

#include "junq/cell.h"
#include "junq/envelope.h"
#include "junq/identity.h"
#include "junq/node_id.h"
#include "junq/status.h"

#ifdef __cplusplus
extern "C" {
#endif

#define JUNQ_ROUTE_ID_SIZE 16u
#define JUNQ_ROUTE_TICKET_SIZE 64u
#define JUNQ_ONION_MAX_HOPS 3u
#define JUNQ_ONION_BASE_OVERHEAD 1172u
#define JUNQ_ONION_TICKET_OVERHEAD 64u
#define JUNQ_ONION_MAX_PLAINTEXT (JUNQ_CELL_MAX_CIPHER - JUNQ_TAG_SIZE)

typedef struct junq_route_ticket {
    uint8_t route_id[JUNQ_ROUTE_ID_SIZE];
    uint64_t epoch;
    uint8_t params_id;
    uint8_t ticket[JUNQ_KEY_SIZE];
} junq_route_ticket;

typedef struct junq_onion_hop {
    junq_node_id node_id;
    uint8_t kem_pk[JUNQ_HYBRID_KEM_PUBLIC_SIZE];
} junq_onion_hop;

typedef struct junq_onion_route {
    junq_onion_hop hops[JUNQ_ONION_MAX_HOPS];
    size_t hop_count;
} junq_onion_route;

/*
 * Peeled result. For an intermediate hop, next_cell is filled and payload_len
 * is zero. For the final hop, is_final is 1 and payload contains the fixed
 * envelope. route_ticket is present only on the entry hop.
 */
typedef struct junq_onion_peeled {
    int is_final;
    junq_node_id next_hop;
    junq_cell next_cell;
    uint8_t payload[JUNQ_ENVELOPE_SIZE];
    size_t payload_len;
    int has_ticket;
    junq_route_ticket ticket;
} junq_onion_peeled;

/*
 * Builds a 1..3 hop onion cell around a fixed envelope. The route ticket is
 * placed only in the entry hop's layer when ticket is non-NULL.
 */
junq_status junq_onion_build(const junq_onion_route *route,
                             const uint8_t *envelope, size_t envelope_len,
                             const junq_route_ticket *ticket,
                             junq_cell *out_cell);

/*
 * Peels one layer with the relay's hybrid KEM secret key. Verifies AEAD and
 * TTL consistency. Does not check replay; the caller owns the replay window.
 */
junq_status junq_onion_peel(const junq_identity *relay,
                            const junq_cell *cell,
                            junq_onion_peeled *out);

/* Wire encoding for the 64-byte route ticket inside the entry layer. */
junq_status junq_route_ticket_encode(const junq_route_ticket *ticket,
                                     uint8_t out[JUNQ_ROUTE_TICKET_SIZE]);
junq_status junq_route_ticket_decode(const uint8_t in[JUNQ_ROUTE_TICKET_SIZE],
                                     junq_route_ticket *out_ticket);

#ifdef __cplusplus
}
#endif

#endif /* JUNQ_ONION_H */
