#ifndef JUNQ_TRANSPORT_H
#define JUNQ_TRANSPORT_H

#include <stddef.h>
#include <stdint.h>

#include "junq/map.h"
#include "junq/node_id.h"
#include "junq/roles.h"
#include "junq/status.h"

#ifdef __cplusplus
extern "C" {
#endif

/* One datagram must fit into a fixed v0 PQ cell. */
#define JUNQ_MAX_DATAGRAM 16384u

/* Bounded inbound/outbound queue per node. */
#define JUNQ_MAX_QUEUE 64u

/* Bounded number of nodes in a loopback network / known peers. */
#define JUNQ_MAX_PEERS 64u
#define JUNQ_PEER_HOST_MAX 64u

/* Channel ids used by the junq data plane. */
#define JUNQ_CHANNEL_CELL 0x0001u
#define JUNQ_CHANNEL_CONTROL 0x0002u
#define JUNQ_CHANNEL_CIRCUIT 0x0003u

/*
 * Receives one datagram. data is borrowed and valid only for the duration of
 * the callback. Callbacks are synchronous and must not call back into the
 * same transport object (that returns JUNQ_ERR_BUSY instead of re-entering).
 */
typedef void (*junq_transport_recv_fn)(void *ctx, const junq_node_id *src,
                                       uint32_t channel, const uint8_t *data,
                                       size_t len);

struct junq_transport;

typedef struct junq_peer_info {
    junq_node_id node_id;
    uint32_t rtt_ms;
    int up;
} junq_peer_info;

typedef struct junq_transport_ops {
    junq_status (*send)(void *ctx, const junq_node_id *dst, uint32_t channel,
                        const uint8_t *data, size_t len);
    junq_status (*set_recv)(void *ctx, junq_transport_recv_fn cb, void *cb_ctx);
    size_t (*map_snapshot)(void *ctx, junq_map_entry *out, size_t max);
    junq_status (*poll)(void *ctx, uint64_t now_ms, unsigned budget);
    const junq_node_id *(*local_id)(void *ctx);
    /* Optional dynamic direct-peer management (jnet transport). */
    junq_status (*add_peer)(void *ctx, const char *host, uint16_t port);
    junq_status (*remove_peer)(void *ctx, const junq_node_id *node_id);
    size_t (*peer_list)(void *ctx, junq_peer_info *out, size_t max);
    void (*destroy)(void *ctx);
} junq_transport_ops;

/*
 * Opaque transport handle produced by a factory. The operations are
 * non-blocking: send queues, poll advances inbound work and timers.
 */
typedef struct junq_transport junq_transport;

junq_status junq_transport_send(junq_transport *transport,
                                const junq_node_id *dst, uint32_t channel,
                                const uint8_t *data, size_t len);
junq_status junq_transport_set_recv(junq_transport *transport,
                                    junq_transport_recv_fn cb, void *cb_ctx);

/* Returns the number of entries written, at most max. */
size_t junq_transport_map_snapshot(junq_transport *transport,
                                   junq_map_entry *out, size_t max);

/* Delivers at most budget datagrams or timer events. */
junq_status junq_transport_poll(junq_transport *transport, uint64_t now_ms,
                                unsigned budget);

const junq_node_id *junq_transport_local_id(const junq_transport *transport);

/* Optional direct peer management; unsupported transports return
 * JUNQ_ERR_UNSUPPORTED (peer_list returns 0). */
junq_status junq_transport_add_peer(junq_transport *transport,
                                    const char *host, uint16_t port);
junq_status junq_transport_remove_peer(junq_transport *transport,
                                       const junq_node_id *node_id);
size_t junq_transport_peer_list(junq_transport *transport,
                                junq_peer_info *out, size_t max);

/* Calls the implementation destructor and frees the handle. NULL is a no-op. */
void junq_transport_destroy(junq_transport *transport);

/*
 * Loopback transport: a bounded in-process network with the same contract as
 * the jnet adapter. Each node has a FIFO of JUNQ_MAX_QUEUE datagrams; a full
 * FIFO returns JUNQ_ERR_AGAIN and drops nothing silently.
 */
typedef struct junq_loopback_net junq_loopback_net;

junq_loopback_net *junq_loopback_net_new(size_t max_nodes);
void junq_loopback_net_free(junq_loopback_net *net);

/*
 * Registers a node and returns its transport handle. Returns NULL on invalid
 * arguments, duplicate id, full registry or allocation failure. Destroy all
 * transports before freeing the net.
 */
junq_transport *junq_loopback_transport_new(junq_loopback_net *net,
                                            const junq_node_id *id,
                                            junq_role_flags roles);

#ifdef __cplusplus
}
#endif

#endif /* JUNQ_TRANSPORT_H */
