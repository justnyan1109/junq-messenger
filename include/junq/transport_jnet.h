#ifndef JUNQ_TRANSPORT_JNET_H
#define JUNQ_TRANSPORT_JNET_H

#include <stddef.h>
#include <stdint.h>

#include <jnet/node.h>
#include <jnet/session.h>
#include <jnet/types.h>

#include "junq/roles.h"
#include "junq/transport.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Bootstrap endpoint. host is borrowed only for the duration of
 * junq_transport_jnet_new(); the adapter dials it immediately and does not
 * keep the pointer.
 */
typedef struct junq_jnet_peer {
    const char *host; /* NUL-terminated, non-empty */
    uint16_t port;    /* non-zero */
} junq_jnet_peer;

/*
 * jnet adapter configuration.
 *
 * identity is copied into the adapter. If it is NULL, the adapter generates
 * an ephemeral Ed25519 identity (test/demo only; not persistent, not PQ).
 * The caller must keep peers alive only until the constructor returns.
 *
 * listen=0 means outbound-only. listen=1 with listen_port=0 binds an
 * ephemeral loopback port; use junq_transport_jnet_bound_port() to read it.
 * bind_any=1 binds 0.0.0.0 and is intended for service nodes; clients should
 * keep it 0.
 *
 * roles must be a valid client or service mask. They are published through
 * jnet map flags for this node.
 */
typedef struct junq_jnet_options {
    const jnet_identity *identity;
    int listen;
    uint16_t listen_port;
    int bind_any;
    const junq_jnet_peer *peers;
    size_t peer_count;
    junq_role_flags roles;
    /* 1 selects jnet's separate ironwood_mesh backend (sticky parents). */
    int use_mesh_routing;
    /* jnet link transport for both listener and dialed peers. Defaults to
     * JNET_TRANSPORT_TCP; junq_jnet_options_init() also honors the
     * JUNQ_TRANSPORT=tcp|udp|quic|tls environment override. */
    jnet_transport_kind transport;
} junq_jnet_options;

/* Fills options with client defaults: no listener, no peers, ephemeral key. */
void junq_jnet_options_init(junq_jnet_options *options);

/*
 * Creates a jnet-backed transport. The adapter owns its reactor, jnet_node and
 * a copy of the identity. Initial peer dial failures make construction fail.
 * Returns NULL on invalid options, missing routes at bootstrap, or allocation
 * failure.
 *
 * Direct send during a receive callback is queued in a bounded outbound FIFO
 * and flushed after the callback returns, so the jnet dispatch is never
 * re-entered. A full FIFO returns JUNQ_ERR_AGAIN.
 */
junq_transport *junq_transport_jnet_new(const junq_jnet_options *options);

/* Returns the bound TCP port, or 0 when this node does not listen. */
uint16_t junq_transport_jnet_bound_port(const junq_transport *transport);

#ifdef __cplusplus
}
#endif

#endif /* JUNQ_TRANSPORT_JNET_H */
