#include "junq/transport_jnet.h"

#include <stdlib.h>
#include <string.h>

#include <jnet/crypto.h>
#include <jnet/net.h>
#include <jnet/reactor.h>
#include <jnet/route.h>

#include "transport/transport_internal.h"

typedef struct junq_jnet_msg {
    jnet_node_id dst;
    uint16_t channel;
    size_t len;
    uint8_t data[JUNQ_MAX_DATAGRAM];
} junq_jnet_msg;

typedef struct junq_jnet_adapter {
    junq_transport *handle;
    jnet_reactor *reactor;
    jnet_node *node;
    jnet_identity identity;
    junq_node_id local_id;
    junq_role_flags roles;
    uint16_t bound_port;
    junq_transport_recv_fn recv_cb;
    void *recv_ctx;
    int in_poll;
    int in_callback;
    size_t out_head;
    size_t out_count;
    uint64_t dropped;
    junq_jnet_msg out_queue[JUNQ_MAX_QUEUE];
} junq_jnet_adapter;

static junq_status junq_jnet_map_status(jnet_status status)
{
    switch (status) {
    case JNET_OK:
        return JUNQ_OK;
    case JNET_ERR_INVALID:
        return JUNQ_ERR_INVALID;
    case JNET_ERR_NOMEM:
        return JUNQ_ERR_NOMEM;
    case JNET_ERR_NOT_FOUND:
        return JUNQ_ERR_NOT_FOUND;
    case JNET_ERR_EXISTS:
        return JUNQ_ERR_STATE;
    case JNET_ERR_FULL:
        return JUNQ_ERR_AGAIN;
    case JNET_ERR_AGAIN:
        return JUNQ_ERR_AGAIN;
    case JNET_ERR_TIMEOUT:
        return JUNQ_ERR_TIMEOUT;
    case JNET_ERR_NO_ROUTE:
        return JUNQ_ERR_NO_ROUTE;
    case JNET_ERR_PROTOCOL:
        return JUNQ_ERR_INVALID;
    case JNET_ERR_UNSUPPORTED:
        return JUNQ_ERR_UNSUPPORTED;
    case JNET_ERR_AUTH:
        return JUNQ_ERR_CRYPTO;
    case JNET_ERR_LIMIT:
        return JUNQ_ERR_LIMIT;
    case JNET_ERR_IO:
        return JUNQ_ERR_IO;
    default:
        return JUNQ_ERR_STATE;
    }
}

static uint32_t junq_jnet_to_map_flags(junq_role_flags roles)
{
    uint32_t flags = 0u;

    if ((roles & JUNQ_ROLE_CLIENT) != 0u) {
        flags |= JNET_MAP_FLAG_CLIENT;
    }
    if ((roles & JUNQ_ROLE_FEDERATION) != 0u) {
        flags |= JNET_MAP_FLAG_FEDERATION;
    }
    if ((roles & JUNQ_ROLE_RELAY) != 0u) {
        flags |= JNET_MAP_FLAG_RELAY;
    }
    if ((roles & JUNQ_ROLE_STORAGE) != 0u) {
        flags |= JNET_MAP_FLAG_STORAGE;
    }
    if ((roles & JUNQ_ROLE_BEACON) != 0u) {
        flags |= JNET_MAP_FLAG_BEACON;
    }
    return flags;
}

static junq_role_flags junq_jnet_from_map_flags(uint32_t flags)
{
    junq_role_flags roles = JUNQ_ROLE_NONE;

    if ((flags & JNET_MAP_FLAG_CLIENT) != 0u) {
        roles |= JUNQ_ROLE_CLIENT;
    }
    if ((flags & JNET_MAP_FLAG_FEDERATION) != 0u) {
        roles |= JUNQ_ROLE_FEDERATION;
    }
    if ((flags & JNET_MAP_FLAG_RELAY) != 0u) {
        roles |= JUNQ_ROLE_RELAY;
    }
    if ((flags & JNET_MAP_FLAG_STORAGE) != 0u) {
        roles |= JUNQ_ROLE_STORAGE;
    }
    if ((flags & JNET_MAP_FLAG_BEACON) != 0u) {
        roles |= JUNQ_ROLE_BEACON;
    }
    return roles;
}

static void junq_jnet_copy_id(junq_node_id *dst, const jnet_node_id *src)
{
    memcpy(dst->bytes, src->bytes, JUNQ_NODE_ID_SIZE);
}

static void junq_jnet_to_id(jnet_node_id *dst, const junq_node_id *src)
{
    memcpy(dst->bytes, src->bytes, JUNQ_NODE_ID_SIZE);
}

static junq_status junq_jnet_enqueue(junq_jnet_adapter *adapter,
                                     const jnet_node_id *dst, uint16_t channel,
                                     const uint8_t *data, size_t len)
{
    junq_jnet_msg *slot;

    if (adapter->out_count >= JUNQ_MAX_QUEUE) {
        return JUNQ_ERR_AGAIN;
    }
    slot = &adapter->out_queue[(adapter->out_head + adapter->out_count) %
                               JUNQ_MAX_QUEUE];
    slot->dst = *dst;
    slot->channel = channel;
    slot->len = len;
    if (len != 0u) {
        memcpy(slot->data, data, len);
    }
    adapter->out_count++;
    return JUNQ_OK;
}

static void junq_jnet_flush(junq_jnet_adapter *adapter)
{
    while (adapter->out_count != 0u) {
        junq_jnet_msg *msg = &adapter->out_queue[adapter->out_head];
        jnet_status status;

        status = jnet_node_send_channel(adapter->node, &msg->dst,
                                        (jnet_channel)msg->channel, msg->data,
                                        msg->len);
        if (status == JNET_ERR_AGAIN || status == JNET_ERR_FULL) {
            break;
        }
        if (status != JNET_OK) {
            adapter->dropped++;
        }
        adapter->out_head = (adapter->out_head + 1u) % JUNQ_MAX_QUEUE;
        adapter->out_count--;
    }
}

static void junq_jnet_on_channel(void *ctx, const jnet_node_id *src,
                                 jnet_channel channel, const uint8_t *data,
                                 size_t len)
{
    junq_jnet_adapter *adapter = (junq_jnet_adapter *)ctx;

    adapter->in_callback = 1;
    if (src != NULL && data != NULL && len <= JUNQ_MAX_DATAGRAM &&
        adapter->recv_cb != NULL) {
        junq_node_id source;

        junq_jnet_copy_id(&source, src);
        adapter->recv_cb(adapter->recv_ctx, &source, (uint32_t)channel, data,
                         len);
    } else {
        adapter->dropped++;
    }
    adapter->in_callback = 0;
}

static junq_status junq_jnet_send(void *ctx, const junq_node_id *dst,
                                  uint32_t channel, const uint8_t *data,
                                  size_t len)
{
    junq_jnet_adapter *adapter = (junq_jnet_adapter *)ctx;
    jnet_node_id target;

    if (adapter == NULL || dst == NULL) {
        return JUNQ_ERR_INVALID;
    }
    if (len != 0u && data == NULL) {
        return JUNQ_ERR_INVALID;
    }
    if (len > JUNQ_MAX_DATAGRAM) {
        return JUNQ_ERR_LIMIT;
    }
    if (channel == 0u || channel > 0xFFFFu) {
        return JUNQ_ERR_INVALID;
    }
    junq_jnet_to_id(&target, dst);

    if (adapter->in_callback != 0) {
        if (!jnet_node_has_route(adapter->node, &target) &&
            !jnet_node_session_is_established(adapter->node, &target)) {
            return JUNQ_ERR_NO_ROUTE;
        }
        return junq_jnet_enqueue(adapter, &target, (uint16_t)channel, data,
                                 len);
    }

    return junq_jnet_map_status(jnet_node_send_channel(
        adapter->node, &target, (jnet_channel)channel, data, len));
}

static junq_status junq_jnet_set_recv(void *ctx, junq_transport_recv_fn cb,
                                      void *cb_ctx)
{
    junq_jnet_adapter *adapter = (junq_jnet_adapter *)ctx;

    if (adapter == NULL) {
        return JUNQ_ERR_INVALID;
    }
    adapter->recv_cb = cb;
    adapter->recv_ctx = cb_ctx;
    return JUNQ_OK;
}

static size_t junq_jnet_map_snapshot(void *ctx, junq_map_entry *out,
                                     size_t max)
{
    junq_jnet_adapter *adapter = (junq_jnet_adapter *)ctx;
    jnet_map_entry raw[JUNQ_MAX_PEERS];
    size_t total;
    size_t count;
    size_t i;

    if (adapter == NULL || out == NULL || max == 0u) {
        return 0u;
    }
    total = jnet_node_map_snapshot(adapter->node, raw, JUNQ_MAX_PEERS);
    count = total;
    if (count > max) {
        count = max;
    }
    if (count > JUNQ_MAX_PEERS) {
        count = JUNQ_MAX_PEERS;
    }

    for (i = 0u; i < count; i++) {
        size_t coords_len = raw[i].coords_len;

        if (coords_len > JUNQ_MAX_COORDS) {
            coords_len = JUNQ_MAX_COORDS;
        }
        memset(&out[i], 0, sizeof(out[i]));
        junq_jnet_copy_id(&out[i].node_id, &raw[i].id);
        junq_jnet_copy_id(&out[i].parent, &raw[i].parent);
        junq_jnet_copy_id(&out[i].root, &raw[i].root);
        memcpy(out[i].ipv6, raw[i].ipv6, sizeof(out[i].ipv6));
        if (coords_len != 0u) {
            memcpy(out[i].coords, raw[i].coords,
                   coords_len * sizeof(out[i].coords[0]));
        }
        out[i].coords_len = coords_len;
        out[i].latency_ms = raw[i].latency_ms;
        out[i].flags = junq_jnet_from_map_flags(raw[i].flags);
        out[i].last_seen_ms = raw[i].last_seen_ms;
    }
    return count;
}

static junq_status junq_jnet_poll(void *ctx, uint64_t now_ms, unsigned budget)
{
    junq_jnet_adapter *adapter = (junq_jnet_adapter *)ctx;
    unsigned i;
    jnet_status status;

    if (adapter == NULL) {
        return JUNQ_ERR_INVALID;
    }
    if (adapter->in_poll != 0) {
        return JUNQ_ERR_BUSY;
    }

    adapter->in_poll = 1;
    status = jnet_node_tick(adapter->node, (jnet_time_ms)now_ms);
    if (status != JNET_OK) {
        adapter->in_poll = 0;
        return junq_jnet_map_status(status);
    }

    for (i = 0u; i < budget; i++) {
        status = jnet_reactor_run_once(adapter->reactor, 0);
        junq_jnet_flush(adapter);
        if (status != JNET_OK) {
            adapter->in_poll = 0;
            return junq_jnet_map_status(status);
        }
    }
    junq_jnet_flush(adapter);
    adapter->in_poll = 0;
    return JUNQ_OK;
}

static const junq_node_id *junq_jnet_local_id(void *ctx)
{
    const junq_jnet_adapter *adapter = (const junq_jnet_adapter *)ctx;

    if (adapter == NULL) {
        return NULL;
    }
    return &adapter->local_id;
}

static void junq_jnet_destroy(void *ctx)
{
    junq_jnet_adapter *adapter = (junq_jnet_adapter *)ctx;

    if (adapter == NULL) {
        return;
    }
    if (adapter->node != NULL) {
        jnet_node_destroy(adapter->node);
        adapter->node = NULL;
    }
    if (adapter->reactor != NULL) {
        jnet_reactor_destroy(adapter->reactor);
        adapter->reactor = NULL;
    }
    jnet_identity_clear(&adapter->identity);
    free(adapter);
}

static junq_status junq_jnet_add_peer(void *ctx, const char *host,
                                      uint16_t port)
{
    junq_jnet_adapter *adapter = (junq_jnet_adapter *)ctx;

    if (adapter == NULL || adapter->node == NULL || host == NULL ||
        port == 0u) {
        return JUNQ_ERR_INVALID;
    }
    return junq_jnet_map_status(jnet_node_add_peer(adapter->node, host,
                                                  port));
}

static junq_status junq_jnet_remove_peer(void *ctx,
                                         const junq_node_id *node_id)
{
    junq_jnet_adapter *adapter = (junq_jnet_adapter *)ctx;
    jnet_node_id target;

    if (adapter == NULL || adapter->node == NULL || node_id == NULL) {
        return JUNQ_ERR_INVALID;
    }
    junq_jnet_to_id(&target, node_id);
    return junq_jnet_map_status(
        jnet_node_remove_peer_id(adapter->node, &target));
}

static size_t junq_jnet_peer_list(void *ctx, junq_peer_info *out, size_t max)
{
    junq_jnet_adapter *adapter = (junq_jnet_adapter *)ctx;
    size_t total;
    size_t count;
    size_t i;

    if (adapter == NULL || adapter->node == NULL || out == NULL || max == 0u) {
        return 0u;
    }
    total = jnet_node_peer_stats_count(adapter->node);
    count = total < max ? total : max;
    for (i = 0u; i < count; i++) {
        jnet_node_peer_stats stats;

        memset(&stats, 0, sizeof(stats));
        if (jnet_node_peer_stats_get(adapter->node, i, &stats) != JNET_OK) {
            break;
        }
        memset(&out[i], 0, sizeof(out[i]));
        junq_jnet_copy_id(&out[i].node_id, &stats.id);
        out[i].rtt_ms = stats.rtt_ms;
        out[i].up = stats.up ? 1 : 0;
    }
    return count;
}

static const junq_transport_ops junq_jnet_ops = {
    .send = junq_jnet_send,
    .set_recv = junq_jnet_set_recv,
    .map_snapshot = junq_jnet_map_snapshot,
    .poll = junq_jnet_poll,
    .local_id = junq_jnet_local_id,
    .add_peer = junq_jnet_add_peer,
    .remove_peer = junq_jnet_remove_peer,
    .peer_list = junq_jnet_peer_list,
    .destroy = junq_jnet_destroy
};

static jnet_transport_kind junq_jnet_transport_from_env(void)
{
    const char *value = getenv("JUNQ_TRANSPORT");

    if (value == NULL || value[0] == '\0' || strcmp(value, "tcp") == 0) {
        return JNET_TRANSPORT_TCP;
    }
    if (strcmp(value, "tls") == 0 && jnet_transport_has_tls()) {
        return JNET_TRANSPORT_TLS;
    }
    if (strcmp(value, "udp") == 0) {
        return JNET_TRANSPORT_UDP;
    }
    if (strcmp(value, "quic") == 0 && jnet_transport_has_quic()) {
        return JNET_TRANSPORT_QUIC;
    }
    return JNET_TRANSPORT_TCP;
}

void junq_jnet_options_init(junq_jnet_options *options)
{
    if (options == NULL) {
        return;
    }
    memset(options, 0, sizeof(*options));
    options->roles = JUNQ_ROLE_CLIENT;
    options->transport = junq_jnet_transport_from_env();
}

junq_transport *junq_transport_jnet_new(const junq_jnet_options *options)
{
    junq_jnet_adapter *adapter;
    junq_transport *handle;
    jnet_node_config config;
    jnet_reactor_config reactor_config;
    const jnet_node_id *local_id;
    size_t i;

    if (options == NULL) {
        return NULL;
    }
    if (options->peer_count > JUNQ_MAX_PEERS ||
        (options->peer_count != 0u && options->peers == NULL)) {
        return NULL;
    }
    if (junq_roles_validate_client(options->roles) != JUNQ_OK &&
        junq_roles_validate_service(options->roles) != JUNQ_OK) {
        return NULL;
    }
    if (options->listen == 0 && options->listen_port != 0u) {
        return NULL;
    }
    if (jnet_transport_ops_for(options->transport) == NULL) {
        return NULL;
    }

    adapter = (junq_jnet_adapter *)calloc(1u, sizeof(*adapter));
    if (adapter == NULL) {
        return NULL;
    }
    handle = (junq_transport *)calloc(1u, sizeof(*handle));
    if (handle == NULL) {
        free(adapter);
        return NULL;
    }
    adapter->handle = handle;
    adapter->roles = options->roles;
    handle->ops = &junq_jnet_ops;
    handle->ctx = adapter;

    if (jnet_net_init() != JNET_OK || jnet_crypto_init() != JNET_OK) {
        goto fail;
    }

    if (options->identity != NULL) {
        adapter->identity = *options->identity;
    } else {
        jnet_identity_config identity_config = jnet_identity_config_default();

        if (jnet_identity_generate(&adapter->identity, &identity_config) !=
            JNET_OK) {
            goto fail;
        }
    }

    reactor_config = jnet_reactor_config_default();
    if (jnet_reactor_create(&reactor_config, &adapter->reactor) != JNET_OK) {
        goto fail;
    }

    config = jnet_node_config_default(&adapter->identity);
    config.reactor = adapter->reactor;
    config.transport = options->transport;
    config.ctx = adapter;
    config.on_channel_message = junq_jnet_on_channel;
    config.bind_any = (options->bind_any != 0) ? 1u : 0u;
    if (options->use_mesh_routing != 0) {
        config.routing = JNET_NODE_ROUTING_MESH;
    }
    /* Keep route convergence snappy for interactive messenger sessions. */
    config.announce_interval_ms = 1000;
    if (adapter->identity.pq_sig_alg == JNET_ALG_NONE) {
        config.kem_alg = JNET_ALG_KEM_X25519;
    }
    if (jnet_node_create(&config, &adapter->node) != JNET_OK) {
        goto fail;
    }

    local_id = jnet_node_local_id(adapter->node);
    if (local_id == NULL) {
        goto fail;
    }
    junq_jnet_copy_id(&adapter->local_id, local_id);
    if (jnet_node_set_map_flags(adapter->node, local_id,
                                junq_jnet_to_map_flags(options->roles)) !=
        JNET_OK) {
        goto fail;
    }

    if (options->listen != 0) {
        uint16_t bound = 0u;

        if (jnet_node_listen(adapter->node, options->listen_port, &bound) !=
            JNET_OK) {
            goto fail;
        }
        adapter->bound_port = bound;
    }

    for (i = 0u; i < options->peer_count; i++) {
        if (options->peers[i].host == NULL ||
            options->peers[i].port == 0u ||
            jnet_node_connect(adapter->node, options->peers[i].host,
                              options->peers[i].port) != JNET_OK) {
            goto fail;
        }
    }

    return handle;

fail:
    if (adapter->node != NULL) {
        jnet_node_destroy(adapter->node);
        adapter->node = NULL;
    }
    if (adapter->reactor != NULL) {
        jnet_reactor_destroy(adapter->reactor);
        adapter->reactor = NULL;
    }
    jnet_identity_clear(&adapter->identity);
    free(handle);
    free(adapter);
    return NULL;
}

uint16_t junq_transport_jnet_bound_port(const junq_transport *transport)
{
    const junq_jnet_adapter *adapter;

    if (transport == NULL || transport->ops != &junq_jnet_ops ||
        transport->ctx == NULL) {
        return 0u;
    }
    adapter = (const junq_jnet_adapter *)transport->ctx;
    return adapter->bound_port;
}
