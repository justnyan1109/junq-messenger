#include "junq/transport.h"

#include <stdlib.h>

#include "transport/transport_internal.h"

junq_status junq_transport_send(junq_transport *transport,
                                const junq_node_id *dst, uint32_t channel,
                                const uint8_t *data, size_t len)
{
    if (transport == NULL || transport->ops == NULL ||
        transport->ops->send == NULL || dst == NULL) {
        return JUNQ_ERR_INVALID;
    }
    if (len != 0u && data == NULL) {
        return JUNQ_ERR_INVALID;
    }
    if (len > JUNQ_MAX_DATAGRAM) {
        return JUNQ_ERR_LIMIT;
    }
    return transport->ops->send(transport->ctx, dst, channel, data, len);
}

junq_status junq_transport_set_recv(junq_transport *transport,
                                    junq_transport_recv_fn cb, void *cb_ctx)
{
    if (transport == NULL || transport->ops == NULL ||
        transport->ops->set_recv == NULL) {
        return JUNQ_ERR_INVALID;
    }
    return transport->ops->set_recv(transport->ctx, cb, cb_ctx);
}

size_t junq_transport_map_snapshot(junq_transport *transport,
                                   junq_map_entry *out, size_t max)
{
    if (transport == NULL || transport->ops == NULL ||
        transport->ops->map_snapshot == NULL) {
        return 0u;
    }
    if (max != 0u && out == NULL) {
        return 0u;
    }
    return transport->ops->map_snapshot(transport->ctx, out, max);
}

junq_status junq_transport_poll(junq_transport *transport, uint64_t now_ms,
                                unsigned budget)
{
    if (transport == NULL || transport->ops == NULL ||
        transport->ops->poll == NULL) {
        return JUNQ_ERR_INVALID;
    }
    return transport->ops->poll(transport->ctx, now_ms, budget);
}

const junq_node_id *junq_transport_local_id(const junq_transport *transport)
{
    if (transport == NULL || transport->ops == NULL ||
        transport->ops->local_id == NULL) {
        return NULL;
    }
    return transport->ops->local_id(transport->ctx);
}

junq_status junq_transport_add_peer(junq_transport *transport,
                                    const char *host, uint16_t port)
{
    if (transport == NULL || transport->ops == NULL || host == NULL ||
        port == 0u) {
        return JUNQ_ERR_INVALID;
    }
    if (transport->ops->add_peer == NULL) {
        return JUNQ_ERR_UNSUPPORTED;
    }
    return transport->ops->add_peer(transport->ctx, host, port);
}

junq_status junq_transport_remove_peer(junq_transport *transport,
                                       const junq_node_id *node_id)
{
    if (transport == NULL || transport->ops == NULL || node_id == NULL) {
        return JUNQ_ERR_INVALID;
    }
    if (transport->ops->remove_peer == NULL) {
        return JUNQ_ERR_UNSUPPORTED;
    }
    return transport->ops->remove_peer(transport->ctx, node_id);
}

size_t junq_transport_peer_list(junq_transport *transport,
                                junq_peer_info *out, size_t max)
{
    if (transport == NULL || transport->ops == NULL ||
        transport->ops->peer_list == NULL ||
        (max != 0u && out == NULL)) {
        return 0u;
    }
    return transport->ops->peer_list(transport->ctx, out, max);
}

void junq_transport_destroy(junq_transport *transport)
{
    if (transport == NULL) {
        return;
    }
    if (transport->ops != NULL && transport->ops->destroy != NULL) {
        transport->ops->destroy(transport->ctx);
    }
    free(transport);
}
