#include "junq/transport.h"

#include <stdlib.h>
#include <string.h>

#include "transport/transport_internal.h"

typedef struct junq_loopback_msg {
    junq_node_id src;
    uint32_t channel;
    size_t len;
    uint8_t data[JUNQ_MAX_DATAGRAM];
} junq_loopback_msg;

typedef struct junq_loopback_endpoint junq_loopback_endpoint;

struct junq_loopback_net {
    junq_loopback_endpoint *nodes[JUNQ_MAX_PEERS];
    size_t count;
    size_t capacity;
};

struct junq_loopback_endpoint {
    junq_loopback_net *net;
    junq_transport *handle;
    junq_node_id id;
    junq_role_flags roles;
    junq_transport_recv_fn recv_cb;
    void *recv_ctx;
    int in_poll;
    uint64_t last_seen_ms;
    size_t head;
    size_t count;
    junq_loopback_msg queue[JUNQ_MAX_QUEUE];
};

static junq_loopback_endpoint *
junq_loopback_find(const junq_loopback_net *net, const junq_node_id *id)
{
    size_t i;

    for (i = 0u; i < net->count; i++) {
        if (junq_node_id_equal(&net->nodes[i]->id, id)) {
            return net->nodes[i];
        }
    }
    return NULL;
}

static junq_status junq_loopback_send(void *ctx, const junq_node_id *dst,
                                      uint32_t channel, const uint8_t *data,
                                      size_t len)
{
    junq_loopback_endpoint *src = (junq_loopback_endpoint *)ctx;
    junq_loopback_endpoint *target;
    junq_loopback_msg *slot;

    if (src == NULL || src->net == NULL || dst == NULL) {
        return JUNQ_ERR_INVALID;
    }
    if (len > JUNQ_MAX_DATAGRAM || (len != 0u && data == NULL)) {
        return (len > JUNQ_MAX_DATAGRAM) ? JUNQ_ERR_LIMIT
                                         : JUNQ_ERR_INVALID;
    }

    target = junq_loopback_find(src->net, dst);
    if (target == NULL) {
        return JUNQ_ERR_NO_ROUTE;
    }
    if (target->count >= JUNQ_MAX_QUEUE) {
        return JUNQ_ERR_AGAIN;
    }

    slot = &target->queue[(target->head + target->count) % JUNQ_MAX_QUEUE];
    slot->src = src->id;
    slot->channel = channel;
    slot->len = len;
    if (len != 0u) {
        memcpy(slot->data, data, len);
    }
    target->count++;
    return JUNQ_OK;
}

static junq_status junq_loopback_set_recv(void *ctx,
                                          junq_transport_recv_fn cb,
                                          void *cb_ctx)
{
    junq_loopback_endpoint *endpoint = (junq_loopback_endpoint *)ctx;

    if (endpoint == NULL) {
        return JUNQ_ERR_INVALID;
    }
    endpoint->recv_cb = cb;
    endpoint->recv_ctx = cb_ctx;
    return JUNQ_OK;
}

static size_t junq_loopback_map_snapshot(void *ctx, junq_map_entry *out,
                                         size_t max)
{
    junq_loopback_endpoint *endpoint = (junq_loopback_endpoint *)ctx;
    size_t count;
    size_t i;

    if (endpoint == NULL || endpoint->net == NULL) {
        return 0u;
    }
    if (max != 0u && out == NULL) {
        return 0u;
    }

    count = endpoint->net->count;
    if (count > max) {
        count = max;
    }
    for (i = 0u; i < count; i++) {
        const junq_loopback_endpoint *node = endpoint->net->nodes[i];

        memset(&out[i], 0, sizeof(out[i]));
        out[i].node_id = node->id;
        out[i].flags = node->roles;
        out[i].last_seen_ms = node->last_seen_ms;
        out[i].coords_len = 0u;
    }
    return count;
}

static junq_status junq_loopback_poll(void *ctx, uint64_t now_ms,
                                      unsigned budget)
{
    junq_loopback_endpoint *endpoint = (junq_loopback_endpoint *)ctx;
    junq_loopback_msg msg;
    unsigned delivered = 0u;

    if (endpoint == NULL) {
        return JUNQ_ERR_INVALID;
    }
    if (endpoint->recv_cb == NULL) {
        return JUNQ_ERR_STATE;
    }
    if (endpoint->in_poll != 0) {
        return JUNQ_ERR_BUSY;
    }

    endpoint->in_poll = 1;
    endpoint->last_seen_ms = now_ms;
    while (delivered < budget && endpoint->count != 0u) {
        msg = endpoint->queue[endpoint->head];
        endpoint->head = (endpoint->head + 1u) % JUNQ_MAX_QUEUE;
        endpoint->count--;

        endpoint->recv_cb(endpoint->recv_ctx, &msg.src, msg.channel,
                          msg.data, msg.len);
        delivered++;
    }
    endpoint->in_poll = 0;
    return JUNQ_OK;
}

static const junq_node_id *junq_loopback_local_id(void *ctx)
{
    const junq_loopback_endpoint *endpoint =
        (const junq_loopback_endpoint *)ctx;

    if (endpoint == NULL) {
        return NULL;
    }
    return &endpoint->id;
}

static void junq_loopback_destroy(void *ctx)
{
    junq_loopback_endpoint *endpoint = (junq_loopback_endpoint *)ctx;
    size_t i;

    if (endpoint == NULL) {
        return;
    }
    if (endpoint->net != NULL) {
        for (i = 0u; i < endpoint->net->count; i++) {
            if (endpoint->net->nodes[i] == endpoint) {
                endpoint->net->nodes[i] =
                    endpoint->net->nodes[endpoint->net->count - 1u];
                endpoint->net->count--;
                break;
            }
        }
    }
    free(endpoint);
}

static const junq_transport_ops junq_loopback_ops = {
    .send = junq_loopback_send,
    .set_recv = junq_loopback_set_recv,
    .map_snapshot = junq_loopback_map_snapshot,
    .poll = junq_loopback_poll,
    .local_id = junq_loopback_local_id,
    .destroy = junq_loopback_destroy
};

junq_loopback_net *junq_loopback_net_new(size_t max_nodes)
{
    junq_loopback_net *net;

    if (max_nodes == 0u || max_nodes > JUNQ_MAX_PEERS) {
        return NULL;
    }
    net = (junq_loopback_net *)calloc(1u, sizeof(*net));
    if (net == NULL) {
        return NULL;
    }
    net->capacity = max_nodes;
    return net;
}

void junq_loopback_net_free(junq_loopback_net *net)
{
    free(net);
}

junq_transport *junq_loopback_transport_new(junq_loopback_net *net,
                                            const junq_node_id *id,
                                            junq_role_flags roles)
{
    junq_loopback_endpoint *endpoint;
    junq_transport *handle;

    if (net == NULL || id == NULL || junq_node_id_is_zero(id)) {
        return NULL;
    }
    if (net->count >= net->capacity) {
        return NULL;
    }
    if (junq_loopback_find(net, id) != NULL) {
        return NULL;
    }
    if (junq_roles_validate_client(roles) != JUNQ_OK &&
        junq_roles_validate_service(roles) != JUNQ_OK) {
        return NULL;
    }

    endpoint = (junq_loopback_endpoint *)calloc(1u, sizeof(*endpoint));
    if (endpoint == NULL) {
        return NULL;
    }
    handle = (junq_transport *)calloc(1u, sizeof(*handle));
    if (handle == NULL) {
        free(endpoint);
        return NULL;
    }

    endpoint->net = net;
    endpoint->handle = handle;
    endpoint->id = *id;
    endpoint->roles = roles;
    handle->ops = &junq_loopback_ops;
    handle->ctx = endpoint;

    net->nodes[net->count] = endpoint;
    net->count++;
    return handle;
}
