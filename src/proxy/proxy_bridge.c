#include "junq/proxy_bridge.h"

#include <stdlib.h>
#include <string.h>

#include "circuit/circuit_wire.h"

#define JUNQ_PROXY_BRIDGE_MAX_SESSIONS 64u

typedef struct junq_proxy_bridge_slot {
    junq_proxy_session_info session;
    uint8_t circuit_id[JUNQ_CIRCUIT_ID_SIZE];
    uint64_t last_used_ms;
    int used;
} junq_proxy_bridge_slot;

struct junq_proxy_bridge {
    junq_proxy_registry registry;
    junq_proxy_bridge_slot slots[JUNQ_PROXY_BRIDGE_MAX_SESSIONS];
    junq_proxy_bridge_send_fn send;
    void *ctx;
};

junq_proxy_bridge *junq_proxy_bridge_new(
    const junq_proxy_bridge_config *config)
{
    junq_proxy_bridge *bridge;

    if (config == NULL || config->send == NULL) {
        return NULL;
    }
    bridge = (junq_proxy_bridge *)calloc(1u, sizeof(*bridge));
    if (bridge == NULL) {
        return NULL;
    }
    junq_proxy_registry_init(&bridge->registry);
    bridge->send = config->send;
    bridge->ctx = config->ctx;
    return bridge;
}

void junq_proxy_bridge_free(junq_proxy_bridge *bridge)
{
    if (bridge != NULL) {
        memset(bridge, 0, sizeof(*bridge));
        free(bridge);
    }
}

junq_proxy_registry *junq_proxy_bridge_registry(junq_proxy_bridge *bridge)
{
    return (bridge != NULL) ? &bridge->registry : NULL;
}

static junq_proxy_bridge_slot *bridge_find_slot(
    junq_proxy_bridge *bridge, const uint8_t circuit_id[JUNQ_CIRCUIT_ID_SIZE],
    uint32_t stream_id)
{
    size_t i;

    for (i = 0u; i < JUNQ_PROXY_BRIDGE_MAX_SESSIONS; i++) {
        junq_proxy_bridge_slot *slot = &bridge->slots[i];

        if (slot->used &&
            memcmp(slot->circuit_id, circuit_id, JUNQ_CIRCUIT_ID_SIZE) == 0 &&
            slot->session.stream_id == stream_id) {
            return slot;
        }
    }
    return NULL;
}

static junq_proxy_bridge_slot *bridge_alloc_slot(
    junq_proxy_bridge *bridge, const uint8_t circuit_id[JUNQ_CIRCUIT_ID_SIZE],
    uint32_t stream_id)
{
    junq_proxy_bridge_slot *slot;
    size_t i;

    slot = bridge_find_slot(bridge, circuit_id, stream_id);
    if (slot != NULL) {
        return slot;
    }
    for (i = 0u; i < JUNQ_PROXY_BRIDGE_MAX_SESSIONS; i++) {
        if (!bridge->slots[i].used) {
            return &bridge->slots[i];
        }
    }
    /* Evict the least recently used session. */
    slot = &bridge->slots[0];
    for (i = 1u; i < JUNQ_PROXY_BRIDGE_MAX_SESSIONS; i++) {
        if (bridge->slots[i].last_used_ms < slot->last_used_ms) {
            slot = &bridge->slots[i];
        }
    }
    return slot;
}

junq_status junq_proxy_bridge_on_proxy_frame(
    void *ctx, const junq_node_id *prev_hop,
    const uint8_t circuit_id[16], const uint8_t *frame_bytes, size_t len,
    uint64_t now_ms)
{
    junq_proxy_bridge *bridge = (junq_proxy_bridge *)ctx;
    junq_proxy_frame frame;
    size_t consumed = 0u;
    junq_status status;

    (void)prev_hop;
    if (bridge == NULL || frame_bytes == NULL || len == 0u) {
        return JUNQ_ERR_INVALID;
    }
    if (junq_proxy_frame_decode(frame_bytes, len, &frame, &consumed) !=
        JUNQ_OK) {
        return JUNQ_ERR_INVALID;
    }
    if (frame.type == (uint8_t)JUNQ_PROXY_FRAME_COVER) {
        return JUNQ_OK;
    }
    if (circuit_id == NULL) {
        return JUNQ_ERR_STATE;
    }
    if (frame.type == (uint8_t)JUNQ_PROXY_FRAME_OPEN) {
        junq_proxy_session_info session;
        junq_proxy_bridge_slot *slot;

        status = junq_proxy_open_session(&frame, &session);
        if (status != JUNQ_OK) {
            return status;
        }
        slot = bridge_alloc_slot(bridge, circuit_id, frame.stream_id);
        memset(slot, 0, sizeof(*slot));
        slot->used = 1;
        slot->session = session;
        memcpy(slot->circuit_id, circuit_id, JUNQ_CIRCUIT_ID_SIZE);
        slot->last_used_ms = now_ms;
        return JUNQ_OK;
    }
    {
        junq_proxy_bridge_slot *slot =
            bridge_find_slot(bridge, circuit_id, frame.stream_id);

        if (slot == NULL) {
            return JUNQ_ERR_STATE;
        }
        slot->last_used_ms = now_ms;
        return junq_proxy_registry_dispatch(&bridge->registry, &slot->session,
                                            &frame, now_ms);
    }
}

junq_status junq_proxy_bridge_send_reply(
    void *ctx, const junq_proxy_session_info *session,
    const uint8_t *frame_bytes, size_t len, uint64_t now_ms)
{
    junq_proxy_bridge *bridge = (junq_proxy_bridge *)ctx;
    size_t i;

    if (bridge == NULL || session == NULL || frame_bytes == NULL ||
        len == 0u || bridge->send == NULL) {
        return JUNQ_ERR_STATE;
    }
    for (i = 0u; i < JUNQ_PROXY_BRIDGE_MAX_SESSIONS; i++) {
        junq_proxy_bridge_slot *slot = &bridge->slots[i];

        if (slot->used && &slot->session == session) {
            return bridge->send(bridge->ctx, slot->circuit_id, frame_bytes,
                                len, now_ms);
        }
    }
    return JUNQ_ERR_STATE;
}
