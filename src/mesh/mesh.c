#include "junq/mesh.h"

#include <stdlib.h>
#include <string.h>

#include "junq/crypto.h"
#include "junq/envelope.h"
#include "junq/onion.h"
#include "junq/policy.h"
#include "transport/transport_internal.h"

#define JUNQ_MESH_MAP_SCAN 64u
#define JUNQ_MESH_MAX_CELLS_PER_TICK 16u

typedef struct junq_mesh_peer {
    int used;
    int bootstrap;
    int active;    /* confirmed service peer: constant traffic applies */
    int reachable; /* seen in service map, bootstrap or transport map */
    int neighbor;  /* selected sparse overlay neighbour */
    junq_node_id node_id;
    size_t queue_head;
    size_t queue_count;
    uint32_t queue_channel[JUNQ_MESH_MAX_QUEUE];
    size_t queue_len[JUNQ_MESH_MAX_QUEUE];
    uint8_t queue_data[JUNQ_MESH_MAX_QUEUE][JUNQ_MESH_MAX_CELL_SIZE];
} junq_mesh_peer;

struct junq_mesh {
    junq_transport *underlying;
    junq_transport *handle;
    junq_service *service;
    junq_transport_recv_fn recv_cb;
    void *recv_ctx;
    uint64_t tick_ms;
    uint64_t descriptor_interval_ms;
    uint32_t cells_per_peer;
    uint32_t neighbor_count;
    uint32_t cell_size;
    int descriptor_sync_enabled;
    int constant_traffic_enabled;
    uint64_t next_tick_ms;
    uint64_t next_descriptor_ms;
    junq_mesh_stats stats;
    junq_mesh_peer peers[JUNQ_MESH_MAX_PEERS];
};

static junq_status junq_mesh_transport_send_impl(junq_mesh *mesh,
                                                 const junq_node_id *dst,
                                                 uint32_t channel,
                                                 const uint8_t *data,
                                                 size_t len);

static void junq_mesh_underlying_recv(void *ctx, const junq_node_id *src,
                                      uint32_t channel, const uint8_t *data,
                                      size_t len)
{
    junq_mesh *mesh = (junq_mesh *)ctx;

    if (mesh != NULL && mesh->recv_cb != NULL) {
        mesh->recv_cb(mesh->recv_ctx, src, channel, data, len);
    }
}

static junq_mesh_peer *junq_mesh_peer_find(junq_mesh *mesh,
                                           const junq_node_id *id)
{
    size_t i;

    for (i = 0u; i < JUNQ_MESH_MAX_PEERS; i++) {
        if (mesh->peers[i].used &&
            junq_node_id_equal(&mesh->peers[i].node_id, id)) {
            return &mesh->peers[i];
        }
    }
    return NULL;
}

static junq_mesh_peer *junq_mesh_peer_add(junq_mesh *mesh,
                                          const junq_node_id *id,
                                          int bootstrap)
{
    junq_mesh_peer *peer = junq_mesh_peer_find(mesh, id);
    size_t i;

    if (peer != NULL) {
        if (bootstrap) {
            peer->bootstrap = 1;
        }
        return peer;
    }
    for (i = 0u; i < JUNQ_MESH_MAX_PEERS; i++) {
        if (!mesh->peers[i].used) {
            peer = &mesh->peers[i];
            memset(peer, 0, sizeof(*peer));
            peer->used = 1;
            peer->bootstrap = bootstrap ? 1 : 0;
            peer->node_id = *id;
            return peer;
        }
    }
    return NULL;
}

static junq_status junq_mesh_transport_send(void *ctx, const junq_node_id *dst,
                                            uint32_t channel,
                                            const uint8_t *data, size_t len)
{
    return junq_mesh_transport_send_impl((junq_mesh *)ctx, dst, channel, data,
                                         len);
}

static junq_status junq_mesh_transport_set_recv(void *ctx,
                                                junq_transport_recv_fn cb,
                                                void *cb_ctx)
{
    junq_mesh *mesh = (junq_mesh *)ctx;

    if (mesh == NULL) {
        return JUNQ_ERR_INVALID;
    }
    mesh->recv_cb = cb;
    mesh->recv_ctx = cb_ctx;
    return JUNQ_OK;
}

static size_t junq_mesh_transport_map_snapshot(void *ctx,
                                               junq_map_entry *out,
                                               size_t max)
{
    junq_mesh *mesh = (junq_mesh *)ctx;

    if (mesh == NULL || mesh->underlying == NULL) {
        return 0u;
    }
    return junq_transport_map_snapshot(mesh->underlying, out, max);
}

static junq_status junq_mesh_transport_poll(void *ctx, uint64_t now_ms,
                                            unsigned budget)
{
    junq_mesh *mesh = (junq_mesh *)ctx;
    junq_status status;

    if (mesh == NULL || mesh->underlying == NULL) {
        return JUNQ_ERR_INVALID;
    }
    status = junq_transport_poll(mesh->underlying, now_ms, budget);
    if (status != JUNQ_OK) {
        return status;
    }
    return junq_mesh_tick(mesh, now_ms);
}

static const junq_node_id *junq_mesh_transport_local_id(void *ctx)
{
    junq_mesh *mesh = (junq_mesh *)ctx;

    if (mesh == NULL || mesh->underlying == NULL) {
        return NULL;
    }
    return junq_transport_local_id(mesh->underlying);
}

static const junq_transport_ops junq_mesh_transport_ops = {
    .send = junq_mesh_transport_send,
    .set_recv = junq_mesh_transport_set_recv,
    .map_snapshot = junq_mesh_transport_map_snapshot,
    .poll = junq_mesh_transport_poll,
    .local_id = junq_mesh_transport_local_id,
    .destroy = NULL
};

static junq_status junq_mesh_transport_send_impl(junq_mesh *mesh,
                                                 const junq_node_id *dst,
                                                 uint32_t channel,
                                                 const uint8_t *data,
                                                 size_t len)
{
    junq_mesh_peer *peer;

    if (mesh == NULL || mesh->underlying == NULL || dst == NULL) {
        return JUNQ_ERR_INVALID;
    }
    if (len != 0u && data == NULL) {
        return JUNQ_ERR_INVALID;
    }
    if (channel == JUNQ_CHANNEL_CELL ||
        channel == JUNQ_CHANNEL_CIRCUIT) {
        if (len > JUNQ_MESH_MAX_CELL_SIZE) {
            return JUNQ_ERR_LIMIT;
        }
        peer = junq_mesh_peer_find(mesh, dst);
        if (peer != NULL && peer->active && peer->neighbor) {
            size_t tail;

            if (peer->queue_count >= JUNQ_MESH_MAX_QUEUE) {
                mesh->stats.queue_drops++;
                return JUNQ_ERR_AGAIN;
            }
            tail = (peer->queue_head + peer->queue_count) %
                   JUNQ_MESH_MAX_QUEUE;
            peer->queue_len[tail] = len;
            peer->queue_channel[tail] = channel;
            if (len != 0u) {
                memcpy(peer->queue_data[tail], data, len);
            }
            peer->queue_count++;
            return JUNQ_OK;
        }
    }
    return junq_transport_send(mesh->underlying, dst, channel, data, len);
}

static int junq_mesh_service_role(junq_role_flags roles)
{
    return (roles & (JUNQ_ROLE_FEDERATION | JUNQ_ROLE_RELAY |
                     JUNQ_ROLE_STORAGE | JUNQ_ROLE_BEACON)) != 0u;
}

static void junq_mesh_mark_neighbor(junq_mesh *mesh,
                                    const junq_node_id *id)
{
    junq_mesh_peer *peer = junq_mesh_peer_find(mesh, id);

    if (peer != NULL && peer->active) {
        peer->neighbor = 1;
    }
}

static void junq_mesh_select_neighbors(junq_mesh *mesh,
                                       const junq_node_id *local_id)
{
    junq_node_id ids[JUNQ_MESH_MAX_PEERS + 1u];
    size_t total = 0u;
    size_t i;
    size_t j;
    size_t local_index = 0u;
    uint32_t half;

    for (i = 0u; i < JUNQ_MESH_MAX_PEERS; i++) {
        mesh->peers[i].neighbor = 0;
    }
    if (local_id == NULL) {
        return;
    }
    ids[total++] = *local_id;
    for (i = 0u; i < JUNQ_MESH_MAX_PEERS; i++) {
        if (mesh->peers[i].used && mesh->peers[i].active) {
            ids[total++] = mesh->peers[i].node_id;
        }
    }
    if (total <= 1u) {
        return;
    }
    /* Deterministic node-id ring: same view of the map gives the same cells. */
    for (i = 1u; i < total; i++) {
        junq_node_id item = ids[i];

        j = i;
        while (j > 0u &&
               memcmp(ids[j - 1u].bytes, item.bytes, JUNQ_NODE_ID_SIZE) > 0) {
            ids[j] = ids[j - 1u];
            j--;
        }
        ids[j] = item;
    }
    for (i = 0u; i < total; i++) {
        if (junq_node_id_equal(&ids[i], local_id)) {
            local_index = i;
            break;
        }
    }
    if (total <= (size_t)mesh->neighbor_count + 1u) {
        for (i = 0u; i < total; i++) {
            if (i != local_index) {
                junq_mesh_mark_neighbor(mesh, &ids[i]);
            }
        }
        return;
    }
    half = mesh->neighbor_count / 2u;
    for (i = 1u; i <= half; i++) {
        junq_mesh_mark_neighbor(mesh,
                                &ids[(local_index + total - i) % total]);
        junq_mesh_mark_neighbor(mesh, &ids[(local_index + i) % total]);
    }
    if ((mesh->neighbor_count & 1u) != 0u) {
        size_t chord = total / 2u;

        if (chord == 0u) {
            chord = 1u;
        }
        junq_mesh_mark_neighbor(mesh,
                                &ids[(local_index + chord) % total]);
    }
}

static void junq_mesh_refresh_peers(junq_mesh *mesh, uint64_t now_ms)
{
    junq_service_map_entry entries[JUNQ_MESH_MAP_SCAN];
    const junq_node_id *local_id = NULL;
    size_t count;
    size_t i;

    for (i = 0u; i < JUNQ_MESH_MAX_PEERS; i++) {
        if (mesh->peers[i].used) {
            mesh->peers[i].reachable = mesh->peers[i].bootstrap ? 1 : 0;
            mesh->peers[i].active = mesh->peers[i].bootstrap ? 1 : 0;
            mesh->peers[i].neighbor = 0;
        }
    }
    local_id = junq_transport_local_id(mesh->underlying);
    if (mesh->service != NULL) {
        count = junq_service_map_snapshot(mesh->service, now_ms, entries,
                                          JUNQ_MESH_MAP_SCAN);
        if (count > JUNQ_MESH_MAP_SCAN) {
            count = JUNQ_MESH_MAP_SCAN;
        }
        for (i = 0u; i < count; i++) {
            junq_mesh_peer *peer;

            if (entries[i].local ||
                (local_id != NULL &&
                 junq_node_id_equal(&entries[i].node_id, local_id)) ||
                !junq_mesh_service_role(entries[i].roles)) {
                continue;
            }
            peer = junq_mesh_peer_add(mesh, &entries[i].node_id, 0);
            if (peer != NULL) {
                peer->reachable = 1;
                peer->active = 1;
            }
        }
        /*
         * Also seed/refresh discovery peers from the underlying transport map
         * so quiet nodes with no service-map entries yet are found over jnet's
         * route announcements. Unknown-flag peers are descriptor-sync
         * candidates until a signed service descriptor confirms them.
         */
        {
            junq_map_entry transport_entries[JUNQ_MAX_PEERS];
            size_t transport_count = junq_transport_map_snapshot(
                mesh->underlying, transport_entries, JUNQ_MAX_PEERS);

            for (i = 0u; i < transport_count; i++) {
                junq_mesh_peer *peer;

                if (local_id != NULL &&
                    junq_node_id_equal(&transport_entries[i].node_id,
                                       local_id)) {
                    continue;
                }
                if (transport_entries[i].flags != 0u &&
                    !junq_mesh_service_role(transport_entries[i].flags)) {
                    continue;
                }
                peer = junq_mesh_peer_add(mesh,
                                          &transport_entries[i].node_id, 0);
                if (peer != NULL) {
                    peer->reachable = 1;
                    if (peer->bootstrap) {
                        peer->active = 1;
                    }
                }
            }
        }
    }
    junq_mesh_select_neighbors(mesh, local_id);
    {
        size_t neighbors = 0u;

        for (i = 0u; i < JUNQ_MESH_MAX_PEERS; i++) {
            if (mesh->peers[i].used && mesh->peers[i].active &&
                mesh->peers[i].neighbor) {
                neighbors++;
            }
        }
        mesh->stats.neighbors = neighbors;
    }
}

static void junq_mesh_sync_descriptors(junq_mesh *mesh, uint64_t now_ms)
{
    size_t i;
    size_t active = 0u;
    size_t neighbors = 0u;

    if (mesh->service == NULL) {
        return;
    }
    for (i = 0u; i < JUNQ_MESH_MAX_PEERS; i++) {
        junq_mesh_peer *peer = &mesh->peers[i];

        if (!peer->used || !peer->reachable) {
            continue;
        }
        if (peer->active) {
            active++;
            if (peer->neighbor) {
                neighbors++;
            }
        }
        /* Gossip along selected neighbours plus still-unconfirmed discovery
         * candidates; confirmed non-neighbours receive descriptors through
         * their neighbours' caches. */
        if (!peer->neighbor && !(peer->reachable && !peer->active)) {
            continue;
        }
        (void)junq_service_publish_descriptor(mesh->service, &peer->node_id,
                                              now_ms);
        (void)junq_service_forward_descriptors(mesh->service, &peer->node_id,
                                               now_ms);
    }
    mesh->stats.active_peers = active;
    mesh->stats.neighbors = neighbors;
    mesh->stats.descriptor_rounds++;
}

static int junq_mesh_build_cover(junq_mesh *mesh, junq_mesh_peer *peer,
                                 uint64_t now_ms, uint8_t *out,
                                 size_t *out_len)
{
    junq_service_descriptor descriptor;
    junq_policy policy;
    junq_onion_route route;
    junq_cell cell;
    uint8_t envelope[JUNQ_ENVELOPE_MAX_SIZE];
    size_t envelope_len;
    junq_status status;

    if (mesh->service == NULL ||
        junq_service_descriptor_get(mesh->service, &peer->node_id, now_ms,
                                    &descriptor) != JUNQ_OK) {
        return 0;
    }
    junq_policy_default(&policy);
    policy.hop_count = 1u;
    policy.cell_size = mesh->cell_size;
    if (junq_policy_validate(&policy) != JUNQ_OK) {
        return 0;
    }
    envelope_len = junq_policy_envelope_size(&policy);
    if (envelope_len == 0u || envelope_len > sizeof(envelope) ||
        envelope_len > junq_policy_max_envelope(&policy)) {
        return 0;
    }
    if (junq_random(envelope, envelope_len) != JUNQ_OK) {
        return 0;
    }
    envelope[0] = JUNQ_ENVELOPE_VERSION;
    envelope[1] = (uint8_t)policy.e2e_kem;
    envelope[2] = (uint8_t)policy.e2e_sig;
    envelope[3] = (uint8_t)JUNQ_ENVELOPE_COVER;
    memset(&route, 0, sizeof(route));
    route.hop_count = 1u;
    route.hops[0].node_id = peer->node_id;
    memcpy(route.hops[0].kem_pk, descriptor.kem_pk,
           JUNQ_HYBRID_KEM_PUBLIC_SIZE);
    route.hops[0].kem_pk_len = JUNQ_HYBRID_KEM_PUBLIC_SIZE;
    status = junq_onion_build(&route, &policy, envelope, envelope_len, NULL,
                              &cell);
    if (status != JUNQ_OK || cell.len > JUNQ_MESH_MAX_CELL_SIZE) {
        return 0;
    }
    memcpy(out, cell.bytes, cell.len);
    *out_len = cell.len;
    return 1;
}

static void junq_mesh_fallback_cover(junq_mesh *mesh, uint8_t *out,
                                     size_t *out_len)
{
    size_t len = mesh->cell_size;

    if (len > JUNQ_MESH_MAX_CELL_SIZE) {
        len = JUNQ_MESH_MAX_CELL_SIZE;
    }
    if (junq_random(out, len) != JUNQ_OK) {
        memset(out, 0, len);
    }
    *out_len = len;
}

static void junq_mesh_send_tick(junq_mesh *mesh, uint64_t now_ms)
{
    uint8_t cell[JUNQ_MESH_MAX_CELL_SIZE];
    size_t i;

    for (i = 0u; i < JUNQ_MESH_MAX_PEERS; i++) {
        junq_mesh_peer *peer = &mesh->peers[i];
        uint8_t slot_byte = 0u;
        uint32_t real_slot;

        if (!peer->used || !peer->active || !peer->neighbor) {
            continue;
        }
        (void)junq_random(&slot_byte, 1u);
        real_slot = (uint32_t)(slot_byte % mesh->cells_per_peer);
        for (uint32_t slot = 0u; slot < mesh->cells_per_peer; slot++) {
            size_t len = 0u;
            uint32_t channel = JUNQ_CHANNEL_CELL;
            int real = 0;
            junq_status status;

            if (slot == real_slot && peer->queue_count != 0u) {
                size_t head = peer->queue_head;

                len = peer->queue_len[head];
                channel = peer->queue_channel[head];
                if (len != 0u) {
                    memcpy(cell, peer->queue_data[head], len);
                }
                peer->queue_head = (head + 1u) % JUNQ_MESH_MAX_QUEUE;
                peer->queue_count--;
                real = 1;
            } else if (!junq_mesh_build_cover(mesh, peer, now_ms, cell, &len)) {
                junq_mesh_fallback_cover(mesh, cell, &len);
            }
            status = junq_transport_send(mesh->underlying, &peer->node_id,
                                         channel, cell, len);
            if (status == JUNQ_OK) {
                mesh->stats.cells_sent++;
                if (real) {
                    mesh->stats.real_sent++;
                } else {
                    mesh->stats.cover_sent++;
                }
            } else {
                mesh->stats.dropped++;
            }
        }
    }
    mesh->stats.ticks++;
}

junq_mesh *junq_mesh_new(const junq_mesh_config *config)
{
    junq_mesh *mesh;
    junq_transport *handle;
    size_t i;

    if (config == NULL || config->transport == NULL ||
        config->bootstrap_peer_count > JUNQ_MESH_MAX_PEERS ||
        (config->bootstrap_peer_count != 0u &&
         config->bootstrap_peers == NULL) ||
        config->cells_per_peer > JUNQ_MESH_MAX_CELLS_PER_TICK) {
        return NULL;
    }
    if (config->cell_size != 0u &&
        config->cell_size != JUNQ_CELL_MIN_SIZE &&
        config->cell_size != 8192u &&
        config->cell_size != JUNQ_CELL_MAX_SIZE) {
        return NULL;
    }
    if (config->neighbor_count != 0u &&
        (config->neighbor_count < 3u || config->neighbor_count > 5u)) {
        return NULL;
    }
    mesh = (junq_mesh *)calloc(1u, sizeof(*mesh));
    if (mesh == NULL) {
        return NULL;
    }
    handle = (junq_transport *)calloc(1u, sizeof(*handle));
    if (handle == NULL) {
        free(mesh);
        return NULL;
    }
    mesh->underlying = config->transport;
    mesh->tick_ms = config->tick_ms != 0u ? config->tick_ms
                                          : JUNQ_MESH_DEFAULT_TICK_MS;
    mesh->descriptor_interval_ms =
        config->descriptor_interval_ms != 0u
            ? config->descriptor_interval_ms
            : JUNQ_MESH_DEFAULT_DESCRIPTOR_INTERVAL_MS;
    mesh->cells_per_peer =
        config->cells_per_peer != 0u ? config->cells_per_peer : 1u;
    mesh->neighbor_count =
        config->neighbor_count != 0u ? config->neighbor_count : 4u;
    mesh->cell_size = config->cell_size != 0u ? config->cell_size
                                              : JUNQ_MESH_DEFAULT_CELL_SIZE;
    mesh->descriptor_sync_enabled =
        config->disable_descriptor_sync != 0u ? 0 : 1;
    mesh->constant_traffic_enabled =
        config->disable_constant_traffic != 0u ? 0 : 1;
    for (i = 0u; i < config->bootstrap_peer_count; i++) {
        if (junq_node_id_is_zero(&config->bootstrap_peers[i])) {
            free(handle);
            free(mesh);
            return NULL;
        }
        if (junq_mesh_peer_add(mesh, &config->bootstrap_peers[i], 1) == NULL) {
            free(handle);
            free(mesh);
            return NULL;
        }
    }
    handle->ops = &junq_mesh_transport_ops;
    handle->ctx = mesh;
    mesh->handle = handle;
    if (junq_transport_set_recv(mesh->underlying, junq_mesh_underlying_recv,
                                mesh) != JUNQ_OK) {
        free(handle);
        free(mesh);
        return NULL;
    }
    return mesh;
}

void junq_mesh_free(junq_mesh *mesh)
{
    if (mesh == NULL) {
        return;
    }
    if (mesh->underlying != NULL) {
        (void)junq_transport_set_recv(mesh->underlying, NULL, NULL);
    }
    free(mesh->handle);
    free(mesh);
}

junq_transport *junq_mesh_transport(junq_mesh *mesh)
{
    return mesh != NULL ? mesh->handle : NULL;
}

void junq_mesh_attach(junq_mesh *mesh, junq_service *service)
{
    if (mesh != NULL) {
        mesh->service = service;
        if (service != NULL) {
            mesh->next_descriptor_ms = 0u;
        }
    }
}

junq_status junq_mesh_tick(junq_mesh *mesh, uint64_t now_ms)
{
    uint32_t loops = 0u;

    if (mesh == NULL || mesh->underlying == NULL) {
        return JUNQ_ERR_INVALID;
    }
    junq_mesh_refresh_peers(mesh, now_ms);
    if (mesh->descriptor_sync_enabled &&
        (mesh->next_descriptor_ms == 0u || now_ms >= mesh->next_descriptor_ms)) {
        junq_mesh_sync_descriptors(mesh, now_ms);
        mesh->next_descriptor_ms = now_ms + mesh->descriptor_interval_ms;
    }
    if (mesh->service != NULL) {
        (void)junq_service_tick(mesh->service, now_ms);
    }
    if (!mesh->constant_traffic_enabled) {
        return JUNQ_OK;
    }
    if (mesh->next_tick_ms == 0u) {
        mesh->next_tick_ms = now_ms + mesh->tick_ms;
        return JUNQ_OK;
    }
    if (now_ms < mesh->next_tick_ms) {
        return JUNQ_OK;
    }
    /* Avoid a burst after a long stall. */
    if (now_ms - mesh->next_tick_ms > mesh->tick_ms * 4u) {
        mesh->next_tick_ms = now_ms;
    }
    while (now_ms >= mesh->next_tick_ms && loops < 4u) {
        junq_mesh_refresh_peers(mesh, now_ms);
        junq_mesh_send_tick(mesh, now_ms);
        mesh->next_tick_ms += mesh->tick_ms;
        loops++;
    }
    return JUNQ_OK;
}

const junq_mesh_stats *junq_mesh_stats_get(const junq_mesh *mesh)
{
    return mesh != NULL ? &mesh->stats : NULL;
}

size_t junq_mesh_peer_count(const junq_mesh *mesh)
{
    size_t count = 0u;
    size_t i;

    if (mesh == NULL) {
        return 0u;
    }
    for (i = 0u; i < JUNQ_MESH_MAX_PEERS; i++) {
        if (mesh->peers[i].used && mesh->peers[i].active) {
            count++;
        }
    }
    return count;
}

size_t junq_mesh_neighbor_count(const junq_mesh *mesh)
{
    size_t count = 0u;
    size_t i;

    if (mesh == NULL) {
        return 0u;
    }
    for (i = 0u; i < JUNQ_MESH_MAX_PEERS; i++) {
        if (mesh->peers[i].used && mesh->peers[i].active &&
            mesh->peers[i].neighbor) {
            count++;
        }
    }
    return count;
}
