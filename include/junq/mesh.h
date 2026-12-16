#ifndef JUNQ_MESH_H
#define JUNQ_MESH_H

#include <stddef.h>
#include <stdint.h>

#include "junq/node_id.h"
#include "junq/service.h"
#include "junq/status.h"
#include "junq/transport.h"

#ifdef __cplusplus
extern "C" {
#endif

#define JUNQ_MESH_MAX_PEERS 16u
#define JUNQ_MESH_MAX_QUEUE 8u
#define JUNQ_MESH_MAX_CELL_SIZE 16384u
#define JUNQ_MESH_DEFAULT_TICK_MS 250u
#define JUNQ_MESH_DEFAULT_DESCRIPTOR_INTERVAL_MS 1000u
#define JUNQ_MESH_DEFAULT_CELL_SIZE 16384u

typedef struct junq_mesh junq_mesh;

typedef struct junq_mesh_stats {
    uint64_t ticks;
    uint64_t cells_sent;
    uint64_t cover_sent;
    uint64_t real_sent;
    uint64_t dropped;
    uint64_t queue_drops;
    uint64_t descriptor_rounds;
    size_t active_peers;
    size_t neighbors;
} junq_mesh_stats;

typedef struct junq_mesh_config {
    junq_transport *transport; /* underlying transport, required, borrowed */
    const junq_node_id *bootstrap_peers; /* borrowed only during new() */
    size_t bootstrap_peer_count;
    uint64_t tick_ms;            /* 0 => 250 ms */
    uint32_t cells_per_peer;     /* cells per peer per tick, 1..16; 0 => 1 */
    /*
     * Sparse overlay degree: each node sends constant traffic only to this
     * many selected service neighbours (3, 4 or 5; 0 selects 4). The full
     * service map is still replicated by descriptor gossip over the mesh.
     */
    uint32_t neighbor_count;
    uint32_t peer_hysteresis_ms; /* RTT improvement margin for switches */
    uint64_t peer_rebalance_ms;  /* auto peer selection interval; 0 => 5000 */
    uint8_t enable_auto_peers;   /* auto build direct jnet peer cells */
    uint32_t cell_size;          /* 0 => 16384; must be a valid policy size */
    uint64_t descriptor_interval_ms; /* 0 => 1000 ms */
    uint8_t disable_descriptor_sync;  /* default: sync enabled */
    uint8_t disable_constant_traffic; /* default: constant traffic enabled */
} junq_mesh_config;

/*
 * junq_mesh wraps an underlying transport with a full-mesh scheduler:
 * - periodic descriptor sync to every known service peer (full service map);
 * - constant-rate fixed-size cell traffic to every active service peer,
 *   filling unused slots with valid 1-hop onion cover cells;
 * - outgoing JUNQ_CHANNEL_CELL to mesh peers is queued and emitted in the
 *   scheduled slots instead of immediately.
 *
 * Typical lifecycle:
 *   mesh = junq_mesh_new(raw_transport, &cfg);
 *   service_cfg.transport = junq_mesh_transport(mesh);
 *   service = junq_service_new(&service_cfg);
 *   junq_mesh_attach(mesh, service);
 *   ... poll junq_mesh_transport(mesh) ...
 *   junq_service_free(service);
 *   junq_mesh_free(mesh);
 *   junq_transport_destroy(raw_transport);
 */
junq_mesh *junq_mesh_new(const junq_mesh_config *config);
void junq_mesh_free(junq_mesh *mesh);
junq_transport *junq_mesh_transport(junq_mesh *mesh);
void junq_mesh_attach(junq_mesh *mesh, junq_service *service);
junq_status junq_mesh_tick(junq_mesh *mesh, uint64_t now_ms);
const junq_mesh_stats *junq_mesh_stats_get(const junq_mesh *mesh);
size_t junq_mesh_peer_count(const junq_mesh *mesh);
size_t junq_mesh_neighbor_count(const junq_mesh *mesh);

#ifdef __cplusplus
}
#endif

#endif /* JUNQ_MESH_H */
