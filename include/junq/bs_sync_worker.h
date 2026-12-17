#ifndef JUNQ_BS_SYNC_WORKER_H
#define JUNQ_BS_SYNC_WORKER_H

#include <stddef.h>
#include <stdint.h>

#include "junq/beacon.h"
#include "junq/bs_sync_net.h"
#include "junq/crypto.h"
#include "junq/identity.h"
#include "junq/node_id.h"
#include "junq/status.h"
#include "junq/storage.h"
#include "junq/transport.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Node-initiated BS-global replica sync worker (M6):
 *
 * For each configured peer the worker opens a direct 1-hop onion circuit
 * through the local transport/mesh to that peer, opens a proxy session to the
 * peer's CUSTOM sync origin (federation_id=target_id=peer node id), and runs
 * junq_bs_sync_client over JSY1 for every column of the target storage
 * generation. Reverse-path proxy frames are captured through
 * on_reverse_circuit(), queued and fed to the sync client from tick() outside
 * the transport callback (so sending from tick is safe). After all columns
 * complete the circuit is closed and the peer is retried after interval_ms.
 */
#define JUNQ_BS_SYNC_WORKER_MAX_PEERS 4u
#define JUNQ_BS_SYNC_WORKER_RX_QUEUE 8u
#define JUNQ_BS_SYNC_WORKER_STREAM_BASE 60u
#define JUNQ_BS_SYNC_WORKER_READY_TIMEOUT_MS 20000u
#define JUNQ_BS_SYNC_WORKER_RESPONSE_TIMEOUT_MS 12000u

typedef struct junq_bs_sync_worker_peer_config {
    junq_node_id node_id;
    uint8_t kem_pk[JUNQ_HYBRID_KEM_PUBLIC_SIZE];
    size_t kem_pk_len;
} junq_bs_sync_worker_peer_config;

typedef struct junq_bs_sync_worker_config {
    const junq_identity *identity; /* borrowed */
    junq_transport *transport;     /* borrowed */
    junq_beacon *beacon;           /* borrowed; local/shared seed history */
    junq_storage *storage;         /* borrowed; target BS-global storage */
    const junq_bs_sync_worker_peer_config *peers;
    size_t peer_count;
    uint64_t interval_ms;  /* 0 => 30000 */
    uint32_t column_count; /* 0 => latest generation column_count */
} junq_bs_sync_worker_config;

typedef struct junq_bs_sync_worker_stats {
    uint64_t ticks;
    uint64_t circuits_opened;
    uint64_t columns_done;
    uint64_t records_inserted;
    uint64_t failures;
} junq_bs_sync_worker_stats;

typedef struct junq_bs_sync_worker junq_bs_sync_worker;

junq_bs_sync_worker *junq_bs_sync_worker_new(
    const junq_bs_sync_worker_config *config);
void junq_bs_sync_worker_free(junq_bs_sync_worker *worker);

/* Forward these from junq_service_config callbacks. */
void junq_bs_sync_worker_on_envelope(junq_bs_sync_worker *worker,
                                     const uint8_t *envelope, size_t len,
                                     uint64_t now_ms);
void junq_bs_sync_worker_on_circuit_ready(
    junq_bs_sync_worker *worker, const junq_node_id *src,
    const uint8_t circuit_id[16], uint8_t status);
void junq_bs_sync_worker_on_reverse_circuit(
    junq_bs_sync_worker *worker, const junq_node_id *prev_hop,
    const uint8_t *packet, size_t len, uint64_t now_ms);

/* Drives circuit setup, sync requests and queued responses. */
void junq_bs_sync_worker_tick(junq_bs_sync_worker *worker, uint64_t now_ms);

const junq_bs_sync_worker_stats *junq_bs_sync_worker_stats_get(
    const junq_bs_sync_worker *worker);

#ifdef __cplusplus
}
#endif

#endif /* JUNQ_BS_SYNC_WORKER_H */
