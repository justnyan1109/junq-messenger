#ifndef JUNQ_BS_PARAMS_NET_H
#define JUNQ_BS_PARAMS_NET_H

#include <stddef.h>
#include <stdint.h>

#include "junq/status.h"
#include "junq/storage.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Versioned bs_params publication (M5):
 * wire format JBP1 (60 bytes): magic + the fields of junq_storage_params.
 * Replicas keep the highest applied params.version, call
 * junq_storage_add_generation for newer versions and ignore stale/duplicate
 * announcements. Publishing a newer version updates the local storage first
 * and then sends the announcement through the configured send callback.
 */
#define JUNQ_BS_PARAMS_WIRE_SIZE 60u

typedef junq_status (*junq_bs_params_send_fn)(void *ctx, const uint8_t *msg,
                                              size_t len, uint64_t now_ms);

typedef struct junq_bs_params_replica_config {
    junq_storage *storage; /* borrowed */
    junq_bs_params_send_fn send;
    void *ctx;
} junq_bs_params_replica_config;

typedef struct junq_bs_params_stats {
    uint64_t published;
    uint64_t received;
    uint64_t applied;
    uint64_t stale;
    uint64_t rejected;
} junq_bs_params_stats;

typedef struct junq_bs_params_replica {
    junq_storage *storage;
    junq_bs_params_send_fn send;
    void *ctx;
    junq_storage_params current;
    junq_bs_params_stats stats;
} junq_bs_params_replica;

junq_status junq_bs_params_encode(const junq_storage_params *params,
                                  uint8_t out[JUNQ_BS_PARAMS_WIRE_SIZE]);
junq_status junq_bs_params_decode(
    const uint8_t data[JUNQ_BS_PARAMS_WIRE_SIZE],
    junq_storage_params *out_params);
int junq_bs_params_equal(const junq_storage_params *a,
                         const junq_storage_params *b);

junq_status junq_bs_params_replica_init(
    junq_bs_params_replica *replica,
    const junq_bs_params_replica_config *config);
const junq_storage_params *junq_bs_params_replica_current(
    const junq_bs_params_replica *replica);
const junq_bs_params_stats *junq_bs_params_replica_stats(
    const junq_bs_params_replica *replica);

/*
 * Publishes params: if params->version is newer than current, validates and
 * adds the generation to local storage, updates current and broadcasts.
 * Equal version + equal params rebroadcasts without changing storage; older
 * version returns JUNQ_ERR_STATE.
 */
junq_status junq_bs_params_replica_publish(
    junq_bs_params_replica *replica, const junq_storage_params *params,
    uint64_t now_ms);

/*
 * Handles a received wire announcement; newer valid params are applied via
 * junq_storage_add_generation and become current; stale/equal versions are
 * ignored (stale++/OK); invalid params are rejected.
 */
junq_status junq_bs_params_replica_on_message(
    void *ctx, const uint8_t *msg, size_t len, uint64_t now_ms);

#ifdef __cplusplus
}
#endif

#endif /* JUNQ_BS_PARAMS_NET_H */
