#include "junq/bs_sync_worker.h"

#include <stdlib.h>
#include <string.h>

#include "junq/circuit.h"
#include "junq/client.h"
#include "junq/envelope.h"
#include "junq/policy.h"
#include "junq/pow.h"
#include "junq/proxy.h"

#include "circuit/circuit_wire.h"

typedef struct junq_bs_sync_worker_peer {
    junq_bs_sync_worker *worker;
    junq_node_id node_id;
    uint8_t kem_pk[JUNQ_HYBRID_KEM_PUBLIC_SIZE];
    size_t kem_pk_len;
    junq_circuit circuit;
    junq_bs_sync_client *sync;
    int circuit_active;
    int awaiting_ready;
    int session_open;
    uint64_t ready_deadline_ms;
    uint64_t next_due_ms;
    uint64_t last_progress_ms;
    uint64_t seq;
    uint32_t column;
    uint32_t stream_id;
    uint8_t rx_payloads[JUNQ_BS_SYNC_WORKER_RX_QUEUE][JUNQ_PROXY_MAX_PAYLOAD];
    size_t rx_len[JUNQ_BS_SYNC_WORKER_RX_QUEUE];
    unsigned rx_head;
    unsigned rx_count;
} junq_bs_sync_worker_peer;

struct junq_bs_sync_worker {
    junq_client *client;
    junq_transport *transport;
    junq_identity identity;
    junq_storage *storage;
    junq_beacon *beacon;
    junq_bs_sync_worker_peer peers[JUNQ_BS_SYNC_WORKER_MAX_PEERS];
    size_t peer_count;
    uint64_t interval_ms;
    uint32_t column_count;
    junq_bs_sync_worker_stats stats;
};

static void worker_peer_reset(junq_bs_sync_worker_peer *peer,
                              junq_bs_sync_worker *worker, uint64_t now_ms)
{
    if (peer->circuit_active) {
        (void)junq_circuit_close(worker->client, &peer->circuit, now_ms);
    }
    if (peer->sync != NULL) {
        junq_bs_sync_client_free(peer->sync);
        peer->sync = NULL;
    }
    memset(&peer->circuit, 0, sizeof(peer->circuit));
    peer->circuit_active = 0;
    peer->awaiting_ready = 0;
    peer->session_open = 0;
    peer->rx_head = 0u;
    peer->rx_count = 0u;
    peer->column = 0u;
    peer->next_due_ms = now_ms + worker->interval_ms;
}

static junq_status worker_send_admission(junq_bs_sync_worker *worker,
                                         junq_bs_sync_worker_peer *peer,
                                         const uint8_t circuit_id[16],
                                         uint64_t now_ms)
{
    const junq_node_id *local_id;
    uint8_t digest[JUNQ_HASH_SIZE];
    uint8_t signature[JUNQ_HYBRID_SIGNATURE_SIZE];
    uint8_t message[JUNQ_CIRCUIT_ADMISSION_SIZE];
    uint64_t expires = now_ms + 60000u;
    junq_status status;

    local_id = junq_transport_local_id(worker->transport);
    if (local_id == NULL) {
        return JUNQ_ERR_STATE;
    }
    status = junq_circuit_admission_digest(circuit_id, local_id, expires,
                                           digest);
    if (status != JUNQ_OK) {
        return status;
    }
    status = junq_identity_sign(&worker->identity, digest, sizeof(digest),
                                signature);
    if (status != JUNQ_OK) {
        return status;
    }
    status = junq_circuit_admission_encode(circuit_id, local_id, expires,
                                           signature, message);
    if (status != JUNQ_OK) {
        return status;
    }
    return junq_transport_send(worker->transport, &peer->node_id,
                               JUNQ_CHANNEL_CONTROL, message,
                               sizeof(message));
}

static junq_status worker_send_open(junq_bs_sync_worker *worker,
                                    junq_bs_sync_worker_peer *peer,
                                    uint64_t now_ms)
{
    uint8_t target_buf[JUNQ_PROXY_TARGET_MAX];
    uint8_t frame_buf[JUNQ_PROXY_FRAME_MAX];
    size_t target_len = 0u;
    size_t frame_len = 0u;
    junq_proxy_target target;
    junq_proxy_frame frame;
    junq_status status;

    memset(&target, 0, sizeof(target));
    target.type = (uint8_t)JUNQ_PROXY_TARGET_CUSTOM;
    memcpy(target.federation_id, peer->node_id.bytes,
           sizeof(target.federation_id));
    memcpy(target.target_id, peer->node_id.bytes, sizeof(target.target_id));
    status = junq_proxy_target_encode(&target, target_buf, sizeof(target_buf),
                                      &target_len);
    if (status != JUNQ_OK) {
        return status;
    }
    memset(&frame, 0, sizeof(frame));
    frame.type = (uint8_t)JUNQ_PROXY_FRAME_OPEN;
    frame.stream_id = peer->stream_id;
    frame.payload = target_buf;
    frame.payload_len = target_len;
    status = junq_proxy_frame_encode_padded(&frame, frame_buf,
                                            sizeof(frame_buf), &frame_len);
    if (status != JUNQ_OK) {
        return status;
    }
    return junq_circuit_send_proxy(worker->client, &peer->circuit, frame_buf,
                                   frame_len, now_ms);
}

static junq_status worker_sync_send(void *ctx, const uint8_t *msg, size_t len,
                                    uint64_t now_ms)
{
    junq_bs_sync_worker_peer *peer = (junq_bs_sync_worker_peer *)ctx;
    junq_bs_sync_worker *worker;
    uint8_t frame_buf[JUNQ_PROXY_FRAME_MAX];
    size_t frame_len = 0u;
    junq_proxy_frame frame;
    junq_status status;

    if (peer == NULL || peer->worker == NULL || msg == NULL || len == 0u ||
        len > JUNQ_PROXY_MAX_PAYLOAD) {
        return JUNQ_ERR_INVALID;
    }
    worker = peer->worker;
    memset(&frame, 0, sizeof(frame));
    frame.type = (uint8_t)JUNQ_PROXY_FRAME_DATA;
    frame.stream_id = peer->stream_id;
    frame.seq = peer->seq++;
    frame.payload = msg;
    frame.payload_len = len;
    status = junq_proxy_frame_encode_padded(&frame, frame_buf,
                                            sizeof(frame_buf), &frame_len);
    if (status != JUNQ_OK) {
        return status;
    }
    return junq_circuit_send_proxy(worker->client, &peer->circuit, frame_buf,
                                   frame_len, now_ms);
}

static void worker_rx_push(junq_bs_sync_worker_peer *peer,
                           const uint8_t *data, size_t len)
{
    unsigned slot;

    if (peer->rx_count >= JUNQ_BS_SYNC_WORKER_RX_QUEUE ||
        len > JUNQ_PROXY_MAX_PAYLOAD) {
        return;
    }
    slot = (peer->rx_head + peer->rx_count) % JUNQ_BS_SYNC_WORKER_RX_QUEUE;
    memcpy(peer->rx_payloads[slot], data, len);
    peer->rx_len[slot] = len;
    peer->rx_count++;
}

static int worker_rx_pop(junq_bs_sync_worker_peer *peer, uint8_t *out,
                         size_t *out_len)
{
    if (peer->rx_count == 0u) {
        return 0;
    }
    memcpy(out, peer->rx_payloads[peer->rx_head], peer->rx_len[peer->rx_head]);
    *out_len = peer->rx_len[peer->rx_head];
    peer->rx_head = (peer->rx_head + 1u) % JUNQ_BS_SYNC_WORKER_RX_QUEUE;
    peer->rx_count--;
    return 1;
}

static int worker_start_sync(junq_bs_sync_worker *worker,
                             junq_bs_sync_worker_peer *peer, uint64_t now_ms)
{
    junq_bs_sync_client_config sc;

    if (peer->sync == NULL) {
        memset(&sc, 0, sizeof(sc));
        sc.storage = worker->storage;
        sc.beacon = worker->beacon;
        sc.send = worker_sync_send;
        sc.ctx = peer;
        peer->sync = junq_bs_sync_client_new(&sc);
        if (peer->sync == NULL) {
            worker->stats.failures++;
            worker_peer_reset(peer, worker, now_ms);
            return 0;
        }
    }
    if (junq_bs_sync_client_start_column(peer->sync, 0u, peer->column,
                                         now_ms) != JUNQ_OK) {
        worker->stats.failures++;
        worker_peer_reset(peer, worker, now_ms);
        return 0;
    }
    peer->last_progress_ms = now_ms;
    return 1;
}

junq_bs_sync_worker *junq_bs_sync_worker_new(
    const junq_bs_sync_worker_config *config)
{
    junq_bs_sync_worker *worker;
    junq_client_config client_config;
    junq_policy policy;
    uint32_t column_count = 0u;
    size_t i;

    if (config == NULL || config->identity == NULL ||
        config->transport == NULL || config->beacon == NULL ||
        config->storage == NULL || config->peer_count == 0u ||
        config->peer_count > JUNQ_BS_SYNC_WORKER_MAX_PEERS ||
        config->peers == NULL) {
        return NULL;
    }
    if (config->column_count == 0u) {
        junq_storage_params params;

        if (junq_storage_generation_params(config->storage, 0u, &params) !=
            JUNQ_OK) {
            return NULL;
        }
        column_count = params.column_count;
    } else {
        column_count = config->column_count;
    }
    if (column_count == 0u) {
        return NULL;
    }
    for (i = 0u; i < config->peer_count; i++) {
        if (config->peers[i].kem_pk_len == 0u ||
            config->peers[i].kem_pk_len >
                sizeof(config->peers[i].kem_pk) ||
            junq_node_id_is_zero(&config->peers[i].node_id)) {
            return NULL;
        }
    }
    worker = (junq_bs_sync_worker *)calloc(1u, sizeof(*worker));
    if (worker == NULL) {
        return NULL;
    }
    worker->identity = *config->identity;
    worker->transport = config->transport;
    worker->storage = config->storage;
    worker->beacon = config->beacon;
    worker->peer_count = config->peer_count;
    worker->interval_ms = (config->interval_ms == 0u)
                              ? 30000u
                              : config->interval_ms;
    worker->column_count = column_count;
    junq_policy_default(&policy);
    policy.hop_count = 1u;
    memset(&client_config, 0, sizeof(client_config));
    client_config.identity = config->identity;
    client_config.transport = config->transport;
    client_config.beacon = config->beacon;
    client_config.policy = policy;
    client_config.pow_params_id = JUNQ_POW_PARAMS_TEST;
    client_config.ttl_ms = 60000u;
    worker->client = junq_client_new(&client_config);
    if (worker->client == NULL) {
        free(worker);
        return NULL;
    }
    for (i = 0u; i < config->peer_count; i++) {
        junq_bs_sync_worker_peer *peer = &worker->peers[i];

        memset(peer, 0, sizeof(*peer));
        peer->worker = worker;
        peer->node_id = config->peers[i].node_id;
        memcpy(peer->kem_pk, config->peers[i].kem_pk,
               config->peers[i].kem_pk_len);
        peer->kem_pk_len = config->peers[i].kem_pk_len;
        peer->stream_id = JUNQ_BS_SYNC_WORKER_STREAM_BASE + (uint32_t)i;
        peer->seq = 1u;
        peer->next_due_ms = 0u;
    }
    return worker;
}

void junq_bs_sync_worker_free(junq_bs_sync_worker *worker)
{
    size_t i;

    if (worker == NULL) {
        return;
    }
    for (i = 0u; i < worker->peer_count; i++) {
        if (worker->peers[i].sync != NULL) {
            junq_bs_sync_client_free(worker->peers[i].sync);
        }
    }
    junq_client_free(worker->client);
    memset(worker, 0, sizeof(*worker));
    free(worker);
}

void junq_bs_sync_worker_on_envelope(junq_bs_sync_worker *worker,
                                     const uint8_t *envelope, size_t len,
                                     uint64_t now_ms)
{
    junq_envelope_info info;
    uint8_t payload[JUNQ_CIRCUIT_ID_SIZE + 16u];
    size_t payload_len = 0u;
    size_t i;

    if (worker == NULL || envelope == NULL || len == 0u) {
        return;
    }
    if (junq_envelope_open(&worker->identity, &worker->identity, envelope,
                           len, now_ms, payload, sizeof(payload),
                           &payload_len, &info) != JUNQ_OK ||
        info.type != JUNQ_ENVELOPE_CONTROL ||
        payload_len != JUNQ_CIRCUIT_ID_SIZE) {
        return;
    }
    for (i = 0u; i < worker->peer_count; i++) {
        junq_bs_sync_worker_peer *peer = &worker->peers[i];

        if (peer->circuit_active && peer->awaiting_ready &&
            memcmp(peer->circuit.circuit_id, payload,
                   JUNQ_CIRCUIT_ID_SIZE) == 0) {
            peer->circuit.ready = 1;
            return;
        }
    }
}

void junq_bs_sync_worker_on_circuit_ready(
    junq_bs_sync_worker *worker, const junq_node_id *src,
    const uint8_t circuit_id[16], uint8_t status)
{
    size_t i;

    (void)src;
    if (worker == NULL || circuit_id == NULL || status != 1u) {
        return;
    }
    for (i = 0u; i < worker->peer_count; i++) {
        junq_bs_sync_worker_peer *peer = &worker->peers[i];

        if (peer->circuit_active && peer->awaiting_ready &&
            memcmp(peer->circuit.circuit_id, circuit_id,
                   JUNQ_CIRCUIT_ID_SIZE) == 0) {
            peer->circuit.ready = 1;
            return;
        }
    }
}

void junq_bs_sync_worker_on_reverse_circuit(
    junq_bs_sync_worker *worker, const junq_node_id *prev_hop,
    const uint8_t *packet, size_t len, uint64_t now_ms)
{
    size_t i;

    (void)prev_hop;
    (void)now_ms;
    if (worker == NULL || packet == NULL || len == 0u) {
        return;
    }
    for (i = 0u; i < worker->peer_count; i++) {
        junq_bs_sync_worker_peer *peer = &worker->peers[i];
        uint8_t payload[JUNQ_PROXY_FRAME_MAX];
        size_t payload_len = 0u;
        junq_proxy_frame frame;
        size_t consumed = 0u;

        if (!peer->circuit_active) {
            continue;
        }
        if (junq_circuit_reverse_open(&peer->circuit, packet, len, payload,
                                      sizeof(payload),
                                      &payload_len) != JUNQ_OK) {
            continue;
        }
        if (junq_proxy_frame_decode(payload, payload_len, &frame,
                                    &consumed) != JUNQ_OK ||
            frame.type != (uint8_t)JUNQ_PROXY_FRAME_DATA ||
            frame.payload_len > JUNQ_PROXY_MAX_PAYLOAD) {
            return;
        }
        worker_rx_push(peer, frame.payload, frame.payload_len);
        return;
    }
}

void junq_bs_sync_worker_tick(junq_bs_sync_worker *worker, uint64_t now_ms)
{
    size_t i;

    if (worker == NULL) {
        return;
    }
    worker->stats.ticks++;
    for (i = 0u; i < worker->peer_count; i++) {
        junq_bs_sync_worker_peer *peer = &worker->peers[i];
        int sent_open = 0;
        uint8_t rx_msg[JUNQ_PROXY_MAX_PAYLOAD];
        size_t rx_len = 0u;

        if (peer->sync != NULL) {
            while (worker_rx_pop(peer, rx_msg, &rx_len)) {
                (void)junq_bs_sync_client_on_message(peer->sync, rx_msg,
                                                     rx_len, now_ms);
                peer->last_progress_ms = now_ms;
            }
            if (peer->sync != NULL &&
                now_ms > peer->last_progress_ms +
                             JUNQ_BS_SYNC_WORKER_RESPONSE_TIMEOUT_MS) {
                worker->stats.failures++;
                worker_peer_reset(peer, worker, now_ms);
            }
        }
        if (peer->sync != NULL) {
            {
                junq_bs_sync_client_state state =
                    junq_bs_sync_client_state_get(peer->sync);

                if (state == JUNQ_BS_SYNC_CLIENT_DONE) {
                    const junq_bs_sync_stats *st =
                        junq_bs_sync_client_stats_get(peer->sync);

                    if (st != NULL) {
                        worker->stats.records_inserted += st->inserted;
                    }
                    worker->stats.columns_done++;
                    junq_bs_sync_client_free(peer->sync);
                    peer->sync = NULL;
                    peer->column++;
                    if (peer->column >= worker->column_count) {
                        (void)junq_circuit_close(worker->client,
                                                 &peer->circuit, now_ms);
                        memset(&peer->circuit, 0, sizeof(peer->circuit));
                        peer->circuit_active = 0;
                        peer->awaiting_ready = 0;
                        peer->session_open = 0;
                        peer->column = 0u;
                        peer->next_due_ms = now_ms + worker->interval_ms;
                    }
                } else if (state == JUNQ_BS_SYNC_CLIENT_FAILED) {
                    worker->stats.failures++;
                    worker_peer_reset(peer, worker, now_ms);
                }
            }
        }

        if (!peer->circuit_active && now_ms >= peer->next_due_ms) {
            junq_onion_route route;
            uint8_t circuit_id[JUNQ_CIRCUIT_ID_SIZE];
            junq_status status;

            memset(&route, 0, sizeof(route));
            route.hop_count = 1u;
            route.hops[0].node_id = peer->node_id;
            memcpy(route.hops[0].kem_pk, peer->kem_pk, peer->kem_pk_len);
            route.hops[0].kem_pk_len = peer->kem_pk_len;
            memset(&peer->circuit, 0, sizeof(peer->circuit));
            status = junq_random(circuit_id, sizeof(circuit_id));
            if (status == JUNQ_OK) {
                status = worker_send_admission(worker, peer, circuit_id,
                                               now_ms);
            }
            if (status == JUNQ_OK) {
                status = junq_circuit_open_with_id(worker->client, &route,
                                                   now_ms, circuit_id,
                                                   &peer->circuit);
            }
            if (status == JUNQ_OK) {
                peer->circuit_active = 1;
                peer->awaiting_ready = 1;
                peer->session_open = 0;
                peer->ready_deadline_ms =
                    now_ms + JUNQ_BS_SYNC_WORKER_READY_TIMEOUT_MS;
                peer->column = 0u;
                peer->seq = 1u;
                peer->rx_head = 0u;
                peer->rx_count = 0u;
                worker->stats.circuits_opened++;
            } else {
                peer->next_due_ms = now_ms + worker->interval_ms;
                worker->stats.failures++;
            }
        } else if (peer->circuit_active && peer->awaiting_ready) {
            if (peer->circuit.ready) {
                peer->awaiting_ready = 0;
                if (worker_send_open(worker, peer, now_ms) == JUNQ_OK) {
                    peer->session_open = 1;
                    sent_open = 1;
                } else {
                    worker->stats.failures++;
                    worker_peer_reset(peer, worker, now_ms);
                }
            } else if (now_ms >= peer->ready_deadline_ms) {
                worker->stats.failures++;
                worker_peer_reset(peer, worker, now_ms);
            }
        }

        if (peer->circuit_active && peer->session_open &&
            peer->sync == NULL && !sent_open) {
            (void)worker_start_sync(worker, peer, now_ms);
        }
    }
}

const junq_bs_sync_worker_stats *junq_bs_sync_worker_stats_get(
    const junq_bs_sync_worker *worker)
{
    return (worker != NULL) ? &worker->stats : NULL;
}
