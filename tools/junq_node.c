#include "cli_common.h"

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <jnet/identity_file.h>
#include <jnet/net.h>

#include "junq/blind.h"
#include "junq/bs_sync_proxy.h"
#include "junq/bs_sync_worker.h"
#include "junq/junq.h"
#include "junq/proxy_bridge.h"
#include "junq/seed_history.h"
#include "junq/storage.h"
#include "junq/storage_file.h"
#include "junq/transport_jnet.h"

#include "circuit/circuit_wire.h"

#define MAX_PEERS 8u
#define MAX_SYNC_PEERS 4u
#define MAX_CONTACTS 8u
#define MAX_SEND_HOPS 3u
#define MAX_PENDING_SENDS 8u
#define NODE_SEND_ID_MAX 64u
#define NODE_SEND_TIMEOUT_MS 20000u
#define NODE_SEND_WARMUP_MS 300u
#define NODE_SEND_FLUSH_MS 600u
#define NODE_ROUTE_PROBE_TIMEOUT_MS 1500u
#define NODE_SEED_REQ_SIZE 4u
#define NODE_SEED_PREFIX_SIZE 44u /* magic(4) + epoch(8) + seed(32) */
#define NODE_SEED_RESP_SIZE (NODE_SEED_PREFIX_SIZE + JUNQ_HYBRID_SIGNATURE_SIZE)

typedef struct node_send_request {
    int used;
    char id[NODE_SEND_ID_MAX];
    junq_identity recipient;
    junq_node_id contact_id;
    junq_onion_route route;
    uint8_t *message;
    size_t message_len;
    int cover;
    int instant;
    uint8_t pow_bits;
    int auto_route;
    int fallback_attempted;
} node_send_request;

typedef struct node_send_active {
    int active;
    node_send_request req;
    junq_client *client;
    junq_circuit circuit;
    uint64_t deadline_ms;
    uint64_t warmup_deadline_ms;
    uint64_t sent_ms;
    int opened;
    int ready;
    int sent;
    int probe_sent;
    int probe_done;
    int probe_ok;
    uint64_t probe_sent_ms;
    uint64_t probe_request_id;
} node_send_active;

typedef struct node_contact {
    junq_identity identity;
    junq_node_id node_id;
    int has_node_id;
} node_contact;

typedef struct node_ctx {
    junq_identity self;
    node_contact contacts[MAX_CONTACTS];
    size_t contact_count;
    junq_node_id relay_node_id;
    junq_identity relay_identity;
    int have_relay;
    junq_service *service;
    junq_transport *transport;
    uint64_t now_ms;
    int inbox_protocol;
    int control_stdin;
    int print_envelope;
    uint8_t pow_bits;
    uint64_t auto_ack_seq;
    uint64_t route_probe_seq;
    junq_beacon *send_beacon;
    int have_route_seed;
    uint8_t route_seed[JUNQ_BEACON_SEED_SIZE];
    uint64_t route_seed_epoch;
    uint64_t last_seed_req_ms;
    node_send_request send_queue[MAX_PENDING_SENDS];
    node_send_active send_active;
    const char *name;
    const char *bs_dir;
    junq_beacon *beacon;
    junq_proxy_bridge *proxy_bridge;
    junq_blind_service *bs_local;
    junq_blind_service *bs_global;
    junq_bs_sync_proxy *bs_sync;
    junq_bs_sync_worker *sync_worker;
    junq_seed_history *seed_history;
    junq_storage *bs_local_storage;
    junq_storage *bs_global_storage;
} node_ctx;

static volatile sig_atomic_t stop_requested = 0;

static void on_signal(int sig)
{
    (void)sig;
    stop_requested = 1;
}

static void usage(void)
{
    puts("junq-node — service node\n"
         "\n"
         "  junq-node --init --dir DIR [--pass-env ENV]\n"
         "  junq-node --run  --dir DIR [--pass-env ENV] [--listen PORT]\n"
         "            [--bind-any] [--peer HOST:PORT ...]\n"
         "            [--trusted-entry NODE_HEX:PUB_FILE]\n"
         "            [--contact [NODE_HEX:]PUB_FILE ...] [--inbox-protocol]\n"
         "            [--control-stdin] [--print-envelope]\n"
         "            [--advertise HOST:PORT] [--name NAME]\n"
         "            [--bs-dir DIR] [--beacon-threshold N]\n"
         "            [--sync-peer NODE_HEX:PUB_FILE ...]\n"
         "            [--sync-interval-ms N]\n"
         "            [--seed-history FILE --seed-signer NODE_HEX:PUB_FILE]\n"
         "            [--forward-delay-min-ms N --forward-delay-max-ms N]\n"
         "            [--bs-columns N] [--bs-rows N]\n"
         "            [--forward-delay-budget-ms N]\n"
         "            [--pow-bits 0..4] [--require-pow]\n"
         "            [--pow-min-bits 0..4] [--allow-instant 0|1]\n"
         "\n"
         "ENV must contain the identity passphrase (default JUNQ_PASS).");
}

static int parse_port(const char *text, uint16_t *out)
{
    char *end = NULL;
    unsigned long value;

    if (text == NULL || out == NULL) {
        return 0;
    }
    value = strtoul(text, &end, 10);
    if (end == text || *end != '\0' || value == 0u || value > 65535u) {
        return 0;
    }
    *out = (uint16_t)value;
    return 1;
}

static int parse_peer(const char *text, char *host, size_t host_cap,
                      uint16_t *port)
{
    const char *colon;
    size_t host_len;

    if (text == NULL || host == NULL || port == NULL) {
        return 0;
    }
    colon = strrchr(text, ':');
    if (colon == NULL) {
        return 0;
    }
    host_len = (size_t)(colon - text);
    if (host_len == 0u || host_len >= host_cap) {
        return 0;
    }
    memcpy(host, text, host_len);
    host[host_len] = '\0';
    return parse_port(colon + 1, port);
}

static void on_beacon_broadcast(void *ctx, const uint8_t *data, size_t len)
{
    node_ctx *node = (node_ctx *)ctx;
    junq_service_map_entry entries[64];
    size_t count;
    size_t i;

    if (node == NULL || node->service == NULL || node->transport == NULL ||
        data == NULL) {
        return;
    }
    count = junq_service_map_snapshot(node->service, node->now_ms, entries,
                                      64u);
    if (count > 64u) {
        count = 64u;
    }
    for (i = 0u; i < count; i++) {
        if (entries[i].local) {
            continue;
        }
        (void)junq_transport_send(node->transport, &entries[i].node_id,
                                  JUNQ_CHANNEL_CONTROL, data, len);
    }
}

static junq_status node_bridge_send(void *ctx, const uint8_t circuit_id[16],
                                    const uint8_t *frame_bytes, size_t len,
                                    uint64_t now_ms)
{
    node_ctx *node = (node_ctx *)ctx;

    if (node == NULL || node->service == NULL) {
        return JUNQ_ERR_STATE;
    }
    return junq_service_circuit_send_reverse(node->service, circuit_id,
                                             frame_bytes, len, now_ms);
}

static void node_wr64(uint8_t *out, uint64_t value)
{
    size_t i;

    for (i = 0u; i < 8u; i++) {
        out[i] = (uint8_t)(value >> (56u - 8u * i));
    }
}

static uint64_t node_rd64(const uint8_t *in)
{
    uint64_t value = 0u;
    size_t i;

    for (i = 0u; i < 8u; i++) {
        value = (value << 8) | in[i];
    }
    return value;
}

static void node_on_control(void *ctx, const junq_node_id *src,
                            const uint8_t *data, size_t len, uint64_t now_ms)
{
    node_ctx *node = (node_ctx *)ctx;
    node_send_active *active;
    uint64_t request_id = 0u;
    size_t i;

    (void)now_ms;
    if (node == NULL || data == NULL || src == NULL) {
        return;
    }
    if (len == NODE_SEED_REQ_SIZE && memcmp(data, "JGS1", 4u) == 0) {
        uint64_t epoch = 0u;
        uint8_t seed[JUNQ_BEACON_SEED_SIZE];
        uint8_t reply[NODE_SEED_RESP_SIZE];
        int fallback = 0;

        if (node->beacon == NULL ||
            junq_beacon_latest_seed(node->beacon, &epoch, seed, &fallback) !=
                JUNQ_OK ||
            fallback != 0) {
            return;
        }
        memcpy(reply, "JGS2", 4u);
        node_wr64(reply + 4u, epoch);
        memcpy(reply + 12u, seed, JUNQ_BEACON_SEED_SIZE);
        if (junq_identity_sign(&node->self, reply, NODE_SEED_PREFIX_SIZE,
                               reply + NODE_SEED_PREFIX_SIZE) == JUNQ_OK) {
            (void)junq_transport_send(node->transport, src,
                                      JUNQ_CHANNEL_CONTROL, reply,
                                      sizeof(reply));
        }
        return;
    }
    if (len == NODE_SEED_RESP_SIZE && memcmp(data, "JGS2", 4u) == 0) {
        uint64_t epoch;

        if (!node->have_relay ||
            !junq_identity_has_public(&node->relay_identity) ||
            junq_identity_verify(node->relay_identity.sign_pk,
                                 data, NODE_SEED_PREFIX_SIZE,
                                 data + NODE_SEED_PREFIX_SIZE) != JUNQ_OK) {
            return;
        }
        epoch = node_rd64(data + 4u);
        if (!node->have_route_seed || epoch >= node->route_seed_epoch) {
            node->route_seed_epoch = epoch;
            memcpy(node->route_seed, data + 12u, JUNQ_BEACON_SEED_SIZE);
            node->have_route_seed = 1;
            printf("[system] route_seed epoch=%llu\n",
                   (unsigned long long)epoch);
            fflush(stdout);
        }
        return;
    }
    if (len != JUNQ_SERVICE_ROUTE_REPLY_SIZE) {
        return;
    }
    if (data[0] != 'J' || data[1] != 'R' || data[2] != 'A' ||
        data[3] != '1') {
        return;
    }
    active = &node->send_active;
    if (!active->active || !active->probe_sent || active->probe_done) {
        return;
    }
    for (i = 0u; i < 8u; i++) {
        request_id = (request_id << 8) | data[4u + i];
    }
    if (request_id != active->probe_request_id) {
        return;
    }
    if (memcmp(data + 12u, active->req.contact_id.bytes,
               JUNQ_NODE_ID_SIZE) != 0) {
        return;
    }
    active->probe_done = 1;
    active->probe_ok = data[44] == 1u;
}

static void node_on_circuit_ready(void *ctx, const junq_node_id *src,
                                  const uint8_t circuit_id[16],
                                  uint8_t status)
{
    node_ctx *node = (node_ctx *)ctx;

    if (node == NULL) {
        return;
    }
    if (node->send_active.active && node->send_active.opened &&
        status == 1u &&
        memcmp(circuit_id, node->send_active.circuit.circuit_id,
               JUNQ_CIRCUIT_ID_SIZE) == 0) {
        node->send_active.circuit.ready = 1;
        node->send_active.ready = 1;
    }
    if (node->sync_worker != NULL) {
        junq_bs_sync_worker_on_circuit_ready(node->sync_worker, src,
                                             circuit_id, status);
    }
}

static junq_beacon *node_make_dev_beacon(const junq_node_id *node_id,
                                         const junq_identity *identity)
{
    junq_beacon_config config;
    junq_beacon *beacon;

    if (node_id == NULL || identity == NULL ||
        junq_beacon_config_default(node_id, &config) != JUNQ_OK) {
        return NULL;
    }
    config.identity = identity;
    config.epoch_ms = 1000u;
    config.threshold = 1u;
    config.max_participants = 1u;
    beacon = junq_beacon_new(&config, NULL, NULL);
    if (beacon == NULL) {
        return NULL;
    }
    (void)junq_beacon_tick(beacon, 1000u);
    (void)junq_beacon_tick(beacon, 1500u);
    (void)junq_beacon_tick(beacon, 2000u);
    return beacon;
}

static void node_send_reply(const char *id, int ok, const char *code,
                            size_t bytes, size_t hops, int cover)
{
    if (ok) {
        printf("JUNQ_SEND id=%s ok=1 bytes=%zu hops=%zu cover=%d\n",
               id != NULL ? id : "", bytes, hops, cover);
    } else {
        printf("JUNQ_SEND id=%s ok=0 code=%s\n", id != NULL ? id : "",
               code != NULL ? code : "error");
    }
    fflush(stdout);
}

static void node_send_reply_ok(const char *id, size_t bytes, size_t hops,
                               int cover, const junq_onion_route *route)
{
    size_t i;

    printf("JUNQ_SEND id=%s ok=1 bytes=%zu hops=%zu cover=%d",
           id != NULL ? id : "", bytes, hops, cover);
    if (route != NULL && route->hop_count != 0u) {
        printf(" route=");
        for (i = 0u; i < route->hop_count; i++) {
            char hex[JUNQ_NODE_ID_TEXT_SIZE];

            if (junq_node_id_to_hex(&route->hops[i].node_id, hex) != JUNQ_OK) {
                break;
            }
            if (i != 0u) {
                fputc(',', stdout);
            }
            fputs(hex, stdout);
        }
    }
    fputc('\n', stdout);
    fflush(stdout);
}

static void node_send_active_clear(node_ctx *node, uint64_t now_ms)
{
    node_send_active *active = &node->send_active;

    if (active->active && active->client != NULL && active->opened &&
        active->circuit.active && active->circuit.ready) {
        (void)junq_circuit_close(active->client, &active->circuit, now_ms);
    }
    if (active->client != NULL) {
        junq_client_free(active->client);
    }
    if (active->req.message != NULL) {
        junq_secure_zero(active->req.message, active->req.message_len);
        free(active->req.message);
    }
    memset(active, 0, sizeof(*active));
}

static void node_send_start_next(node_ctx *node, uint64_t now_ms)
{
    node_send_active *active = &node->send_active;
    size_t i;

    if (active->active) {
        return;
    }
    for (i = 0u; i < MAX_PENDING_SENDS; i++) {
        junq_client_config client_config;
        junq_policy policy;
        const junq_node_id *local_id;

        if (!node->send_queue[i].used) {
            continue;
        }
        memset(active, 0, sizeof(*active));
        active->req = node->send_queue[i];
        memset(&node->send_queue[i], 0, sizeof(node->send_queue[i]));
        active->active = 1;
        active->deadline_ms = now_ms + NODE_SEND_TIMEOUT_MS;
        if (node->send_beacon == NULL) {
            local_id = junq_transport_local_id(node->transport);
            node->send_beacon = node_make_dev_beacon(local_id, &node->self);
        }
        if (node->send_beacon == NULL) {
            node_send_reply(active->req.id, 0, "beacon_init", 0u, 0u, 0);
            node_send_active_clear(node, now_ms);
            continue;
        }
        junq_policy_default(&policy);
        policy.hop_count = (uint8_t)active->req.route.hop_count;
        memset(&client_config, 0, sizeof(client_config));
        client_config.identity = &node->self;
        client_config.transport = node->transport;
        client_config.beacon = node->send_beacon;
        client_config.policy = policy;
        client_config.pow_params_id =
            junq_pow_params_id_for_bits(active->req.pow_bits);
        client_config.ttl_ms = 60000u;
        client_config.instant = active->req.instant;
        if (node->have_route_seed) {
            client_config.has_pow_seed = 1;
            client_config.pow_seed_epoch = node->route_seed_epoch;
            memcpy(client_config.pow_seed, node->route_seed,
                   sizeof(client_config.pow_seed));
        }
        active->client = junq_client_new(&client_config);
        if (active->client == NULL) {
            node_send_reply(active->req.id, 0, "client_init", 0u, 0u, 0);
            node_send_active_clear(node, now_ms);
            continue;
        }
        return;
    }
}

static junq_status node_send_admission(node_ctx *node,
                                       const junq_node_id *next_hop,
                                       const uint8_t circuit_id[16],
                                       uint64_t now_ms)
{
    const junq_node_id *local_id = junq_transport_local_id(node->transport);
    uint8_t digest[JUNQ_HASH_SIZE];
    uint8_t signature[JUNQ_HYBRID_SIGNATURE_SIZE];
    uint8_t message[JUNQ_CIRCUIT_ADMISSION_SIZE];
    uint64_t expires = now_ms + 60000u;
    junq_status status;

    if (local_id == NULL) {
        return JUNQ_ERR_STATE;
    }
    status = junq_circuit_admission_digest(circuit_id, local_id, expires,
                                           digest);
    if (status != JUNQ_OK) {
        return status;
    }
    status = junq_identity_sign(&node->self, digest, sizeof(digest),
                                signature);
    if (status != JUNQ_OK) {
        return status;
    }
    status = junq_circuit_admission_encode(circuit_id, local_id, expires,
                                           signature, message);
    if (status != JUNQ_OK) {
        return status;
    }
    return junq_transport_send(node->transport, next_hop,
                               JUNQ_CHANNEL_CONTROL, message,
                               sizeof(message));
}

static int node_route_visible(junq_transport *transport,
                              const junq_node_id *id)
{
    junq_map_entry entries[64];
    size_t count = junq_transport_map_snapshot(transport, entries, 64u);
    size_t i;

    for (i = 0u; i < count; i++) {
        if (junq_node_id_equal(&entries[i].node_id, id)) {
            return 1;
        }
    }
    return 0;
}

static int node_pick_relays(node_ctx *node, const junq_node_id *contact_id,
                            size_t relay_count, const junq_policy *policy,
                            junq_onion_route *out_route)
{
    junq_policy route_policy = *policy;
    junq_service_map_entry entries[64];
    junq_node_id exclude[70];
    size_t exclude_count = 0u;
    size_t count;
    size_t i;
    const uint8_t *kem_pk;
    size_t kem_pk_len = 0u;

    if (relay_count == 0u || relay_count > 2u) {
        return 0;
    }
    memset(out_route, 0, sizeof(*out_route));
    count = junq_service_map_snapshot(node->service, node->now_ms, entries,
                                      64u);
    if (count > 64u) {
        count = 64u;
    }
    exclude[exclude_count++] = *contact_id;
    if (node->have_relay) {
        exclude[exclude_count++] = node->relay_node_id;
    }
    for (i = 0u; i < count && exclude_count < 70u; i++) {
        if (entries[i].local) {
            continue;
        }
        if (!node_route_visible(node->transport, &entries[i].node_id)) {
            exclude[exclude_count++] = entries[i].node_id;
        }
    }
    if (node->have_relay) {
        kem_pk = junq_identity_kem_pk_for(&node->relay_identity,
                                          policy->onion_kem, &kem_pk_len);
        if (kem_pk == NULL ||
            kem_pk_len > sizeof(out_route->hops[0].kem_pk)) {
            return 0;
        }
        out_route->hop_count = 1u;
        out_route->hops[0].node_id = node->relay_node_id;
        memcpy(out_route->hops[0].kem_pk, kem_pk, kem_pk_len);
        out_route->hops[0].kem_pk_len = kem_pk_len;
        if (relay_count == 1u) {
            return 1;
        }
        route_policy.hop_count = 1u;
        {
            junq_onion_route extra;

            if (junq_service_select_route(node->service, &route_policy,
                                          node->now_ms, exclude,
                                          exclude_count, &extra) == JUNQ_OK &&
                extra.hop_count == 1u) {
                out_route->hops[1] = extra.hops[0];
                out_route->hop_count = 2u;
                return 1;
            }
        }
        memset(out_route, 0, sizeof(*out_route));
        return 0;
    }
    route_policy.hop_count = (uint8_t)relay_count;
    if (junq_service_select_route(node->service, &route_policy, node->now_ms,
                                  exclude, exclude_count,
                                  out_route) == JUNQ_OK) {
        return 1;
    }
    return 0;
}

static int node_build_auto_route(node_ctx *node,
                                 const junq_node_id *contact_id,
                                 const junq_identity *recipient,
                                 int desired_hops,
                                 junq_onion_route *out_route)
{
    junq_policy policy;
    size_t relay_count;
    const uint8_t *kem_pk;
    size_t kem_pk_len = 0u;

    junq_policy_default(&policy);
    if (desired_hops < 1) {
        desired_hops = 2;
    }
    if (desired_hops > (int)MAX_SEND_HOPS) {
        desired_hops = (int)MAX_SEND_HOPS;
    }
    relay_count = (size_t)(desired_hops - 1);
    if (relay_count == 0u) {
        /* The web worker peers only with relays, never with a contact
         * directly, so the minimum auto route is relay -> contact. */
        relay_count = 1u;
    }
    memset(out_route, 0, sizeof(*out_route));
    while (relay_count > 0u) {
        junq_onion_route candidate;

        if (node_pick_relays(node, contact_id, relay_count, &policy,
                             &candidate)) {
            *out_route = candidate;
            break;
        }
        relay_count--;
    }
    if (relay_count == 0u) {
        memset(out_route, 0, sizeof(*out_route));
    }
    if (relay_count >= MAX_SEND_HOPS) {
        return 0;
    }
    kem_pk = junq_identity_kem_pk_for(recipient, policy.onion_kem,
                                      &kem_pk_len);
    if (kem_pk == NULL ||
        kem_pk_len > sizeof(out_route->hops[relay_count].kem_pk)) {
        return 0;
    }
    out_route->hops[relay_count].node_id = *contact_id;
    memcpy(out_route->hops[relay_count].kem_pk, kem_pk, kem_pk_len);
    out_route->hops[relay_count].kem_pk_len = kem_pk_len;
    out_route->hop_count = relay_count + 1u;
    return 1;
}

static int node_send_send_probe(node_ctx *node, node_send_active *active,
                                uint64_t now_ms)
{
    uint8_t message[JUNQ_SERVICE_ROUTE_CHECK_SIZE];
    uint64_t request_id;
    const junq_node_id *target;
    size_t i;

    if (active->req.route.hop_count < 3u) {
        return 0;
    }
    node->route_probe_seq++;
    if (node->route_probe_seq == 0u) {
        node->route_probe_seq = 1u;
    }
    request_id = node->route_probe_seq;
    memcpy(message, "JRC1", 4u);
    for (i = 0u; i < 8u; i++) {
        message[4u + i] = (uint8_t)(request_id >> (56u - 8u * i));
    }
    target = &active->req.route.hops[active->req.route.hop_count - 1u]
                  .node_id;
    memcpy(message + 12u, target->bytes, JUNQ_NODE_ID_SIZE);
    if (junq_transport_send(node->transport,
                            &active->req.route.hops[1].node_id,
                            JUNQ_CHANNEL_CONTROL, message,
                            sizeof(message)) != JUNQ_OK) {
        return 0;
    }
    active->probe_request_id = request_id;
    active->probe_sent_ms = now_ms;
    return 1;
}

static int node_send_try_fallback(node_ctx *node, uint64_t now_ms)
{
    node_send_active *active = &node->send_active;
    junq_policy policy;
    junq_onion_route fallback;
    junq_client_config client_config;
    const uint8_t *kem_pk;
    size_t kem_len = 0u;

    if (!active->active || !active->req.auto_route ||
        active->req.fallback_attempted || !node->have_relay) {
        return 0;
    }
    if (active->req.route.hop_count == 2u &&
        junq_node_id_equal(&active->req.route.hops[0].node_id,
                           &node->relay_node_id)) {
        return 0;
    }
    junq_policy_default(&policy);
    memset(&fallback, 0, sizeof(fallback));
    fallback.hop_count = 2u;
    fallback.hops[0].node_id = node->relay_node_id;
    kem_pk = junq_identity_kem_pk_for(&node->relay_identity, policy.onion_kem,
                                      &kem_len);
    if (kem_pk == NULL || kem_len > sizeof(fallback.hops[0].kem_pk)) {
        return 0;
    }
    memcpy(fallback.hops[0].kem_pk, kem_pk, kem_len);
    fallback.hops[0].kem_pk_len = kem_len;
    kem_len = 0u;
    kem_pk = junq_identity_kem_pk_for(&active->req.recipient,
                                      policy.onion_kem, &kem_len);
    if (kem_pk == NULL || kem_len > sizeof(fallback.hops[1].kem_pk)) {
        return 0;
    }
    fallback.hops[1].node_id = active->req.contact_id;
    memcpy(fallback.hops[1].kem_pk, kem_pk, kem_len);
    fallback.hops[1].kem_pk_len = kem_len;
    if (active->client != NULL) {
        junq_client_free(active->client);
    }
    memset(&active->circuit, 0, sizeof(active->circuit));
    active->opened = 0;
    active->ready = 0;
    active->sent = 0;
    active->probe_sent = 0;
    active->probe_done = 0;
    active->probe_ok = 0;
    active->probe_sent_ms = 0u;
    active->probe_request_id = 0u;
    active->warmup_deadline_ms = 0u;
    active->deadline_ms = now_ms + NODE_SEND_TIMEOUT_MS;
    active->req.route = fallback;
    active->req.fallback_attempted = 1;
    policy.hop_count = 2u;
    memset(&client_config, 0, sizeof(client_config));
    client_config.identity = &node->self;
    client_config.transport = node->transport;
    client_config.beacon = node->send_beacon;
    client_config.policy = policy;
    client_config.pow_params_id =
        junq_pow_params_id_for_bits(active->req.pow_bits);
    client_config.ttl_ms = 60000u;
    client_config.instant = active->req.instant;
    if (node->have_route_seed) {
        client_config.has_pow_seed = 1;
        client_config.pow_seed_epoch = node->route_seed_epoch;
        memcpy(client_config.pow_seed, node->route_seed,
               sizeof(client_config.pow_seed));
    }
    active->client = junq_client_new(&client_config);
    return active->client != NULL;
}

static void node_send_tick(node_ctx *node, uint64_t now_ms)
{
    node_send_active *active = &node->send_active;

    if (!active->active) {
        node_send_start_next(node, now_ms);
        return;
    }
    if (now_ms > active->deadline_ms) {
        const char *code = !active->opened
                               ? "route_timeout"
                               : (!active->ready ? "ready_timeout"
                                                 : "send_timeout");

        if (node_send_try_fallback(node, now_ms)) {
            return;
        }
        node_send_reply(active->req.id, 0, code, 0u, 0u, 0);
        node_send_active_clear(node, now_ms);
        node_send_start_next(node, now_ms);
        return;
    }
    if (!active->opened) {
        if (!node_route_visible(node->transport,
                                &active->req.route.hops[0].node_id)) {
            return;
        }
        if (active->warmup_deadline_ms == 0u) {
            active->warmup_deadline_ms = now_ms + NODE_SEND_WARMUP_MS;
            return;
        }
        if (now_ms < active->warmup_deadline_ms) {
            return;
        }
        if (active->req.route.hop_count >= 3u) {
            if (!active->probe_sent) {
                if (!node_send_send_probe(node, active, now_ms)) {
                    active->probe_sent = 1;
                    active->probe_done = 1;
                    active->probe_ok = 0;
                } else {
                    active->probe_sent = 1;
                    return;
                }
            } else if (!active->probe_done) {
                if (now_ms < active->probe_sent_ms +
                                 NODE_ROUTE_PROBE_TIMEOUT_MS) {
                    return;
                }
                active->probe_done = 1;
                active->probe_ok = 0;
            }
            if (!active->probe_ok) {
                if (node_send_try_fallback(node, now_ms)) {
                    return;
                }
                node_send_reply(active->req.id, 0, "relay_unreachable",
                                0u, 0u, 0);
                node_send_active_clear(node, now_ms);
                node_send_start_next(node, now_ms);
                return;
            }
        }
        {
            uint8_t circuit_id[JUNQ_CIRCUIT_ID_SIZE];
            junq_status status = junq_random(circuit_id, sizeof(circuit_id));

            if (status == JUNQ_OK) {
                status = node_send_admission(
                    node, &active->req.route.hops[0].node_id, circuit_id,
                    now_ms);
            }
            if (status == JUNQ_OK) {
                status = junq_circuit_open_with_id(
                    active->client, &active->req.route, now_ms, circuit_id,
                    &active->circuit);
            }
            if (status != JUNQ_OK) {
                if (node_send_try_fallback(node, now_ms)) {
                    return;
                }
                node_send_reply(active->req.id, 0, "circuit_open", 0u, 0u, 0);
                node_send_active_clear(node, now_ms);
                node_send_start_next(node, now_ms);
                return;
            }
        }
        active->opened = 1;
        active->deadline_ms = now_ms + NODE_SEND_TIMEOUT_MS;
        return;
    }
    if (!active->ready) {
        return;
    }
    if (!active->sent) {
        if (junq_circuit_send(active->client, &active->circuit,
                              &active->req.recipient, active->req.message,
                              active->req.message_len, now_ms) != JUNQ_OK) {
            if (node_send_try_fallback(node, now_ms)) {
                return;
            }
            node_send_reply(active->req.id, 0, "send_failed", 0u, 0u, 0);
            node_send_active_clear(node, now_ms);
            node_send_start_next(node, now_ms);
            return;
        }
        active->sent = 1;
        active->sent_ms = now_ms;
        if (active->req.cover) {
            int c;

            for (c = 0; c < 2; c++) {
                (void)junq_circuit_send_cover(active->client,
                                              &active->circuit, now_ms);
            }
        }
        return;
    }
    if (now_ms >= active->sent_ms + NODE_SEND_FLUSH_MS) {
        char id[NODE_SEND_ID_MAX];
        size_t bytes = active->req.message_len;
        size_t hops = active->req.route.hop_count;
        int cover = active->req.cover;

        memcpy(id, active->req.id, sizeof(id));
        node_send_reply_ok(id, bytes, hops, cover, &active->req.route);
        node_send_active_clear(node, now_ms);
        node_send_start_next(node, now_ms);
    }
}

static int node_send_valid_id(const char *id)
{
    size_t len;
    size_t i;

    if (id == NULL) {
        return 0;
    }
    len = strlen(id);
    if (len == 0u || len >= NODE_SEND_ID_MAX) {
        return 0;
    }
    for (i = 0u; i < len; i++) {
        char ch = id[i];

        if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
              (ch >= '0' && ch <= '9') || ch == '_' || ch == '-' ||
              ch == '.')) {
            return 0;
        }
    }
    return 1;
}

static int node_hex_nibble(char ch)
{
    if (ch >= '0' && ch <= '9') {
        return ch - '0';
    }
    if (ch >= 'a' && ch <= 'f') {
        return ch - 'a' + 10;
    }
    if (ch >= 'A' && ch <= 'F') {
        return ch - 'A' + 10;
    }
    return -1;
}

static uint8_t *node_hex_decode_alloc(const char *hex, size_t *out_len)
{
    size_t len = strlen(hex);
    size_t i;
    uint8_t *out;

    if ((len & 1u) != 0u || len > JUNQ_ENVELOPE_MAX_PLAINTEXT * 2u) {
        return NULL;
    }
    out = (uint8_t *)malloc(len / 2u + 1u);
    if (out == NULL) {
        return NULL;
    }
    for (i = 0u; i < len; i += 2u) {
        int hi = node_hex_nibble(hex[i]);
        int lo = node_hex_nibble(hex[i + 1u]);

        if (hi < 0 || lo < 0) {
            free(out);
            return NULL;
        }
        out[i / 2u] = (uint8_t)((hi << 4) | lo);
    }
    *out_len = len / 2u;
    return out;
}

static void node_send_handle_command(node_ctx *node, uint64_t now_ms,
                                     char *line)
{
    char *fields[5u + MAX_SEND_HOPS + 1u];
    size_t field_count = 0u;
    char *cursor;
    const char *id;
    int cover;
    int auto_route = 0;
    int instant = 0;
    int pow_bits = node->pow_bits;
    int desired_hops = 2;
    size_t hop_count;
    size_t i;
    size_t slot = MAX_PENDING_SENDS;
    node_send_request req;
    junq_node_id recipient_node_id;
    int have_recipient_node_id = 0;
    const char *to_spec;
    const char *to_path;

    cursor = line;
    fields[field_count++] = cursor;
    while ((cursor = strchr(cursor, '\t')) != NULL) {
        char *next = cursor + 1;

        *cursor = '\0';
        if (field_count >= sizeof(fields) / sizeof(fields[0])) {
            field_count = sizeof(fields) / sizeof(fields[0]) + 1u;
            break;
        }
        fields[field_count++] = next;
        cursor = next;
    }
    id = (field_count > 1u) ? fields[1] : "";
    if (!node_send_valid_id(id)) {
        node_send_reply("bad", 0, "bad_id", 0u, 0u, 0);
        return;
    }
    if (field_count >= 6u && strcmp(fields[5], "AUTO") == 0) {
        auto_route = 1;
        if (field_count > 9u) {
            node_send_reply(id, 0, "bad_request", 0u, 0u, 0);
            return;
        }
        if (field_count >= 7u) {
            char *end = NULL;
            long value = strtol(fields[6], &end, 10);

            if (end == fields[6] || *end != '\0' || value < 1 ||
                value > (long)MAX_SEND_HOPS) {
                node_send_reply(id, 0, "bad_request", 0u, 0u, 0);
                return;
            }
            desired_hops = (int)value;
        }
        if (field_count >= 8u) {
            if (strcmp(fields[7], "0") == 0) {
                instant = 0;
            } else if (strcmp(fields[7], "1") == 0) {
                instant = 1;
            } else {
                node_send_reply(id, 0, "bad_request", 0u, 0u, 0);
                return;
            }
        }
        if (field_count == 9u) {
            char *end = NULL;
            long value = strtol(fields[8], &end, 10);

            if (end == fields[8] || *end != '\0' || value < 0 ||
                value > (long)JUNQ_POW_MAX_BITS) {
                node_send_reply(id, 0, "bad_request", 0u, 0u, 0);
                return;
            }
            pow_bits = (int)value;
        }
    } else if (field_count < 6u ||
               field_count > 5u + MAX_SEND_HOPS) {
        node_send_reply(id, 0, "bad_request", 0u, 0u, 0);
        return;
    }
    if (strcmp(fields[2], "0") == 0) {
        cover = 0;
    } else if (strcmp(fields[2], "1") == 0) {
        cover = 1;
    } else {
        node_send_reply(id, 0, "bad_request", 0u, 0u, 0);
        return;
    }
    memset(&req, 0, sizeof(req));
    to_spec = fields[3];
    to_path = to_spec;
    if (strlen(to_spec) > JUNQ_NODE_ID_HEX_SIZE &&
        to_spec[JUNQ_NODE_ID_HEX_SIZE] == ':') {
        char node_hex[JUNQ_NODE_ID_TEXT_SIZE];

        memcpy(node_hex, to_spec, JUNQ_NODE_ID_HEX_SIZE);
        node_hex[JUNQ_NODE_ID_HEX_SIZE] = '\0';
        if (junq_node_id_from_hex(&recipient_node_id, node_hex) == JUNQ_OK) {
            have_recipient_node_id = 1;
            to_path = to_spec + JUNQ_NODE_ID_HEX_SIZE + 1u;
        }
    }
    if (junq_identity_public_load(to_path, &req.recipient) != JUNQ_OK) {
        node_send_reply(id, 0, "bad_recipient", 0u, 0u, 0);
        return;
    }
    req.message = node_hex_decode_alloc(fields[4], &req.message_len);
    if (req.message == NULL) {
        node_send_reply(id, 0, "bad_message", 0u, 0u, 0);
        return;
    }
    req.auto_route = auto_route;
    req.instant = instant;
    req.pow_bits = (uint8_t)pow_bits;
    if (have_recipient_node_id) {
        req.contact_id = recipient_node_id;
    }
    if (auto_route) {
        if (!have_recipient_node_id ||
            !node_build_auto_route(node, &recipient_node_id, &req.recipient,
                                   desired_hops, &req.route)) {
            free(req.message);
            node_send_reply(id, 0, "bad_route", 0u, 0u, 0);
            return;
        }
    } else {
        hop_count = field_count - 5u;
        req.route.hop_count = hop_count;
        {
            junq_policy policy;

            junq_policy_default(&policy);
            for (i = 0u; i < hop_count; i++) {
                const char *arg = fields[5u + i];
                const char *colon = strchr(arg, ':');
                char node_hex[JUNQ_NODE_ID_TEXT_SIZE];
                junq_identity hop_pub;
                const uint8_t *kem_pk;
                size_t kem_pk_len = 0u;

                if (colon == NULL ||
                    (size_t)(colon - arg) != JUNQ_NODE_ID_HEX_SIZE) {
                    free(req.message);
                    node_send_reply(id, 0, "bad_hop", 0u, 0u, 0);
                    return;
                }
                memcpy(node_hex, arg, JUNQ_NODE_ID_HEX_SIZE);
                node_hex[JUNQ_NODE_ID_HEX_SIZE] = '\0';
                if (junq_node_id_from_hex(&req.route.hops[i].node_id,
                                          node_hex) != JUNQ_OK ||
                    junq_identity_public_load(colon + 1, &hop_pub) != JUNQ_OK) {
                    free(req.message);
                    node_send_reply(id, 0, "bad_hop", 0u, 0u, 0);
                    return;
                }
                kem_pk = junq_identity_kem_pk_for(&hop_pub, policy.onion_kem,
                                                  &kem_pk_len);
                if (kem_pk == NULL ||
                    kem_pk_len > sizeof(req.route.hops[i].kem_pk)) {
                    free(req.message);
                    node_send_reply(id, 0, "bad_hop", 0u, 0u, 0);
                    return;
                }
                memcpy(req.route.hops[i].kem_pk, kem_pk, kem_pk_len);
                req.route.hops[i].kem_pk_len = kem_pk_len;
            }
        }
    }
    for (i = 0u; i < MAX_PENDING_SENDS; i++) {
        if (!node->send_queue[i].used) {
            slot = i;
            break;
        }
    }
    if (slot == MAX_PENDING_SENDS) {
        free(req.message);
        node_send_reply(id, 0, "busy", 0u, 0u, 0);
        return;
    }
    memcpy(req.id, id, strlen(id) + 1u);
    req.used = 1;
    req.cover = cover;
    node->send_queue[slot] = req;
    node_send_start_next(node, now_ms);
}

static int node_token_valid(const char *token, size_t len)
{
    size_t i;

    if (token == NULL || len == 0u || len > NODE_SEND_ID_MAX - 1u) {
        return 0;
    }
    for (i = 0u; i < len; i++) {
        char ch = token[i];

        if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
              (ch >= '0' && ch <= '9') || ch == '_' || ch == '-' ||
              ch == '.')) {
            return 0;
        }
    }
    return 1;
}

static int node_parse_short_payload(const uint8_t *payload, size_t len,
                                    const char *prefix,
                                    char token[NODE_SEND_ID_MAX])
{
    size_t prefix_len = strlen(prefix);
    size_t token_len;

    if (payload == NULL || len <= prefix_len ||
        memcmp(payload, prefix, prefix_len) != 0) {
        return 0;
    }
    token_len = len - prefix_len;
    if (!node_token_valid((const char *)payload + prefix_len, token_len)) {
        return 0;
    }
    memcpy(token, payload + prefix_len, token_len);
    token[token_len] = '\0';
    return 1;
}

static int node_parse_message_payload(const uint8_t *payload, size_t len,
                                      char token[NODE_SEND_ID_MAX],
                                      const uint8_t **text,
                                      size_t *text_len)
{
    size_t i;

    if (payload == NULL || len < 5u || memcmp(payload, "JQ1\t", 4u) != 0) {
        return 0;
    }
    for (i = 4u; i < len && payload[i] != '\t'; i++) {
    }
    if (i >= len || !node_token_valid((const char *)payload + 4u, i - 4u)) {
        return 0;
    }
    memcpy(token, payload + 4u, i - 4u);
    token[i - 4u] = '\0';
    *text = payload + i + 1u;
    *text_len = len - i - 1u;
    return 1;
}

static int node_load_contact(node_contact *contact, const char *spec)
{
    junq_node_id node_id;
    const char *path = spec;

    if (contact == NULL || spec == NULL) {
        return 0;
    }
    memset(contact, 0, sizeof(*contact));
    if (strlen(spec) > JUNQ_NODE_ID_HEX_SIZE &&
        spec[JUNQ_NODE_ID_HEX_SIZE] == ':') {
        char node_hex[JUNQ_NODE_ID_TEXT_SIZE];

        memcpy(node_hex, spec, JUNQ_NODE_ID_HEX_SIZE);
        node_hex[JUNQ_NODE_ID_HEX_SIZE] = '\0';
        if (junq_node_id_from_hex(&node_id, node_hex) == JUNQ_OK) {
            contact->node_id = node_id;
            contact->has_node_id = 1;
            path = spec + JUNQ_NODE_ID_HEX_SIZE + 1u;
        }
    }
    return junq_identity_public_load(path, &contact->identity) == JUNQ_OK;
}

static void node_send_auto_ack(node_ctx *node, size_t contact_index,
                               const char *token)
{
    node_send_request req;
    junq_policy policy;
    size_t token_len;
    size_t slot = MAX_PENDING_SENDS;
    size_t i;
    uint8_t *payload;
    const uint8_t *kem_pk;
    size_t kem_pk_len = 0u;

    if (node == NULL || token == NULL ||
        contact_index >= node->contact_count || !node->have_relay ||
        !node->contacts[contact_index].has_node_id) {
        return;
    }
    token_len = strlen(token);
    if (!node_token_valid(token, token_len)) {
        return;
    }
    memset(&req, 0, sizeof(req));
    payload = (uint8_t *)malloc(5u + token_len);
    if (payload == NULL) {
        return;
    }
    memcpy(payload, "JQA1\t", 5u);
    memcpy(payload + 5u, token, token_len);
    junq_policy_default(&policy);
    req.recipient = node->contacts[contact_index].identity;
    req.contact_id = node->contacts[contact_index].node_id;
    req.auto_route = 1;
    req.pow_bits = node->pow_bits;
    if (!node_build_auto_route(node, &req.contact_id, &req.recipient, 3,
                               &req.route)) {
        req.route.hop_count = 2u;
        req.route.hops[0].node_id = node->relay_node_id;
        kem_pk = junq_identity_kem_pk_for(&node->relay_identity,
                                          policy.onion_kem, &kem_pk_len);
        if (kem_pk == NULL ||
            kem_pk_len > sizeof(req.route.hops[0].kem_pk)) {
            free(payload);
            return;
        }
        memcpy(req.route.hops[0].kem_pk, kem_pk, kem_pk_len);
        req.route.hops[0].kem_pk_len = kem_pk_len;
        req.route.hops[1].node_id =
            node->contacts[contact_index].node_id;
        kem_pk_len = 0u;
        kem_pk = junq_identity_kem_pk_for(&req.recipient, policy.onion_kem,
                                          &kem_pk_len);
        if (kem_pk == NULL ||
            kem_pk_len > sizeof(req.route.hops[1].kem_pk)) {
            free(payload);
            return;
        }
        memcpy(req.route.hops[1].kem_pk, kem_pk, kem_pk_len);
        req.route.hops[1].kem_pk_len = kem_pk_len;
    }
    req.message = payload;
    req.message_len = 5u + token_len;
    req.cover = 0;
    node->auto_ack_seq++;
    snprintf(req.id, sizeof(req.id), "a_%llu",
             (unsigned long long)node->auto_ack_seq);
    for (i = 0u; i < MAX_PENDING_SENDS; i++) {
        if (!node->send_queue[i].used) {
            slot = i;
            break;
        }
    }
    if (slot == MAX_PENDING_SENDS) {
        free(payload);
        return;
    }
    req.used = 1;
    node->send_queue[slot] = req;
    node_send_start_next(node, node->now_ms);
}

static void node_on_reverse_circuit(void *ctx, const junq_node_id *prev_hop,
                                    const uint8_t *packet, size_t len,
                                    uint64_t now_ms)
{
    node_ctx *node = (node_ctx *)ctx;

    if (node != NULL && node->sync_worker != NULL) {
        junq_bs_sync_worker_on_reverse_circuit(node->sync_worker, prev_hop,
                                               packet, len, now_ms);
    }
}

static void node_on_proxy_frame(void *ctx, const junq_node_id *prev_hop,
                                const uint8_t circuit_id[16],
                                const uint8_t *frame_bytes, size_t len,
                                uint64_t now_ms)
{
    node_ctx *node = (node_ctx *)ctx;

    if (node == NULL || node->proxy_bridge == NULL) {
        return;
    }
    (void)junq_proxy_bridge_on_proxy_frame(
        node->proxy_bridge, prev_hop, circuit_id, frame_bytes, len, now_ms);
}

static void node_save_seed_history(node_ctx *node)
{
    junq_seedchain_entry *entries = NULL;
    junq_seedchain_checkpoint checkpoint;
    junq_seedchain_entry head;
    const junq_node_id *self_id;
    char path[512];
    uint8_t *buf = NULL;
    size_t count;
    size_t cp_len;
    size_t cap;
    size_t len = 0u;
    size_t i;
    FILE *file;

    if (node == NULL || node->bs_dir == NULL || node->beacon == NULL) {
        return;
    }
    count = junq_beacon_history_count(node->beacon);
    if (count == 0u ||
        !junq_cli_path_join(path, sizeof(path), node->bs_dir,
                            "seed-history.jhr")) {
        return;
    }
    entries = (junq_seedchain_entry *)calloc(count, sizeof(*entries));
    if (entries == NULL) {
        return;
    }
    for (i = 0u; i < count; i++) {
        if (junq_beacon_history_entry(node->beacon, i, &entries[i]) !=
            JUNQ_OK) {
            free(entries);
            return;
        }
    }
    self_id = junq_transport_local_id(node->transport);
    if (self_id == NULL ||
        junq_beacon_chain_head(node->beacon, &head) != JUNQ_OK ||
        junq_seedchain_checkpoint_init(&checkpoint, head.epoch,
                                       head.hash) != JUNQ_OK ||
        junq_seedchain_checkpoint_add_signer(&checkpoint, self_id,
                                             &node->self) != JUNQ_OK) {
        free(entries);
        return;
    }
    cp_len = JUNQ_SEEDCHAIN_CP_HEADER_SIZE +
             (size_t)checkpoint.signer_count * JUNQ_SEEDCHAIN_SIGNER_WIRE_SIZE;
    cap = JUNQ_SEED_HISTORY_RESP_HEADER_SIZE +
          count * JUNQ_SEED_HISTORY_ENTRY_WIRE_SIZE + cp_len;
    buf = (uint8_t *)calloc(1u, cap);
    if (buf == NULL) {
        free(entries);
        return;
    }
    if (junq_seed_history_response_encode(entries, count, &checkpoint, buf,
                                          cap, &len) != JUNQ_OK) {
        free(buf);
        free(entries);
        return;
    }
    free(entries);
    file = fopen(path, "wb");
    if (file == NULL || fwrite(buf, 1u, len, file) != len ||
        fflush(file) != 0) {
        if (file != NULL) {
            (void)fclose(file);
        }
        free(buf);
        return;
    }
    (void)fclose(file);
    free(buf);
}

static int node_load_seed_history(junq_beacon *beacon, const char *bs_dir,
                                  const char *explicit_path,
                                  const junq_node_id *signer_id,
                                  const uint8_t *signer_pk,
                                  int have_explicit_signer,
                                  const junq_node_id *node_id,
                                  const junq_identity *self_identity)
{
    char path[512];
    FILE *file;
    long file_len;
    uint8_t *buf;
    junq_seedchain_entry *entries;
    junq_seedchain_checkpoint checkpoint;
    junq_seedchain_allowlist_entry allowlist[1];
    const uint8_t *use_pk = signer_pk;
    const junq_node_id *use_id = signer_id;
    size_t got;
    size_t max_entries;
    size_t count = 0u;
    int rc = 0;

    if (explicit_path != NULL) {
        if (!have_explicit_signer || signer_id == NULL || signer_pk == NULL) {
            fprintf(stderr, "--seed-history needs --seed-signer\n");
            return -1;
        }
        if (strlen(explicit_path) >= sizeof(path)) {
            return -1;
        }
        strcpy(path, explicit_path);
    } else {
        if (bs_dir == NULL || node_id == NULL || self_identity == NULL ||
            !junq_cli_path_join(path, sizeof(path), bs_dir,
                                "seed-history.jhr")) {
            return 0;
        }
        use_id = node_id;
        use_pk = self_identity->sign_pk;
    }
    file = fopen(path, "rb");
    if (file == NULL) {
        if (explicit_path != NULL) {
            fprintf(stderr, "cannot open seed history %s\n", path);
            return -1;
        }
        return 0;
    }
    if (fseek(file, 0L, SEEK_END) != 0 ||
        (file_len = ftell(file)) <= 0 ||
        (unsigned long)file_len > 8u * 1024u * 1024u ||
        fseek(file, 0L, SEEK_SET) != 0) {
        (void)fclose(file);
        if (explicit_path != NULL) {
            fprintf(stderr, "bad seed history file %s\n", path);
            return -1;
        }
        return 0;
    }
    buf = (uint8_t *)malloc((size_t)file_len);
    if (buf == NULL) {
        (void)fclose(file);
        return -1;
    }
    got = fread(buf, 1u, (size_t)file_len, file);
    (void)fclose(file);
    if (got != (size_t)file_len) {
        free(buf);
        return -1;
    }
    max_entries = (size_t)file_len / JUNQ_SEED_HISTORY_ENTRY_WIRE_SIZE + 2u;
    entries = (junq_seedchain_entry *)calloc(max_entries, sizeof(*entries));
    if (entries == NULL) {
        free(buf);
        return -1;
    }
    if (junq_seed_history_response_decode(buf, (size_t)file_len, entries,
                                          max_entries, &count,
                                          &checkpoint) != JUNQ_OK) {
        fprintf(stderr, "invalid seed history file %s\n", path);
        rc = (explicit_path != NULL) ? -1 : 0;
        goto cleanup;
    }
    memset(allowlist, 0, sizeof(allowlist));
    allowlist[0].node_id = *use_id;
    memcpy(allowlist[0].sign_pk, use_pk, JUNQ_HYBRID_SIGN_PUBLIC_SIZE);
    if (junq_beacon_import_history(beacon, entries, count, &checkpoint,
                                   allowlist, 1u, 1u) != JUNQ_OK) {
        fprintf(stderr, "seed history verification failed for %s\n", path);
        rc = (explicit_path != NULL) ? -1 : 0;
        goto cleanup;
    }
    printf("[system] seed history imported entries=%zu head_epoch=%llu\n",
           count, (unsigned long long)checkpoint.epoch);
    fflush(stdout);
    rc = 1;

cleanup:
    free(entries);
    free(buf);
    return rc;
}

static void node_save_storage(node_ctx *node)
{
    char path[512];

    if (node == NULL) {
        return;
    }
    node_save_seed_history(node);
    if (node->bs_dir == NULL) {
        return;
    }
    if (node->bs_local_storage != NULL &&
        junq_cli_path_join(path, sizeof(path), node->bs_dir,
                           "bs-local.jqst") &&
        junq_storage_save_file(node->bs_local_storage, path) != JUNQ_OK) {
        fprintf(stderr, "warning: cannot save %s\n", path);
    }
    if (node->bs_global_storage != NULL &&
        junq_cli_path_join(path, sizeof(path), node->bs_dir,
                           "bs-global.jqst") &&
        junq_storage_save_file(node->bs_global_storage, path) != JUNQ_OK) {
        fprintf(stderr, "warning: cannot save %s\n", path);
    }
}

static junq_storage *node_load_or_new_storage(const char *dir,
                                              const char *file_name,
                                              const junq_storage_params *params)
{
    char path[512];
    junq_storage *storage = NULL;

    if (dir != NULL && junq_cli_path_join(path, sizeof(path), dir,
                                          file_name)) {
        storage = junq_storage_load_file(path);
        if (storage == NULL) {
            FILE *probe = fopen(path, "rb");

            if (probe != NULL) {
                fclose(probe);
                fprintf(stderr, "warning: ignoring invalid %s\n", path);
            }
        }
    }
    if (storage == NULL) {
        storage = junq_storage_new(params);
    }
    return storage;
}

static void on_envelope(void *ctx, const junq_node_id *prev_hop,
                        const uint8_t *envelope, size_t len, uint64_t now_ms)
{
    node_ctx *node = (node_ctx *)ctx;

    (void)prev_hop;
    if (node == NULL || envelope == NULL || len == 0u) {
        return;
    }
    {
        uint8_t control[JUNQ_ENVELOPE_MAX_PLAINTEXT];
        junq_envelope_info info;
        size_t control_len = 0u;

        if (junq_envelope_open(&node->self, &node->self, envelope, len,
                               now_ms, control, sizeof(control),
                               &control_len, &info) == JUNQ_OK) {
            if (info.type == JUNQ_ENVELOPE_CONTROL &&
                control_len == JUNQ_CIRCUIT_ID_SIZE &&
                node->send_active.active && node->send_active.opened &&
                memcmp(control, node->send_active.circuit.circuit_id,
                       JUNQ_CIRCUIT_ID_SIZE) == 0) {
                node->send_active.circuit.ready = 1;
                node->send_active.ready = 1;
            }
            return;
        }
    }
    if (node->sync_worker != NULL) {
        junq_bs_sync_worker_on_envelope(node->sync_worker, envelope, len,
                                        now_ms);
    }
    if (node->contact_count != 0u) {
        uint8_t message[JUNQ_ENVELOPE_MAX_PLAINTEXT];
        junq_envelope_info info;
        size_t message_len = 0u;
        size_t k;

        for (k = 0u; k < node->contact_count; k++) {
            if (junq_envelope_open(&node->self,
                                   &node->contacts[k].identity,
                                   envelope, len, now_ms, message,
                                   sizeof(message), &message_len,
                                   &info) == JUNQ_OK) {
                char token[NODE_SEND_ID_MAX];
                const uint8_t *body = message;
                size_t body_len = message_len;
                int has_token;

                if (node_parse_short_payload(message, message_len, "JQA1\t",
                                             token)) {
                    printf("JUNQ_ACK id=%s\n", token);
                    fflush(stdout);
                    return;
                }
                if (node_parse_short_payload(message, message_len, "JQR1\t",
                                             token)) {
                    printf("JUNQ_READ id=%s\n", token);
                    fflush(stdout);
                    return;
                }
                has_token = node_parse_message_payload(
                    message, message_len, token, &body, &body_len);
                if (node->inbox_protocol) {
                    char *hex = (char *)malloc(body_len * 2u + 1u);
                    size_t j;

                    if (hex == NULL) {
                        return;
                    }
                    for (j = 0u; j < body_len; j++) {
                        static const char digits[] = "0123456789abcdef";

                        hex[j * 2u] = digits[body[j] >> 4];
                        hex[j * 2u + 1u] = digits[body[j] & 0x0Fu];
                    }
                    hex[body_len * 2u] = '\0';
                    if (has_token) {
                        printf("JUNQ_INBOX contact=%zu len=%zu id=%s hex=%s\n",
                               k, body_len, token, hex);
                    } else {
                        printf("JUNQ_INBOX contact=%zu len=%zu hex=%s\n", k,
                               body_len, hex);
                    }
                    free(hex);
                } else {
                    printf("[%s] message len=%zu: ", node->name, body_len);
                    if (body_len != 0u) {
                        fwrite(body, 1u, body_len, stdout);
                    }
                    fputc('\n', stdout);
                }
                if (has_token) {
                    node_send_auto_ack(node, k, token);
                }
                fflush(stdout);
                return;
            }
        }
        printf("[%s] envelope len=%zu (open failed)\n", node->name, len);
        fflush(stdout);
        return;
    }
    if (node->print_envelope) {
        printf("[%s] envelope len=%zu\n", node->name, len);
        fflush(stdout);
    }
}

static int init_node(const char *dir, const char *passphrase, const char *name)
{
    jnet_identity jnet_id;
    jnet_identity_config jnet_config = jnet_identity_config_default();
    junq_identity junq_id;
    char jnet_path[512];
    char junq_path[512];
    char pub_path[512];
    junq_node_id node_id;
    junq_status status;

    if (!junq_cli_path_join(jnet_path, sizeof(jnet_path), dir, "jnet.id") ||
        !junq_cli_path_join(junq_path, sizeof(junq_path), dir, "junq.id") ||
        !junq_cli_path_join(pub_path, sizeof(pub_path), dir, "junq.pub")) {
        fprintf(stderr, "path too long\n");
        return 1;
    }
    if (jnet_net_init() != JNET_OK || jnet_crypto_init() != JNET_OK) {
        fprintf(stderr, "jnet init failed\n");
        return 1;
    }
    if (jnet_identity_generate(&jnet_id, &jnet_config) != JNET_OK) {
        fprintf(stderr, "jnet identity generate failed\n");
        return 1;
    }
    if (jnet_identity_save(jnet_path, &jnet_id, passphrase, NULL) != JNET_OK) {
        fprintf(stderr, "cannot save %s\n", jnet_path);
        jnet_identity_clear(&jnet_id);
        return 1;
    }
    memset(&node_id, 0, sizeof(node_id));
    memcpy(node_id.bytes, jnet_id.id.bytes, JUNQ_NODE_ID_SIZE);
    jnet_identity_clear(&jnet_id);

    status = junq_identity_generate(&junq_id);
    if (status != JUNQ_OK) {
        fprintf(stderr, "junq identity generate failed: %d\n", (int)status);
        return 1;
    }
    if (junq_identity_save(junq_path, &junq_id, passphrase) != JUNQ_OK ||
        junq_identity_public_save(pub_path, &junq_id) != JUNQ_OK) {
        fprintf(stderr, "cannot save junq identity\n");
        junq_identity_clear(&junq_id);
        return 1;
    }
    printf("name=%s\n", name != NULL ? name : "node");
    {
        char hex[JUNQ_NODE_ID_TEXT_SIZE];

        if (junq_node_id_to_hex(&node_id, hex) == JUNQ_OK) {
            printf("node_id=%s\n", hex);
        }
    }
    junq_cli_print_hex("sign_pk", junq_id.sign_pk, junq_id.sign_pk_len);
    junq_cli_print_hex("kem_pk", junq_id.kem_pk, junq_id.kem_pk_len);
    printf("pub_file=%s\n", pub_path);
    junq_identity_clear(&junq_id);
    return 0;
}

static int load_node_identity(const char *dir, const char *passphrase,
                              jnet_identity *jnet_id,
                              junq_identity *junq_id)
{
    char jnet_path[512];
    char junq_path[512];

    if (!junq_cli_path_join(jnet_path, sizeof(jnet_path), dir, "jnet.id") ||
        !junq_cli_path_join(junq_path, sizeof(junq_path), dir, "junq.id")) {
        fprintf(stderr, "path too long\n");
        return 0;
    }
    if (jnet_identity_load(jnet_path, passphrase, jnet_id) != JNET_OK) {
        fprintf(stderr, "cannot load %s (bad passphrase?)\n", jnet_path);
        return 0;
    }
    if (junq_identity_load(junq_path, passphrase, junq_id) != JUNQ_OK) {
        fprintf(stderr, "cannot load %s (bad passphrase?)\n", junq_path);
        jnet_identity_clear(jnet_id);
        return 0;
    }
    return 1;
}

static int wait_for_any_peer(junq_transport *transport, unsigned timeout_ms)
{
    junq_clock clock;
    const junq_node_id *self;
    unsigned elapsed = 0u;

    if (junq_clock_system(&clock) != JUNQ_OK) {
        return 0;
    }
    self = junq_transport_local_id(transport);
    while (elapsed < timeout_ms) {
        junq_map_entry entries[16];
        uint64_t now_ms = 0u;
        size_t count;
        size_t i;

        (void)junq_clock_now_ms(&clock, &now_ms);
        (void)junq_transport_poll(transport, now_ms, 64u);
        count = junq_transport_map_snapshot(transport, entries, 16u);
        for (i = 0u; i < count; i++) {
            if (self == NULL ||
                !junq_node_id_equal(&entries[i].node_id, self)) {
                return 1;
            }
        }
        junq_cli_sleep_ms(10u);
        elapsed += 10u;
    }
    return 0;
}

static int run_node(const char *dir, const char *passphrase, int listen,
                    uint16_t listen_port, int bind_any, const char *const *peers,
                    size_t peer_count, const char *trusted_entry,
                    const char *const *contact_files, size_t contact_count,
                    int inbox_protocol, int control_stdin, int print_envelope,
                    const char *advertise, const char *name,
                    const char *bs_dir, uint32_t beacon_threshold,
                    const char *const *sync_peers, size_t sync_peer_count,
                    uint64_t sync_interval_ms, const char *seed_history_path,
                    const char *seed_signer, uint64_t forward_delay_min_ms,
                    uint64_t forward_delay_max_ms,
                    uint64_t forward_delay_budget_ms, uint32_t bs_columns,
                    uint32_t bs_rows, uint8_t pow_bits, int require_pow,
                    uint8_t pow_min_bits, int allow_instant)
{
    jnet_identity jnet_id;
    junq_identity junq_id;
    junq_jnet_peer jnet_peers[MAX_PEERS];
    char peer_hosts[MAX_PEERS][256];
    char advertise_host[256];
    uint16_t advertise_port = 0u;
    junq_transport *transport;
    junq_transport *mesh_transport;
    junq_mesh *mesh = NULL;
    junq_service *service = NULL;
    junq_beacon *beacon = NULL;
    junq_service_config service_config;
    junq_mesh_config mesh_config;
    junq_beacon_config beacon_config;
    junq_jnet_options transport_options;
    junq_node_id bootstrap[MAX_PEERS];
    size_t bootstrap_count = 0u;
    node_ctx ctx;
    junq_clock clock;
    uint16_t bound_port = 0u;
    size_t i;
    int rc = 1;

    memset(&jnet_peers, 0, sizeof(jnet_peers));
    memset(&ctx, 0, sizeof(ctx));
    if (advertise != NULL &&
        !parse_peer(advertise, advertise_host, sizeof(advertise_host),
                    &advertise_port)) {
        fprintf(stderr, "bad --advertise (want host:port)\n");
        return 1;
    }
    if (jnet_net_init() != JNET_OK || jnet_crypto_init() != JNET_OK) {
        fprintf(stderr, "jnet init failed\n");
        return 1;
    }
    if (!load_node_identity(dir, passphrase, &jnet_id, &junq_id)) {
        return 1;
    }
    ctx.self = junq_id;
    ctx.name = name != NULL ? name : "node";
    ctx.print_envelope = print_envelope;
    ctx.inbox_protocol = inbox_protocol;
    ctx.control_stdin = control_stdin;
    ctx.pow_bits = pow_bits;
    ctx.bs_dir = bs_dir;
    for (i = 0u; i < contact_count; i++) {
        if (!node_load_contact(&ctx.contacts[i], contact_files[i])) {
            fprintf(stderr, "cannot load contact %s\n", contact_files[i]);
            goto cleanup_ids;
        }
    }
    ctx.contact_count = contact_count;

    for (i = 0u; i < peer_count; i++) {
        if (!parse_peer(peers[i], peer_hosts[i], sizeof(peer_hosts[i]),
                        &jnet_peers[i].port)) {
            fprintf(stderr, "bad peer %s (want host:port)\n", peers[i]);
            goto cleanup_ids;
        }
        jnet_peers[i].host = peer_hosts[i];
    }

    junq_jnet_options_init(&transport_options);
    transport_options.identity = &jnet_id;
    transport_options.roles = JUNQ_ROLE_RELAY;
    transport_options.listen = listen;
    transport_options.listen_port = listen_port;
    transport_options.bind_any = bind_any;
    transport_options.peers = jnet_peers;
    transport_options.peer_count = peer_count;
    transport_options.use_mesh_routing = 1;
    transport = junq_transport_jnet_new(&transport_options);
    if (transport == NULL) {
        fprintf(stderr, "cannot create jnet transport\n");
        goto cleanup_ids;
    }
    bound_port = junq_transport_jnet_bound_port(transport);
    if (peer_count != 0u) {
        if (!wait_for_any_peer(transport, 15000u)) {
            fprintf(stderr, "warning: no relay route after 15s\n");
        } else {
            printf("[system] relay connected\n");
            fflush(stdout);
        }
    }

    {
        junq_map_entry entries[16];
        const junq_node_id *self_id = junq_transport_local_id(transport);
        size_t map_count = junq_transport_map_snapshot(transport, entries,
                                                       16u);

        for (i = 0u; i < map_count && bootstrap_count < MAX_PEERS; i++) {
            if (self_id == NULL ||
                !junq_node_id_equal(&entries[i].node_id, self_id)) {
                bootstrap[bootstrap_count++] = entries[i].node_id;
            }
        }
    }
    memset(&mesh_config, 0, sizeof(mesh_config));
    mesh_config.transport = transport;
    mesh_config.bootstrap_peers = bootstrap;
    mesh_config.bootstrap_peer_count = bootstrap_count;
    mesh_config.enable_auto_peers = 1u;
    mesh = junq_mesh_new(&mesh_config);
    if (mesh == NULL) {
        fprintf(stderr, "cannot create mesh\n");
        goto cleanup_transport;
    }
    mesh_transport = junq_mesh_transport(mesh);
    if (mesh_transport == NULL) {
        fprintf(stderr, "cannot create mesh transport\n");
        goto cleanup_mesh;
    }

    {
        const junq_node_id *self_id = junq_transport_local_id(transport);

        if (self_id == NULL ||
            junq_beacon_config_default(self_id, &beacon_config) != JUNQ_OK) {
            fprintf(stderr, "cannot init beacon config\n");
            goto cleanup_mesh;
        }
        beacon_config.identity = &junq_id;
        beacon_config.epoch_ms = JUNQ_BEACON_DEFAULT_EPOCH_MS;
        if (beacon_threshold != 0u) {
            beacon_config.threshold = beacon_threshold;
        }
        beacon = junq_beacon_new(&beacon_config, on_beacon_broadcast, &ctx);
        if (beacon == NULL) {
            fprintf(stderr, "cannot create beacon\n");
            goto cleanup_mesh;
        }
        ctx.beacon = beacon;
    }
    {
        const junq_node_id *self_id = junq_transport_local_id(transport);
        junq_node_id signer_id;
        uint8_t signer_pk[JUNQ_HYBRID_SIGN_PUBLIC_SIZE];
        int have_signer = 0;

        memset(&signer_id, 0, sizeof(signer_id));
        memset(signer_pk, 0, sizeof(signer_pk));
        if (seed_signer != NULL) {
            char node_hex[JUNQ_NODE_ID_TEXT_SIZE];
            const char *colon = strchr(seed_signer, ':');
            junq_identity pub;

            if (colon == NULL ||
                (size_t)(colon - seed_signer) != JUNQ_NODE_ID_HEX_SIZE) {
                fprintf(stderr,
                        "bad --seed-signer (want NODE_HEX:PUB_FILE)\n");
                goto cleanup_storage;
            }
            memcpy(node_hex, seed_signer, JUNQ_NODE_ID_HEX_SIZE);
            node_hex[JUNQ_NODE_ID_HEX_SIZE] = '\0';
            if (junq_node_id_from_hex(&signer_id, node_hex) != JUNQ_OK ||
                junq_identity_public_load(colon + 1, &pub) != JUNQ_OK) {
                fprintf(stderr, "bad --seed-signer node or pub file\n");
                goto cleanup_storage;
            }
            memcpy(signer_pk, pub.sign_pk, JUNQ_HYBRID_SIGN_PUBLIC_SIZE);
            have_signer = 1;
        }
        if (node_load_seed_history(
                beacon, bs_dir, seed_history_path,
                have_signer ? &signer_id : NULL,
                have_signer ? signer_pk : NULL, have_signer, self_id,
                &junq_id) < 0) {
            goto cleanup_storage;
        }
    }

    {
        const junq_node_id *self_id = junq_transport_local_id(transport);
        junq_proxy_bridge_config bcfg;
        junq_blind_service_config bsc;
        junq_bs_sync_proxy_config sync_config;
        junq_seed_history_config shc;
        junq_storage_params bp;
        junq_proxy_target target;

        if (self_id == NULL) {
            fprintf(stderr, "cannot get local node id\n");
            goto cleanup_storage;
        }
        if (bs_dir != NULL) {
            (void)junq_cli_mkdir(bs_dir);
        }
        junq_storage_params_default(&bp);
        if (bs_columns != 0u) {
            bp.column_count = bs_columns;
        }
        if (bs_rows != 0u) {
            bp.rows_per_column = bs_rows;
        }
        if (junq_storage_params_validate(&bp) != JUNQ_OK) {
            fprintf(stderr, "bad blind storage params\n");
            goto cleanup_storage;
        }
        ctx.bs_local_storage =
            node_load_or_new_storage(bs_dir, "bs-local.jqst", &bp);
        ctx.bs_global_storage =
            node_load_or_new_storage(bs_dir, "bs-global.jqst", &bp);
        if (ctx.bs_local_storage == NULL ||
            ctx.bs_global_storage == NULL) {
            fprintf(stderr, "cannot create blind storage\n");
            goto cleanup_storage;
        }
        memset(&bcfg, 0, sizeof(bcfg));
        bcfg.send = node_bridge_send;
        bcfg.ctx = &ctx;
        ctx.proxy_bridge = junq_proxy_bridge_new(&bcfg);
        if (ctx.proxy_bridge == NULL) {
            fprintf(stderr, "cannot create proxy bridge\n");
            goto cleanup_storage;
        }
        memset(&bsc, 0, sizeof(bsc));
        bsc.storage = ctx.bs_local_storage;
        bsc.beacon = beacon;
        bsc.send = junq_proxy_bridge_send_reply;
        bsc.ctx = ctx.proxy_bridge;
        ctx.bs_local = junq_blind_service_new(&bsc);
        bsc.storage = ctx.bs_global_storage;
        ctx.bs_global = junq_blind_service_new(&bsc);
        memset(&sync_config, 0, sizeof(sync_config));
        sync_config.storage = ctx.bs_global_storage;
        sync_config.send = junq_proxy_bridge_send_reply;
        sync_config.ctx = ctx.proxy_bridge;
        ctx.bs_sync = junq_bs_sync_proxy_new(&sync_config);
        ctx.seed_history =
            (junq_seed_history *)calloc(1u, sizeof(*ctx.seed_history));
        memset(&shc, 0, sizeof(shc));
        shc.beacon = beacon;
        shc.identity = &junq_id;
        shc.node_id = self_id;
        shc.send = junq_proxy_bridge_send_reply;
        shc.ctx = ctx.proxy_bridge;
        if (ctx.bs_local == NULL || ctx.bs_global == NULL ||
            ctx.bs_sync == NULL || ctx.seed_history == NULL ||
            junq_seed_history_init(ctx.seed_history, &shc) != JUNQ_OK) {
            fprintf(stderr, "cannot create blind/seed proxy services\n");
            goto cleanup_storage;
        }
        memset(&target, 0, sizeof(target));
        memcpy(target.federation_id, self_id->bytes,
               sizeof(target.federation_id));
        memcpy(target.target_id, self_id->bytes, sizeof(target.target_id));
        target.type = (uint8_t)JUNQ_PROXY_TARGET_BS_LOCAL;
        if (junq_proxy_registry_add(
                junq_proxy_bridge_registry(ctx.proxy_bridge), &target,
                junq_blind_service_on_frame, ctx.bs_local) != JUNQ_OK) {
            fprintf(stderr, "cannot register BS-local origin\n");
            goto cleanup_storage;
        }
        target.type = (uint8_t)JUNQ_PROXY_TARGET_BS_GLOBAL;
        if (junq_proxy_registry_add(
                junq_proxy_bridge_registry(ctx.proxy_bridge), &target,
                junq_blind_service_on_frame, ctx.bs_global) != JUNQ_OK) {
            fprintf(stderr, "cannot register BS-global origin\n");
            goto cleanup_storage;
        }
        target.type = (uint8_t)JUNQ_PROXY_TARGET_FEDERATION_SERVICE;
        if (junq_proxy_registry_add(
                junq_proxy_bridge_registry(ctx.proxy_bridge), &target,
                junq_seed_history_on_frame, ctx.seed_history) != JUNQ_OK) {
            fprintf(stderr, "cannot register seed-history origin\n");
            goto cleanup_storage;
        }
        target.type = (uint8_t)JUNQ_PROXY_TARGET_CUSTOM;
        if (junq_proxy_registry_add(
                junq_proxy_bridge_registry(ctx.proxy_bridge), &target,
                junq_bs_sync_proxy_on_frame, ctx.bs_sync) != JUNQ_OK) {
            fprintf(stderr, "cannot register BS sync origin\n");
            goto cleanup_storage;
        }
    }

    memset(&service_config, 0, sizeof(service_config));
    service_config.identity = &junq_id;
    service_config.transport = mesh_transport;
    service_config.roles = JUNQ_ROLE_RELAY;
    service_config.require_pow = require_pow ? 1 : 0;
    service_config.pow_params_id = junq_pow_params_id_for_bits(pow_min_bits);
    service_config.disable_instant = allow_instant ? 0 : 1;
    service_config.beacon = beacon;
    if (advertise_port != 0u) {
        service_config.advertise_host = advertise_host;
        service_config.advertise_port = advertise_port;
    }
    service_config.allow_transitive_descriptors = 1;
    service_config.tofu_trust = 1;
    service_config.tofu_transitive = 1;
    service_config.on_envelope = on_envelope;
    service_config.on_proxy_frame = node_on_proxy_frame;
    service_config.on_circuit_ready = node_on_circuit_ready;
    service_config.on_control = node_on_control;
    service_config.on_reverse_circuit = node_on_reverse_circuit;
    if (forward_delay_min_ms != 0u || forward_delay_max_ms != 0u) {
        service_config.forward_delay_min_ms = forward_delay_min_ms;
        service_config.forward_delay_max_ms = forward_delay_max_ms;
    }
    if (forward_delay_budget_ms != 0u) {
        service_config.forward_delay_budget_ms = forward_delay_budget_ms;
    }
    service_config.ctx = &ctx;
    if (trusted_entry != NULL) {
        char node_hex[JUNQ_NODE_ID_TEXT_SIZE];
        const char *colon = strchr(trusted_entry, ':');
        junq_identity pub;

        if (colon == NULL ||
            (size_t)(colon - trusted_entry) != JUNQ_NODE_ID_HEX_SIZE) {
            fprintf(stderr, "bad --trusted-entry (want NODE_HEX:PUB_FILE)\n");
            goto cleanup_storage;
        }
        memcpy(node_hex, trusted_entry, JUNQ_NODE_ID_HEX_SIZE);
        node_hex[JUNQ_NODE_ID_HEX_SIZE] = '\0';
        if (junq_node_id_from_hex(&service_config.trusted_entry.node_id,
                                  node_hex) != JUNQ_OK ||
            junq_identity_public_load(colon + 1, &pub) != JUNQ_OK) {
            fprintf(stderr, "bad --trusted-entry node or pub file\n");
            goto cleanup_storage;
        }
        service_config.trusted_entry.enabled = 1;
        memcpy(service_config.trusted_entry.sign_pk, pub.sign_pk,
               JUNQ_HYBRID_SIGN_PUBLIC_SIZE);
        service_config.trusted_entry.sign_pk_len =
            JUNQ_HYBRID_SIGN_PUBLIC_SIZE;
        ctx.relay_node_id = service_config.trusted_entry.node_id;
        ctx.relay_identity = pub;
        ctx.have_relay = 1;
    }
    service = junq_service_new(&service_config);
    if (service == NULL) {
        fprintf(stderr, "cannot create service\n");
        goto cleanup_storage;
    }
    ctx.service = service;
    ctx.transport = mesh_transport;
    junq_mesh_attach(mesh, service);

    if (sync_peer_count != 0u) {
        junq_bs_sync_worker_peer_config peer_configs[MAX_SYNC_PEERS];
        junq_bs_sync_worker_config worker_config;
        junq_policy sync_policy;
        size_t k;

        memset(peer_configs, 0, sizeof(peer_configs));
        memset(&worker_config, 0, sizeof(worker_config));
        junq_policy_default(&sync_policy);
        for (k = 0u; k < sync_peer_count; k++) {
            const char *arg = sync_peers[k];
            const char *colon = strchr(arg, ':');
            char node_hex[JUNQ_NODE_ID_TEXT_SIZE];
            junq_identity pub;
            const uint8_t *kem_pk;
            size_t kem_pk_len = 0u;

            if (colon == NULL ||
                (size_t)(colon - arg) != JUNQ_NODE_ID_HEX_SIZE) {
                fprintf(stderr, "bad --sync-peer (want NODE_HEX:PUB_FILE)\n");
                goto cleanup_service;
            }
            memcpy(node_hex, arg, JUNQ_NODE_ID_HEX_SIZE);
            node_hex[JUNQ_NODE_ID_HEX_SIZE] = '\0';
            if (junq_node_id_from_hex(&peer_configs[k].node_id,
                                      node_hex) != JUNQ_OK ||
                junq_identity_public_load(colon + 1, &pub) != JUNQ_OK) {
                fprintf(stderr, "bad --sync-peer node or pub file\n");
                goto cleanup_service;
            }
            kem_pk = junq_identity_kem_pk_for(&pub, sync_policy.onion_kem,
                                              &kem_pk_len);
            if (kem_pk == NULL ||
                kem_pk_len > sizeof(peer_configs[k].kem_pk)) {
                fprintf(stderr, "sync peer has no usable KEM key\n");
                goto cleanup_service;
            }
            memcpy(peer_configs[k].kem_pk, kem_pk, kem_pk_len);
            peer_configs[k].kem_pk_len = kem_pk_len;
        }
        worker_config.identity = &junq_id;
        worker_config.transport = mesh_transport;
        worker_config.beacon = beacon;
        worker_config.storage = ctx.bs_global_storage;
        worker_config.peers = peer_configs;
        worker_config.peer_count = sync_peer_count;
        worker_config.interval_ms = sync_interval_ms;
        ctx.sync_worker = junq_bs_sync_worker_new(&worker_config);
        if (ctx.sync_worker == NULL) {
            fprintf(stderr, "cannot create BS sync worker\n");
            goto cleanup_service;
        }
    }

    {
        char hex[JUNQ_NODE_ID_TEXT_SIZE];

        memset(&hex, 0, sizeof(hex));
        if (junq_node_id_to_hex(junq_transport_local_id(transport), hex) ==
            JUNQ_OK) {
            printf("name=%s\nnode_id=%s\nlistening_port=%u\n",
                   ctx.name, hex, (unsigned)bound_port);
            fflush(stdout);
        }
    }

    if (junq_clock_system(&clock) != JUNQ_OK) {
        goto cleanup_service;
    }
    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    {
        uint64_t last_stats_ms = 0u;
        uint64_t last_beacon_epoch = 0u;
        int have_beacon_epoch = 0;

        while (!stop_requested) {
            uint64_t now_ms = 0u;
            const junq_service_stats *stats;

            if (junq_clock_now_ms(&clock, &now_ms) != JUNQ_OK) {
                break;
            }
            ctx.now_ms = now_ms;
            (void)junq_transport_poll(mesh_transport, now_ms, 64u);
            if (control_stdin) {
                char line[65536];
                int line_status = junq_cli_poll_line(line, sizeof(line));

                if (line_status < 0) {
                    stop_requested = 1;
                } else if (line_status > 0) {
                    if (strncmp(line, "SEND\t", 5u) == 0) {
                        node_send_handle_command(&ctx, now_ms, line);
                    } else if (strcmp(line, "PING") == 0) {
                        printf("JUNQ_PONG\n");
                        fflush(stdout);
                    }
                }
            }
            if (ctx.sync_worker != NULL) {
                junq_bs_sync_worker_tick(ctx.sync_worker, now_ms);
            }
            (void)junq_beacon_tick(beacon, now_ms);
            if (ctx.have_relay && ctx.transport != NULL &&
                (now_ms >= ctx.last_seed_req_ms +
                               (ctx.have_route_seed ? 5000u : 1000u))) {
                static const uint8_t seed_req[NODE_SEED_REQ_SIZE] = {
                    'J', 'G', 'S', '1'
                };

                (void)junq_transport_send(ctx.transport,
                                          &ctx.relay_node_id,
                                          JUNQ_CHANNEL_CONTROL, seed_req,
                                          sizeof(seed_req));
                ctx.last_seed_req_ms = now_ms;
            }
            node_send_tick(&ctx, now_ms);
            {
                uint64_t epoch = 0u;
                uint8_t seed[JUNQ_BEACON_SEED_SIZE];
                int fallback = 0;

                if (junq_beacon_latest_seed(beacon, &epoch, seed, &fallback) ==
                        JUNQ_OK &&
                    (!have_beacon_epoch || epoch != last_beacon_epoch)) {
                    have_beacon_epoch = 1;
                    last_beacon_epoch = epoch;
                    printf("[system] beacon epoch=%llu seed_ready fallback=%d\n",
                           (unsigned long long)epoch, fallback);
                    fflush(stdout);
                }
            }
            stats = junq_service_stats_get(service);
            if (stats != NULL &&
                now_ms >= last_stats_ms + 30000u) {
                junq_map_entry entries[16];
                size_t map_count =
                    junq_transport_map_snapshot(transport, entries, 16u);
                const junq_mesh_stats *mesh_stats =
                    junq_mesh_stats_get(mesh);
                size_t service_map_count =
                    junq_service_map_snapshot(service, now_ms, NULL, 0u);
                const junq_bs_sync_worker_stats *worker_stats =
                    junq_bs_sync_worker_stats_get(ctx.sync_worker);

                printf("stats: peers=%zu service_map=%zu "
                       "mesh_peers=%zu cells_tx=%llu real=%llu cover=%llu "
                       "cells_rx=%llu delivered=%llu circuit_setups=%llu "
                       "circuit_cells=%llu circuit_drops=%llu "
                       "proxy_cover=%llu sync_cols=%llu sync_ins=%llu "
                       "sync_fail=%llu descriptor=%llu\n",
                       map_count, service_map_count,
                       junq_mesh_peer_count(mesh),
                       mesh_stats != NULL
                           ? (unsigned long long)mesh_stats->cells_sent
                           : 0ull,
                       mesh_stats != NULL
                           ? (unsigned long long)mesh_stats->real_sent
                           : 0ull,
                       mesh_stats != NULL
                           ? (unsigned long long)mesh_stats->cover_sent
                           : 0ull,
                       (unsigned long long)stats->cells_rx,
                       (unsigned long long)stats->delivered,
                       (unsigned long long)stats->circuit_setups,
                       (unsigned long long)stats->circuit_cells,
                       (unsigned long long)stats->circuit_drops,
                       (unsigned long long)stats->proxy_cover_drops,
                       worker_stats != NULL
                           ? (unsigned long long)worker_stats->columns_done
                           : 0ull,
                       worker_stats != NULL
                           ? (unsigned long long)worker_stats->records_inserted
                           : 0ull,
                       worker_stats != NULL
                           ? (unsigned long long)worker_stats->failures
                           : 0ull,
                       (unsigned long long)stats->descriptors);
                fflush(stdout);
                node_save_storage(&ctx);
                last_stats_ms = now_ms;
            }
            junq_cli_sleep_ms(10u);
        }
    }
    {
        size_t q;

        if (ctx.send_active.active) {
            node_send_active_clear(&ctx, ctx.now_ms);
        }
        for (q = 0u; q < MAX_PENDING_SENDS; q++) {
            if (ctx.send_queue[q].message != NULL) {
                junq_secure_zero(ctx.send_queue[q].message,
                                 ctx.send_queue[q].message_len);
                free(ctx.send_queue[q].message);
            }
        }
        junq_beacon_free(ctx.send_beacon);
        ctx.send_beacon = NULL;
    }
    node_save_storage(&ctx);
    {
        const junq_service_stats *stats = junq_service_stats_get(service);

        if (stats != NULL) {
            printf("stats: cells_rx=%llu delivered=%llu circuit_setups=%llu "
                   "circuit_cells=%llu circuit_drops=%llu "
                   "proxy_cover=%llu\n",
                   (unsigned long long)stats->cells_rx,
                   (unsigned long long)stats->delivered,
                   (unsigned long long)stats->circuit_setups,
                   (unsigned long long)stats->circuit_cells,
                   (unsigned long long)stats->circuit_drops,
                   (unsigned long long)stats->proxy_cover_drops);
        }
    }
    rc = 0;

cleanup_service:
    junq_bs_sync_worker_free(ctx.sync_worker);
    ctx.sync_worker = NULL;
    junq_service_free(service);
cleanup_storage:
    junq_blind_service_free(ctx.bs_local);
    junq_blind_service_free(ctx.bs_global);
    junq_bs_sync_proxy_free(ctx.bs_sync);
    ctx.bs_sync = NULL;
    free(ctx.seed_history);
    ctx.seed_history = NULL;
    junq_proxy_bridge_free(ctx.proxy_bridge);
    ctx.proxy_bridge = NULL;
    junq_storage_free(ctx.bs_local_storage);
    junq_storage_free(ctx.bs_global_storage);
    ctx.bs_local_storage = NULL;
    ctx.bs_global_storage = NULL;
    junq_beacon_free(beacon);
cleanup_mesh:
    junq_mesh_free(mesh);
cleanup_transport:
    junq_transport_destroy(transport);
cleanup_ids:
    junq_identity_clear(&junq_id);
    jnet_identity_clear(&jnet_id);
    return rc;
}

int main(int argc, char **argv)
{
    const char *dir = ".";
    const char *pass_env = "JUNQ_PASS";
    const char *name = NULL;
    const char *trusted_entry = NULL;
    const char *contact_files[MAX_CONTACTS];
    size_t contact_count = 0u;
    const char *advertise = NULL;
    const char *bs_dir = NULL;
    const char *peers[MAX_PEERS];
    const char *sync_peers[MAX_SYNC_PEERS];
    const char *seed_history_path = NULL;
    const char *seed_signer = NULL;
    size_t peer_count = 0u;
    size_t sync_peer_count = 0u;
    uint64_t sync_interval_ms = 30000u;
    uint64_t forward_delay_min_ms = 0u;
    uint64_t forward_delay_max_ms = 0u;
    uint64_t forward_delay_budget_ms = 0u;
    uint32_t beacon_threshold = 0u;
    uint32_t bs_columns = 0u;
    uint32_t bs_rows = 0u;
    uint8_t pow_bits = 0u;
    uint8_t pow_min_bits = 0u;
    uint16_t listen_port = 0u;
    int require_pow = 0;
    int allow_instant = 1;
    int init = 0;
    int run = 0;
    int listen = 0;
    int bind_any = 0;
    int print_envelope = 0;
    int inbox_protocol = 0;
    int control_stdin = 0;
    int i;

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--init") == 0) {
            init = 1;
        } else if (strcmp(argv[i], "--run") == 0) {
            run = 1;
        } else if (strcmp(argv[i], "--dir") == 0 && i + 1 < argc) {
            dir = argv[++i];
        } else if (strcmp(argv[i], "--pass-env") == 0 && i + 1 < argc) {
            pass_env = argv[++i];
        } else if (strcmp(argv[i], "--name") == 0 && i + 1 < argc) {
            name = argv[++i];
        } else if (strcmp(argv[i], "--listen") == 0 && i + 1 < argc) {
            if (!parse_port(argv[++i], &listen_port)) {
                fprintf(stderr, "bad --listen port\n");
                return 2;
            }
            listen = 1;
        } else if (strcmp(argv[i], "--bind-any") == 0) {
            bind_any = 1;
        } else if (strcmp(argv[i], "--peer") == 0 && i + 1 < argc) {
            if (peer_count >= MAX_PEERS) {
                fprintf(stderr, "too many --peer\n");
                return 2;
            }
            peers[peer_count++] = argv[++i];
        } else if (strcmp(argv[i], "--trusted-entry") == 0 && i + 1 < argc) {
            trusted_entry = argv[++i];
        } else if (strcmp(argv[i], "--contact") == 0 && i + 1 < argc) {
            if (contact_count >= MAX_CONTACTS) {
                fprintf(stderr, "too many --contact\n");
                return 2;
            }
            contact_files[contact_count++] = argv[++i];
        } else if (strcmp(argv[i], "--inbox-protocol") == 0) {
            inbox_protocol = 1;
        } else if (strcmp(argv[i], "--control-stdin") == 0) {
            control_stdin = 1;
        } else if (strcmp(argv[i], "--advertise") == 0 && i + 1 < argc) {
            advertise = argv[++i];
        } else if (strcmp(argv[i], "--bs-dir") == 0 && i + 1 < argc) {
            bs_dir = argv[++i];
        } else if (strcmp(argv[i], "--beacon-threshold") == 0 &&
                   i + 1 < argc) {
            char *end = NULL;
            unsigned long value = strtoul(argv[++i], &end, 10);

            if (end == argv[i] || *end != '\0' || value == 0u ||
                value > JUNQ_BEACON_MAX_PARTICIPANTS) {
                fprintf(stderr, "bad --beacon-threshold\n");
                return 2;
            }
            beacon_threshold = (uint32_t)value;
        } else if (strcmp(argv[i], "--sync-peer") == 0 && i + 1 < argc) {
            if (sync_peer_count >= MAX_SYNC_PEERS) {
                fprintf(stderr, "too many --sync-peer\n");
                return 2;
            }
            sync_peers[sync_peer_count++] = argv[++i];
        } else if (strcmp(argv[i], "--seed-history") == 0 &&
                   i + 1 < argc) {
            seed_history_path = argv[++i];
        } else if (strcmp(argv[i], "--seed-signer") == 0 &&
                   i + 1 < argc) {
            seed_signer = argv[++i];
        } else if (strcmp(argv[i], "--bs-columns") == 0 && i + 1 < argc) {
            char *end = NULL;
            unsigned long value = strtoul(argv[++i], &end, 10);

            if (end == argv[i] || *end != '\0' || value == 0u ||
                value > JUNQ_STORAGE_MAX_COLUMNS) {
                fprintf(stderr, "bad --bs-columns\n");
                return 2;
            }
            bs_columns = (uint32_t)value;
        } else if (strcmp(argv[i], "--bs-rows") == 0 && i + 1 < argc) {
            char *end = NULL;
            unsigned long value = strtoul(argv[++i], &end, 10);

            if (end == argv[i] || *end != '\0' || value == 0u ||
                value > JUNQ_STORAGE_MAX_ROWS_PER_COLUMN) {
                fprintf(stderr, "bad --bs-rows\n");
                return 2;
            }
            bs_rows = (uint32_t)value;
        } else if (strcmp(argv[i], "--forward-delay-min-ms") == 0 &&
                   i + 1 < argc) {
            char *end = NULL;
            unsigned long long value = strtoull(argv[++i], &end, 10);

            if (end == argv[i] || *end != '\0') {
                fprintf(stderr, "bad --forward-delay-min-ms\n");
                return 2;
            }
            forward_delay_min_ms = (uint64_t)value;
        } else if (strcmp(argv[i], "--forward-delay-budget-ms") == 0 &&
                   i + 1 < argc) {
            char *end = NULL;
            unsigned long long value = strtoull(argv[++i], &end, 10);

            if (end == argv[i] || *end != '\0') {
                fprintf(stderr, "bad --forward-delay-budget-ms\n");
                return 2;
            }
            forward_delay_budget_ms = (uint64_t)value;
        } else if (strcmp(argv[i], "--forward-delay-max-ms") == 0 &&
                   i + 1 < argc) {
            char *end = NULL;
            unsigned long long value = strtoull(argv[++i], &end, 10);

            if (end == argv[i] || *end != '\0') {
                fprintf(stderr, "bad --forward-delay-max-ms\n");
                return 2;
            }
            forward_delay_max_ms = (uint64_t)value;
        } else if (strcmp(argv[i], "--sync-interval-ms") == 0 &&
                   i + 1 < argc) {
            char *end = NULL;
            unsigned long long value = strtoull(argv[++i], &end, 10);

            if (end == argv[i] || *end != '\0') {
                fprintf(stderr, "bad --sync-interval-ms\n");
                return 2;
            }
            sync_interval_ms = (uint64_t)value;
        } else if (strcmp(argv[i], "--pow-bits") == 0 && i + 1 < argc) {
            char *end = NULL;
            unsigned long value = strtoul(argv[++i], &end, 10);

            if (end == argv[i] || *end != '\0' ||
                value > JUNQ_POW_MAX_BITS) {
                fprintf(stderr, "bad --pow-bits\n");
                return 2;
            }
            pow_bits = (uint8_t)value;
        } else if (strcmp(argv[i], "--pow-min-bits") == 0 && i + 1 < argc) {
            char *end = NULL;
            unsigned long value = strtoul(argv[++i], &end, 10);

            if (end == argv[i] || *end != '\0' ||
                value > JUNQ_POW_MAX_BITS) {
                fprintf(stderr, "bad --pow-min-bits\n");
                return 2;
            }
            pow_min_bits = (uint8_t)value;
        } else if (strcmp(argv[i], "--print-envelope") == 0) {
            print_envelope = 1;
        } else if (strcmp(argv[i], "--require-pow") == 0 && i + 1 < argc) {
            const char *value = argv[++i];

            if (strcmp(value, "0") == 0) {
                require_pow = 0;
            } else if (strcmp(value, "1") == 0) {
                require_pow = 1;
            } else {
                fprintf(stderr, "bad --require-pow (want 0 or 1)\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--allow-instant") == 0 &&
                   i + 1 < argc) {
            const char *value = argv[++i];

            if (strcmp(value, "0") == 0) {
                allow_instant = 0;
            } else if (strcmp(value, "1") == 0) {
                allow_instant = 1;
            } else {
                fprintf(stderr, "bad --allow-instant (want 0 or 1)\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--help") == 0) {
            usage();
            return 0;
        } else {
            fprintf(stderr, "unknown argument: %s\n", argv[i]);
            usage();
            return 2;
        }
    }

    {
        const char *passphrase = junq_cli_passphrase(pass_env);

        if (passphrase == NULL) {
            fprintf(stderr, "passphrase env %s is not set\n", pass_env);
            return 2;
        }
        if (init == run) {
            usage();
            return 2;
        }
        if (init) {
            (void)junq_cli_mkdir(dir);
            return init_node(dir, passphrase, name);
        }
        return run_node(dir, passphrase, listen, listen_port, bind_any, peers,
                        peer_count, trusted_entry, contact_files,
                        contact_count, inbox_protocol, control_stdin,
                        print_envelope, advertise, name, bs_dir,
                        beacon_threshold, sync_peers, sync_peer_count,
                        sync_interval_ms, seed_history_path, seed_signer,
                        forward_delay_min_ms, forward_delay_max_ms,
                        forward_delay_budget_ms, bs_columns, bs_rows,
                        pow_bits, require_pow, pow_min_bits, allow_instant);
    }
}
