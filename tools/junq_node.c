#include "cli_common.h"

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <jnet/identity_file.h>
#include <jnet/net.h>

#include "junq/junq.h"
#include "junq/transport_jnet.h"

#define MAX_PEERS 8u

typedef struct node_ctx {
    junq_identity self;
    junq_identity contact;
    junq_service *service;
    junq_transport *transport;
    uint64_t now_ms;
    int have_contact;
    int print_envelope;
    const char *name;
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
         "            [--contact PUB_FILE] [--print-envelope]\n"
         "            [--advertise HOST:PORT] [--name NAME]\n"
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

static void on_envelope(void *ctx, const junq_node_id *prev_hop,
                        const uint8_t *envelope, size_t len, uint64_t now_ms)
{
    node_ctx *node = (node_ctx *)ctx;

    (void)prev_hop;
    if (node == NULL || envelope == NULL || len == 0u) {
        return;
    }
    if (node->have_contact) {
        uint8_t message[JUNQ_ENVELOPE_MAX_PLAINTEXT];
        junq_envelope_info info;
        size_t message_len = 0u;

        if (junq_envelope_open(&node->self, &node->contact, envelope, len,
                               now_ms, message, sizeof(message),
                               &message_len, &info) == JUNQ_OK) {
            printf("[%s] message len=%zu: ", node->name, message_len);
            if (message_len != 0u) {
                fwrite(message, 1u, message_len, stdout);
            }
            fputc('\n', stdout);
            fflush(stdout);
            return;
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
                    const char *contact_file, int print_envelope,
                    const char *advertise, const char *name)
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
    if (contact_file != NULL) {
        if (junq_identity_public_load(contact_file, &ctx.contact) != JUNQ_OK) {
            fprintf(stderr, "cannot load contact %s\n", contact_file);
            goto cleanup_ids;
        }
        ctx.have_contact = 1;
    }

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
        beacon = junq_beacon_new(&beacon_config, on_beacon_broadcast, &ctx);
        if (beacon == NULL) {
            fprintf(stderr, "cannot create beacon\n");
            goto cleanup_mesh;
        }
    }

    memset(&service_config, 0, sizeof(service_config));
    service_config.identity = &junq_id;
    service_config.transport = mesh_transport;
    service_config.roles = JUNQ_ROLE_RELAY;
    service_config.require_pow = 0;
    service_config.beacon = beacon;
    if (advertise_port != 0u) {
        service_config.advertise_host = advertise_host;
        service_config.advertise_port = advertise_port;
    }
    service_config.allow_transitive_descriptors = 1;
    service_config.tofu_trust = 1;
    service_config.tofu_transitive = 1;
    service_config.on_envelope = on_envelope;
    service_config.ctx = &ctx;
    if (trusted_entry != NULL) {
        char node_hex[JUNQ_NODE_ID_TEXT_SIZE];
        const char *colon = strchr(trusted_entry, ':');
        junq_identity pub;

        if (colon == NULL ||
            (size_t)(colon - trusted_entry) != JUNQ_NODE_ID_HEX_SIZE) {
            fprintf(stderr, "bad --trusted-entry (want NODE_HEX:PUB_FILE)\n");
            goto cleanup_beacon;
        }
        memcpy(node_hex, trusted_entry, JUNQ_NODE_ID_HEX_SIZE);
        node_hex[JUNQ_NODE_ID_HEX_SIZE] = '\0';
        if (junq_node_id_from_hex(&service_config.trusted_entry.node_id,
                                  node_hex) != JUNQ_OK ||
            junq_identity_public_load(colon + 1, &pub) != JUNQ_OK) {
            fprintf(stderr, "bad --trusted-entry node or pub file\n");
            goto cleanup_beacon;
        }
        service_config.trusted_entry.enabled = 1;
        memcpy(service_config.trusted_entry.sign_pk, pub.sign_pk,
               JUNQ_HYBRID_SIGN_PUBLIC_SIZE);
        service_config.trusted_entry.sign_pk_len =
            JUNQ_HYBRID_SIGN_PUBLIC_SIZE;
    }
    service = junq_service_new(&service_config);
    if (service == NULL) {
        fprintf(stderr, "cannot create service\n");
        goto cleanup_beacon;
    }
    ctx.service = service;
    ctx.transport = mesh_transport;
    junq_mesh_attach(mesh, service);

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
            (void)junq_beacon_tick(beacon, now_ms);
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

                printf("stats: peers=%zu service_map=%zu "
                       "mesh_peers=%zu cells_tx=%llu real=%llu cover=%llu "
                       "cells_rx=%llu delivered=%llu circuit_setups=%llu "
                       "circuit_cells=%llu circuit_drops=%llu "
                       "descriptor=%llu\n",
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
                       (unsigned long long)stats->descriptors);
                fflush(stdout);
                last_stats_ms = now_ms;
            }
            junq_cli_sleep_ms(10u);
        }
    }
    {
        const junq_service_stats *stats = junq_service_stats_get(service);

        if (stats != NULL) {
            printf("stats: cells_rx=%llu delivered=%llu circuit_setups=%llu "
                   "circuit_cells=%llu circuit_drops=%llu\n",
                   (unsigned long long)stats->cells_rx,
                   (unsigned long long)stats->delivered,
                   (unsigned long long)stats->circuit_setups,
                   (unsigned long long)stats->circuit_cells,
                   (unsigned long long)stats->circuit_drops);
        }
    }
    rc = 0;

cleanup_service:
    junq_service_free(service);
cleanup_beacon:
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
    const char *contact_file = NULL;
    const char *advertise = NULL;
    const char *peers[MAX_PEERS];
    size_t peer_count = 0u;
    uint16_t listen_port = 0u;
    int init = 0;
    int run = 0;
    int listen = 0;
    int bind_any = 0;
    int print_envelope = 0;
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
            contact_file = argv[++i];
        } else if (strcmp(argv[i], "--advertise") == 0 && i + 1 < argc) {
            advertise = argv[++i];
        } else if (strcmp(argv[i], "--print-envelope") == 0) {
            print_envelope = 1;
        } else if (strcmp(argv[i], "--require-pow") == 0 && i + 1 < argc) {
            if (strcmp(argv[++i], "0") != 0) {
                fprintf(stderr, "demo node only supports --require-pow 0\n");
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
                        peer_count, trusted_entry, contact_file,
                        print_envelope, advertise, name);
    }
}
