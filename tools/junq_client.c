#include "cli_common.h"

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <jnet/identity_file.h>
#include <jnet/net.h>

#include "junq/junq.h"
#include "junq/transport_jnet.h"

#define MAX_HOPS 3u

typedef struct client_ctx {
    junq_identity self;
    junq_identity contact;
    junq_circuit *circuit;
    const char *name;
    const char *peer_name;
    int have_contact;
    int ready;
    int acks;
} client_ctx;

static volatile sig_atomic_t stop_requested = 0;

static void on_signal(int sig)
{
    (void)sig;
    stop_requested = 1;
}

static void usage(void)
{
    puts("junq-client — messaging client\n"
         "\n"
         "  junq-client --init --dir DIR [--pass-env ENV] [--name NAME]\n"
         "  junq-client --send --dir DIR [--pass-env ENV] --peer HOST:PORT\n"
         "              --hop NODE_HEX:PUB_FILE (1..3)\n"
         "              --to PUB_FILE --message TEXT [--wait-ms N]\n"
         "  junq-client --chat --dir DIR [--pass-env ENV] --peer HOST:PORT\n"
         "              --hop NODE_HEX:PUB_FILE (1..3) --to PUB_FILE\n"
         "              --trusted-entry NODE_HEX:PUB_FILE\n"
         "              [--name NAME] [--peer-name NAME]\n"
         "              [--message TEXT] [--once]\n"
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
    const char *colon = strrchr(text, ':');
    size_t host_len;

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

static void on_envelope(void *ctx, const junq_node_id *prev_hop,
                        const uint8_t *envelope, size_t len, uint64_t now_ms)
{
    client_ctx *client = (client_ctx *)ctx;
    junq_envelope_info info;
    uint8_t payload[JUNQ_ENVELOPE_MAX_PLAINTEXT];
    size_t payload_len = 0u;

    (void)prev_hop;
    if (client == NULL || client->circuit == NULL || envelope == NULL) {
        return;
    }
    if (junq_envelope_open(&client->self, &client->self, envelope, len,
                           now_ms, payload, sizeof(payload), &payload_len,
                           &info) == JUNQ_OK) {
        if (info.type == JUNQ_ENVELOPE_CONTROL &&
            payload_len == JUNQ_CIRCUIT_ID_SIZE &&
            memcmp(payload, client->circuit->circuit_id,
                   JUNQ_CIRCUIT_ID_SIZE) == 0) {
            client->circuit->ready = 1;
            client->ready = 1;
            client->acks++;
        }
        return;
    }
    if (!client->have_contact) {
        return;
    }
    if (junq_envelope_open(&client->self, &client->contact, envelope, len,
                           now_ms, payload, sizeof(payload), &payload_len,
                           &info) == JUNQ_OK &&
        (info.type == JUNQ_ENVELOPE_DATA ||
         info.type == JUNQ_ENVELOPE_RECEIPT)) {
        printf("\r[%s] %.*s\n> ",
               client->peer_name != NULL ? client->peer_name : "peer",
               (int)payload_len, (const char *)payload);
        fflush(stdout);
    }
}

static void on_circuit_ready(void *ctx, const junq_node_id *src,
                             const uint8_t circuit_id[16], uint8_t status)
{
    client_ctx *client = (client_ctx *)ctx;

    (void)src;
    if (client != NULL && client->circuit != NULL && status == 1u &&
        memcmp(circuit_id, client->circuit->circuit_id,
               JUNQ_CIRCUIT_ID_SIZE) == 0) {
        client->circuit->ready = 1;
        client->ready = 1;
    }
}

static void beacon_noop(void *ctx, const uint8_t *data, size_t len)
{
    (void)ctx;
    (void)data;
    (void)len;
}

static junq_beacon *make_dev_beacon(const junq_node_id *node_id,
                                   const junq_identity *identity)
{
    junq_beacon_config config;
    junq_beacon *beacon;

    if (junq_beacon_config_default(node_id, &config) != JUNQ_OK) {
        return NULL;
    }
    config.identity = identity;
    config.epoch_ms = 1000u;
    config.threshold = 1u;
    config.max_participants = 1u;
    beacon = junq_beacon_new(&config, beacon_noop, NULL);
    if (beacon == NULL) {
        return NULL;
    }
    (void)junq_beacon_tick(beacon, 1000u);
    (void)junq_beacon_tick(beacon, 1500u);
    (void)junq_beacon_tick(beacon, 2000u);
    return beacon;
}

static int init_client(const char *dir, const char *passphrase,
                       const char *name)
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
    if (jnet_identity_generate(&jnet_id, &jnet_config) != JNET_OK ||
        jnet_identity_save(jnet_path, &jnet_id, passphrase, NULL) != JNET_OK) {
        fprintf(stderr, "cannot create jnet identity\n");
        jnet_identity_clear(&jnet_id);
        return 1;
    }
    memset(&node_id, 0, sizeof(node_id));
    memcpy(node_id.bytes, jnet_id.id.bytes, JUNQ_NODE_ID_SIZE);
    jnet_identity_clear(&jnet_id);

    status = junq_identity_generate(&junq_id);
    if (status != JUNQ_OK ||
        junq_identity_save(junq_path, &junq_id, passphrase) != JUNQ_OK ||
        junq_identity_public_save(pub_path, &junq_id) != JUNQ_OK) {
        fprintf(stderr, "cannot create junq identity\n");
        junq_identity_clear(&junq_id);
        return 1;
    }
    printf("name=%s\n", name != NULL ? name : "client");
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

static int load_client_identity(const char *dir, const char *passphrase,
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
        fprintf(stderr, "cannot load %s\n", jnet_path);
        return 0;
    }
    if (junq_identity_load(junq_path, passphrase, junq_id) != JUNQ_OK) {
        fprintf(stderr, "cannot load %s\n", junq_path);
        jnet_identity_clear(jnet_id);
        return 0;
    }
    return 1;
}

static int wait_for_peer(junq_transport *transport, const junq_node_id *id,
                         unsigned timeout_ms)
{
    junq_clock clock;
    unsigned elapsed = 0u;

    if (junq_clock_system(&clock) != JUNQ_OK) {
        return 0;
    }
    while (elapsed < timeout_ms) {
        junq_map_entry entries[16];
        uint64_t now_ms = 0u;
        size_t count;
        size_t i;

        if (junq_clock_now_ms(&clock, &now_ms) != JUNQ_OK) {
            return 0;
        }
        (void)junq_transport_poll(transport, now_ms, 64u);
        count = junq_transport_map_snapshot(transport, entries, 16u);
        for (i = 0u; i < count; i++) {
            if (junq_node_id_equal(&entries[i].node_id, id)) {
                unsigned warmup;

                for (warmup = 0u; warmup < 1000u; warmup += 10u) {
                    if (junq_clock_now_ms(&clock, &now_ms) != JUNQ_OK) {
                        return 0;
                    }
                    (void)junq_transport_poll(transport, now_ms, 64u);
                    junq_cli_sleep_ms(10u);
                }
                return 1;
            }
        }
        junq_cli_sleep_ms(10u);
        elapsed += 10u;
    }
    return 0;
}

static int load_trusted_entry(const char *arg,
                              junq_service_trusted_entry *out)
{
    char node_hex[JUNQ_NODE_ID_TEXT_SIZE];
    const char *colon;
    junq_identity pub;

    if (arg == NULL || out == NULL) {
        return 0;
    }
    colon = strchr(arg, ':');
    if (colon == NULL ||
        (size_t)(colon - arg) != JUNQ_NODE_ID_HEX_SIZE) {
        return 0;
    }
    memcpy(node_hex, arg, JUNQ_NODE_ID_HEX_SIZE);
    node_hex[JUNQ_NODE_ID_HEX_SIZE] = '\0';
    if (junq_node_id_from_hex(&out->node_id, node_hex) != JUNQ_OK ||
        junq_identity_public_load(colon + 1, &pub) != JUNQ_OK) {
        return 0;
    }
    out->enabled = 1;
    memcpy(out->sign_pk, pub.sign_pk, JUNQ_HYBRID_SIGN_PUBLIC_SIZE);
    out->sign_pk_len = JUNQ_HYBRID_SIGN_PUBLIC_SIZE;
    return 1;
}

static int send_message(const char *dir, const char *passphrase,
                        const char *peer_text, const char *const *hops,
                        size_t hop_count, const char *to_file,
                        const char *message, uint64_t wait_ms)
{
    jnet_identity jnet_id;
    junq_identity junq_id;
    junq_identity recipient;
    junq_identity hop_pub;
    junq_jnet_peer peer;
    char peer_host[256];
    junq_transport *transport = NULL;
    junq_beacon *beacon = NULL;
    junq_service *service = NULL;
    junq_client *client = NULL;
    junq_client_config client_config;
    junq_service_config service_config;
    junq_jnet_options transport_options;
    junq_onion_route route;
    junq_circuit circuit;
    client_ctx ctx;
    junq_clock clock;
    uint64_t deadline_ms;
    size_t i;
    int rc = 1;

    memset(&route, 0, sizeof(route));
    memset(&circuit, 0, sizeof(circuit));
    memset(&ctx, 0, sizeof(ctx));
    if (hop_count == 0u || hop_count > MAX_HOPS) {
        fprintf(stderr, "--hop must be given 1..3 times\n");
        return 2;
    }
    if (jnet_net_init() != JNET_OK || jnet_crypto_init() != JNET_OK) {
        fprintf(stderr, "jnet init failed\n");
        return 1;
    }
    if (!load_client_identity(dir, passphrase, &jnet_id, &junq_id)) {
        return 1;
    }
    if (junq_identity_public_load(to_file, &recipient) != JUNQ_OK) {
        fprintf(stderr, "cannot load --to %s\n", to_file);
        goto cleanup_ids;
    }
    if (!parse_peer(peer_text, peer_host, sizeof(peer_host), &peer.port)) {
        fprintf(stderr, "bad --peer (want host:port)\n");
        goto cleanup_ids;
    }
    peer.host = peer_host;

    junq_jnet_options_init(&transport_options);
    transport_options.identity = &jnet_id;
    transport_options.roles = JUNQ_ROLE_CLIENT;
    transport_options.peers = &peer;
    transport_options.peer_count = 1u;
    transport_options.use_mesh_routing = 1;
    transport = junq_transport_jnet_new(&transport_options);
    if (transport == NULL) {
        fprintf(stderr, "cannot create transport\n");
        goto cleanup_ids;
    }
    beacon = make_dev_beacon(junq_transport_local_id(transport), &junq_id);
    if (beacon == NULL) {
        fprintf(stderr, "cannot create dev beacon\n");
        goto cleanup;
    }

    ctx.self = junq_id;
    ctx.circuit = &circuit;
    memset(&service_config, 0, sizeof(service_config));
    service_config.identity = &junq_id;
    service_config.transport = transport;
    service_config.roles = JUNQ_ROLE_CLIENT;
    service_config.require_pow = 0;
    service_config.on_envelope = on_envelope;
    service_config.on_circuit_ready = on_circuit_ready;
    service_config.ctx = &ctx;
    service = junq_service_new(&service_config);
    if (service == NULL) {
        fprintf(stderr, "cannot create service\n");
        goto cleanup;
    }

    memset(&client_config, 0, sizeof(client_config));
    client_config.identity = &junq_id;
    client_config.transport = transport;
    client_config.beacon = beacon;
    junq_policy_default(&client_config.policy);
    client_config.policy.hop_count = (uint8_t)hop_count;
    client_config.pow_params_id = JUNQ_POW_PARAMS_TEST;
    client_config.ttl_ms = 60000u;
    client = junq_client_new(&client_config);
    if (client == NULL) {
        fprintf(stderr, "cannot create client\n");
        goto cleanup;
    }

    route.hop_count = (uint8_t)hop_count;
    for (i = 0u; i < hop_count; i++) {
        const char *arg = hops[i];
        const char *colon = strchr(arg, ':');
        char node_hex[JUNQ_NODE_ID_TEXT_SIZE];
        const uint8_t *kem_pk;
        size_t kem_pk_len = 0u;

        if (colon == NULL ||
            (size_t)(colon - arg) != JUNQ_NODE_ID_HEX_SIZE) {
            fprintf(stderr, "bad --hop (want NODE_HEX:PUB_FILE)\n");
            goto cleanup;
        }
        memcpy(node_hex, arg, JUNQ_NODE_ID_HEX_SIZE);
        node_hex[JUNQ_NODE_ID_HEX_SIZE] = '\0';
        if (junq_node_id_from_hex(&route.hops[i].node_id, node_hex) !=
                JUNQ_OK ||
            junq_identity_public_load(colon + 1, &hop_pub) != JUNQ_OK) {
            fprintf(stderr, "cannot load hop %s\n", arg);
            goto cleanup;
        }
        kem_pk = junq_identity_kem_pk_for(&hop_pub,
                                          client_config.policy.onion_kem,
                                          &kem_pk_len);
        if (kem_pk == NULL || kem_pk_len > sizeof(route.hops[i].kem_pk)) {
            fprintf(stderr, "hop %zu has no usable KEM key\n", i);
            goto cleanup;
        }
        memcpy(route.hops[i].kem_pk, kem_pk, kem_pk_len);
        route.hops[i].kem_pk_len = kem_pk_len;
    }

    if (junq_clock_system(&clock) != JUNQ_OK) {
        goto cleanup;
    }
    if (!wait_for_peer(transport, &route.hops[0].node_id, 5000u)) {
        fprintf(stderr, "relay route timeout\n");
        goto cleanup;
    }
    {
        uint64_t now_ms = 0u;
        junq_status status;

        (void)junq_clock_now_ms(&clock, &now_ms);
        status = junq_circuit_open(client, &route, now_ms, &circuit);
        if (status != JUNQ_OK) {
            fprintf(stderr, "circuit open failed: %d\n", (int)status);
            goto cleanup;
        }
        deadline_ms = now_ms + wait_ms;
    }
    while (!ctx.ready && !stop_requested) {
        uint64_t now_ms = 0u;

        if (junq_clock_now_ms(&clock, &now_ms) != JUNQ_OK ||
            now_ms > deadline_ms) {
            break;
        }
        (void)junq_transport_poll(transport, now_ms, 64u);
        (void)junq_service_tick(service, now_ms);
        junq_cli_sleep_ms(10u);
    }
    if (!ctx.ready) {
        fprintf(stderr, "circuit ready timeout\n");
        goto cleanup;
    }
    {
        uint64_t now_ms = 0u;
        junq_status status;

        (void)junq_clock_now_ms(&clock, &now_ms);
        status = junq_circuit_send(client, &circuit, &recipient,
                                   (const uint8_t *)message, strlen(message),
                                   now_ms);
        if (status != JUNQ_OK) {
            fprintf(stderr, "send failed: %d\n", (int)status);
            goto cleanup;
        }
        deadline_ms = now_ms + 1500u;
        while (!stop_requested) {
            if (junq_clock_now_ms(&clock, &now_ms) != JUNQ_OK ||
                now_ms > deadline_ms) {
                break;
            }
            (void)junq_transport_poll(transport, now_ms, 64u);
            (void)junq_service_tick(service, now_ms);
            junq_cli_sleep_ms(10u);
        }
        (void)junq_circuit_close(client, &circuit, now_ms);
        printf("sent=1 bytes=%zu\n", strlen(message));
        fflush(stdout);
    }
    rc = 0;

cleanup:
    junq_client_free(client);
    junq_service_free(service);
    junq_beacon_free(beacon);
    junq_transport_destroy(transport);
cleanup_ids:
    junq_identity_clear(&junq_id);
    jnet_identity_clear(&jnet_id);
    return rc;
}

static int chat_mode(const char *dir, const char *passphrase,
                     const char *peer_text, const char *const *hops,
                     size_t hop_count, const char *to_file,
                     const char *trusted_entry, const char *name,
                     const char *peer_name, const char *initial_message,
                     int once)
{
    jnet_identity jnet_id;
    junq_identity junq_id;
    junq_identity recipient;
    junq_identity hop_pub;
    junq_jnet_peer peer;
    char peer_host[256];
    junq_transport *transport = NULL;
    junq_beacon *beacon = NULL;
    junq_service *service = NULL;
    junq_client *client = NULL;
    junq_client_config client_config;
    junq_service_config service_config;
    junq_jnet_options transport_options;
    junq_onion_route route;
    junq_circuit circuit;
    client_ctx ctx;
    junq_clock clock;
    uint64_t now_ms = 0u;
    size_t i;
    int rc = 1;
    int announced = 0;

    memset(&route, 0, sizeof(route));
    memset(&circuit, 0, sizeof(circuit));
    memset(&ctx, 0, sizeof(ctx));
    if (hop_count == 0u || hop_count > MAX_HOPS || trusted_entry == NULL) {
        fprintf(stderr, "--chat needs --hop (1..3) and --trusted-entry\n");
        return 2;
    }
    if (jnet_net_init() != JNET_OK || jnet_crypto_init() != JNET_OK) {
        fprintf(stderr, "jnet init failed\n");
        return 1;
    }
    if (!load_client_identity(dir, passphrase, &jnet_id, &junq_id)) {
        return 1;
    }
    if (junq_identity_public_load(to_file, &recipient) != JUNQ_OK) {
        fprintf(stderr, "cannot load --to %s\n", to_file);
        goto cleanup_ids;
    }
    if (!parse_peer(peer_text, peer_host, sizeof(peer_host), &peer.port)) {
        fprintf(stderr, "bad --peer (want host:port)\n");
        goto cleanup_ids;
    }
    peer.host = peer_host;

    junq_jnet_options_init(&transport_options);
    transport_options.identity = &jnet_id;
    transport_options.roles = JUNQ_ROLE_CLIENT;
    transport_options.peers = &peer;
    transport_options.peer_count = 1u;
    transport_options.use_mesh_routing = 1;
    transport = junq_transport_jnet_new(&transport_options);
    if (transport == NULL) {
        fprintf(stderr, "cannot create transport\n");
        goto cleanup_ids;
    }
    beacon = make_dev_beacon(junq_transport_local_id(transport), &junq_id);
    if (beacon == NULL) {
        fprintf(stderr, "cannot create dev beacon\n");
        goto cleanup;
    }

    ctx.self = junq_id;
    ctx.contact = recipient;
    ctx.have_contact = 1;
    ctx.circuit = &circuit;
    ctx.name = name;
    ctx.peer_name = peer_name;
    memset(&service_config, 0, sizeof(service_config));
    service_config.identity = &junq_id;
    service_config.transport = transport;
    service_config.roles = JUNQ_ROLE_CLIENT;
    service_config.require_pow = 0;
    service_config.on_envelope = on_envelope;
    service_config.on_circuit_ready = on_circuit_ready;
    service_config.ctx = &ctx;
    if (!load_trusted_entry(trusted_entry, &service_config.trusted_entry)) {
        fprintf(stderr, "bad --trusted-entry (want NODE_HEX:PUB_FILE)\n");
        goto cleanup;
    }
    service = junq_service_new(&service_config);
    if (service == NULL) {
        fprintf(stderr, "cannot create service\n");
        goto cleanup;
    }

    memset(&client_config, 0, sizeof(client_config));
    client_config.identity = &junq_id;
    client_config.transport = transport;
    client_config.beacon = beacon;
    junq_policy_default(&client_config.policy);
    client_config.policy.hop_count = (uint8_t)hop_count;
    client_config.pow_params_id = JUNQ_POW_PARAMS_TEST;
    client_config.ttl_ms = 60000u;
    client = junq_client_new(&client_config);
    if (client == NULL) {
        fprintf(stderr, "cannot create client\n");
        goto cleanup;
    }

    route.hop_count = (uint8_t)hop_count;
    for (i = 0u; i < hop_count; i++) {
        const char *arg = hops[i];
        const char *colon = strchr(arg, ':');
        char node_hex[JUNQ_NODE_ID_TEXT_SIZE];
        const uint8_t *kem_pk;
        size_t kem_pk_len = 0u;

        if (colon == NULL ||
            (size_t)(colon - arg) != JUNQ_NODE_ID_HEX_SIZE) {
            fprintf(stderr, "bad --hop (want NODE_HEX:PUB_FILE)\n");
            goto cleanup;
        }
        memcpy(node_hex, arg, JUNQ_NODE_ID_HEX_SIZE);
        node_hex[JUNQ_NODE_ID_HEX_SIZE] = '\0';
        if (junq_node_id_from_hex(&route.hops[i].node_id, node_hex) !=
                JUNQ_OK ||
            junq_identity_public_load(colon + 1, &hop_pub) != JUNQ_OK) {
            fprintf(stderr, "cannot load hop %s\n", arg);
            goto cleanup;
        }
        kem_pk = junq_identity_kem_pk_for(&hop_pub,
                                          client_config.policy.onion_kem,
                                          &kem_pk_len);
        if (kem_pk == NULL || kem_pk_len > sizeof(route.hops[i].kem_pk)) {
            fprintf(stderr, "hop %zu has no usable KEM key\n", i);
            goto cleanup;
        }
        memcpy(route.hops[i].kem_pk, kem_pk, kem_pk_len);
        route.hops[i].kem_pk_len = kem_pk_len;
    }

    if (junq_clock_system(&clock) != JUNQ_OK) {
        goto cleanup;
    }
    printf("[system] connecting to relay...\n");
    fflush(stdout);
    if (!wait_for_peer(transport, &route.hops[0].node_id, 8000u)) {
        fprintf(stderr, "relay route timeout\n");
        goto cleanup;
    }
    (void)junq_clock_now_ms(&clock, &now_ms);
    {
        junq_status status = junq_circuit_open(client, &route, now_ms,
                                               &circuit);

        if (status != JUNQ_OK) {
            fprintf(stderr, "circuit open failed: %d\n", (int)status);
            goto cleanup;
        }
    }
    junq_circuit_set_auto_reopen(&circuit, 1);
    printf("[system] opening circuit as %s...\n",
           name != NULL ? name : "client");
    fflush(stdout);

    {
        int sent_initial = 0;
        int stdin_eof = once ? 1 : 0;
        uint64_t exit_at_ms = 0u;

        while (!stop_requested) {
            char line[512];
            int got = 0;

            (void)junq_clock_now_ms(&clock, &now_ms);
            (void)junq_circuit_tick(client, &circuit, now_ms);
            (void)junq_transport_poll(transport, now_ms, 64u);
            (void)junq_service_tick(service, now_ms);
            if (circuit.ready && !announced) {
                printf("\r[system] connected. type /quit to exit.\n> ");
                fflush(stdout);
                announced = 1;
                if (initial_message != NULL && !sent_initial) {
                    junq_status status = junq_circuit_send(
                        client, &circuit, &recipient,
                        (const uint8_t *)initial_message,
                        strlen(initial_message), now_ms);

                    if (status != JUNQ_OK) {
                        printf("[system] send failed: %d\n", (int)status);
                    } else {
                        printf("[you] %s\n> ", initial_message);
                    }
                    fflush(stdout);
                    sent_initial = 1;
                    exit_at_ms = once ? now_ms + 1000u : 0u;
                } else if (once) {
                    exit_at_ms = now_ms + 500u;
                }
            } else if (!circuit.ready && announced) {
                printf("\r[system] circuit lost, reconnecting...\n> ");
                fflush(stdout);
                announced = 0;
            }
            if (exit_at_ms != 0u && now_ms >= exit_at_ms) {
                break;
            }
            if (!stdin_eof) {
                got = junq_cli_poll_line(line, sizeof(line));
                if (got < 0) {
                    if (!once) {
                        break;
                    }
                    stdin_eof = 1;
                    got = 0;
                }
            }
            if (got == 1) {
                if (strcmp(line, "/quit") == 0 ||
                    strcmp(line, "/exit") == 0) {
                    break;
                }
                if (strcmp(line, "/help") == 0) {
                    printf("[system] /help /status /quit; anything else is sent\n> ");
                    fflush(stdout);
                    continue;
                }
                if (strcmp(line, "/status") == 0) {
                    printf("[system] ready=%d key_generation=%u\n> ",
                           circuit.ready,
                           (unsigned)circuit.key_generation);
                    fflush(stdout);
                    continue;
                }
                if (line[0] == '\0') {
                    printf("> ");
                    fflush(stdout);
                    continue;
                }
                if (!circuit.ready) {
                    printf("[system] circuit is not ready yet\n> ");
                    fflush(stdout);
                    continue;
                }
                {
                    junq_status status = junq_circuit_send(
                        client, &circuit, &recipient,
                        (const uint8_t *)line, strlen(line), now_ms);

                    if (status != JUNQ_OK) {
                        printf("[system] send failed: %d\n> ",
                               (int)status);
                    } else {
                        printf("> ");
                    }
                    fflush(stdout);
                }
            } else {
                junq_cli_sleep_ms(10u);
            }
        }
    }
    (void)junq_circuit_close(client, &circuit, now_ms);
    rc = 0;

cleanup:
    junq_client_free(client);
    junq_service_free(service);
    junq_beacon_free(beacon);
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
    const char *peer_name = "peer";
    const char *peer = NULL;
    const char *to_file = NULL;
    const char *message = NULL;
    const char *trusted_entry = NULL;
    const char *hops[MAX_HOPS];
    size_t hop_count = 0u;
    uint64_t wait_ms = 20000u;
    int init = 0;
    int send = 0;
    int chat = 0;
    int once = 0;
    int i;

    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--init") == 0) {
            init = 1;
        } else if (strcmp(argv[i], "--send") == 0) {
            send = 1;
        } else if (strcmp(argv[i], "--chat") == 0) {
            chat = 1;
        } else if (strcmp(argv[i], "--once") == 0) {
            once = 1;
        } else if (strcmp(argv[i], "--dir") == 0 && i + 1 < argc) {
            dir = argv[++i];
        } else if (strcmp(argv[i], "--pass-env") == 0 && i + 1 < argc) {
            pass_env = argv[++i];
        } else if (strcmp(argv[i], "--name") == 0 && i + 1 < argc) {
            name = argv[++i];
        } else if (strcmp(argv[i], "--peer-name") == 0 && i + 1 < argc) {
            peer_name = argv[++i];
        } else if (strcmp(argv[i], "--trusted-entry") == 0 && i + 1 < argc) {
            trusted_entry = argv[++i];
        } else if (strcmp(argv[i], "--peer") == 0 && i + 1 < argc) {
            peer = argv[++i];
        } else if (strcmp(argv[i], "--hop") == 0 && i + 1 < argc) {
            if (hop_count >= MAX_HOPS) {
                fprintf(stderr, "too many --hop\n");
                return 2;
            }
            hops[hop_count++] = argv[++i];
        } else if (strcmp(argv[i], "--to") == 0 && i + 1 < argc) {
            to_file = argv[++i];
        } else if (strcmp(argv[i], "--message") == 0 && i + 1 < argc) {
            message = argv[++i];
        } else if (strcmp(argv[i], "--wait-ms") == 0 && i + 1 < argc) {
            wait_ms = strtoull(argv[++i], NULL, 10);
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
        if ((init ? 1 : 0) + (send ? 1 : 0) + (chat ? 1 : 0) != 1) {
            usage();
            return 2;
        }
        if (init) {
            (void)junq_cli_mkdir(dir);
            return init_client(dir, passphrase, name);
        }
        if (peer == NULL || to_file == NULL || hop_count == 0u) {
            fprintf(stderr, "--send/--chat need --peer, --hop and --to\n");
            return 2;
        }
        if (chat) {
            if (trusted_entry == NULL) {
                fprintf(stderr, "--chat needs --trusted-entry\n");
                return 2;
            }
            return chat_mode(dir, passphrase, peer, hops, hop_count,
                             to_file, trusted_entry, name, peer_name,
                             message, once);
        }
        if (message == NULL) {
            fprintf(stderr, "--send needs --message\n");
            return 2;
        }
        return send_message(dir, passphrase, peer, hops, hop_count, to_file,
                            message, wait_ms);
    }
}
