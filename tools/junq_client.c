#include "cli_common.h"

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <jnet/identity_file.h>
#include <jnet/net.h>

#include "junq/blind.h"
#include "junq/junq.h"
#include "junq/proxy.h"
#include "junq/seed_history.h"
#include "junq/storage.h"
#include "junq/transport_jnet.h"

#include "circuit/circuit_wire.h"

#define MAX_HOPS 3u
#define MAX_PROXY_RESPONSES 32u
#define PROXY_HISTORY_REQ_SIZE 65536u
#define PROXY_BS_RX_MAX (2u * 1024u * 1024u)
#define PROXY_SESSION_HISTORY 41u
#define PROXY_SESSION_BS 42u

typedef struct client_ctx {
    junq_identity self;
    junq_identity contact;
    junq_circuit *circuit;
    const char *name;
    const char *peer_name;
    int have_contact;
    int ready;
    int acks;
    uint8_t proxy_payloads[MAX_PROXY_RESPONSES][JUNQ_PROXY_MAX_PAYLOAD];
    size_t proxy_payload_len[MAX_PROXY_RESPONSES];
    uint8_t proxy_flags[MAX_PROXY_RESPONSES];
    uint64_t proxy_seq[MAX_PROXY_RESPONSES];
    size_t proxy_count;
    unsigned proxy_bad;
    unsigned proxy_overflow;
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
         "  junq-client --history|--bs-put|--bs-get|--first-contact|--first-contact-get\n"
         "              --dir DIR [--pass-env ENV]\n"
         "              --peer HOST:PORT --hop NODE_HEX:PUB_FILE (1..3)\n"
         "              [--trusted-entry NODE_HEX:PUB_FILE] [--wait-ms N]\n"
         "              [--bs local|global]\n"
         "              [--to PUB_FILE] [--message TEXT] [--salt TEXT]\n"
         "              [--column N] [--from-epoch N] [--cover-ms N]\n"
         "              [--history-out FILE] [--open-wait-ms N]\n"
         "              [--bs-columns N]\n"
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

static void on_reverse_circuit(void *ctx, const junq_node_id *prev_hop,
                               const uint8_t *packet, size_t len,
                               uint64_t now_ms)
{
    client_ctx *client = (client_ctx *)ctx;
    uint8_t payload[JUNQ_PROXY_FRAME_MAX];
    size_t payload_len = 0u;
    junq_proxy_frame frame;
    size_t consumed = 0u;

    (void)prev_hop;
    (void)now_ms;
    if (client == NULL || client->circuit == NULL || packet == NULL ||
        len == 0u) {
        return;
    }
    if (junq_circuit_reverse_open(client->circuit, packet, len, payload,
                                  sizeof(payload),
                                  &payload_len) != JUNQ_OK ||
        junq_proxy_frame_decode(payload, payload_len, &frame, &consumed) !=
            JUNQ_OK ||
        frame.type != (uint8_t)JUNQ_PROXY_FRAME_DATA ||
        frame.payload_len > JUNQ_PROXY_MAX_PAYLOAD) {
        client->proxy_bad++;
        return;
    }
    if (client->proxy_count >= MAX_PROXY_RESPONSES) {
        client->proxy_overflow++;
        return;
    }
    memcpy(client->proxy_payloads[client->proxy_count], frame.payload,
           frame.payload_len);
    client->proxy_payload_len[client->proxy_count] = frame.payload_len;
    client->proxy_flags[client->proxy_count] = frame.flags;
    client->proxy_seq[client->proxy_count] = frame.seq;
    client->proxy_count++;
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
                        const char *message, uint64_t wait_ms, int instant)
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
    client_config.instant = instant;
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
                     int once, int instant)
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
    client_config.instant = instant;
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

typedef struct proxy_cover_ctx {
    junq_client *client;
    junq_circuit *circuit;
    junq_proxy_cover cover;
    int enabled;
} proxy_cover_ctx;

static junq_status proxy_cover_send_fn(void *ctx, const uint8_t *frame,
                                       size_t len, uint64_t now_ms)
{
    proxy_cover_ctx *cover = (proxy_cover_ctx *)ctx;

    if (cover == NULL || cover->client == NULL || cover->circuit == NULL ||
        frame == NULL) {
        return JUNQ_ERR_INVALID;
    }
    return junq_circuit_send_proxy(cover->client, cover->circuit, frame, len,
                                   now_ms);
}

static void proxy_cover_tick(proxy_cover_ctx *cover, uint64_t now_ms)
{
    if (cover != NULL && cover->enabled && cover->circuit != NULL &&
        cover->circuit->ready) {
        (void)junq_proxy_cover_tick(&cover->cover, now_ms);
    }
}

static void proxy_pump_ms(junq_transport *transport, junq_service *service,
                          junq_clock *clock, proxy_cover_ctx *cover,
                          unsigned ms)
{
    uint64_t start = 0u;
    uint64_t now = 0u;

    if (junq_clock_now_ms(clock, &start) != JUNQ_OK) {
        return;
    }
    while (junq_clock_now_ms(clock, &now) == JUNQ_OK &&
           now < start + (uint64_t)ms) {
        (void)junq_transport_poll(transport, now, 64u);
        (void)junq_service_tick(service, now);
        proxy_cover_tick(cover, now);
        junq_cli_sleep_ms(5u);
    }
}

static void proxy_make_target(junq_proxy_target *target, uint8_t type,
                              const junq_node_id *node_id)
{
    memset(target, 0, sizeof(*target));
    target->type = type;
    memcpy(target->federation_id, node_id->bytes,
           sizeof(target->federation_id));
    memcpy(target->target_id, node_id->bytes, sizeof(target->target_id));
}

static junq_status proxy_send_open(junq_client *client, junq_circuit *circuit,
                                   uint32_t stream_id,
                                   const junq_proxy_target *target,
                                   uint64_t now_ms)
{
    uint8_t target_buf[JUNQ_PROXY_TARGET_MAX];
    uint8_t frame_buf[JUNQ_PROXY_FRAME_MAX];
    size_t target_len = 0u;
    size_t frame_len = 0u;
    junq_proxy_frame frame;
    junq_status status;

    status = junq_proxy_target_encode(target, target_buf, sizeof(target_buf),
                                      &target_len);
    if (status != JUNQ_OK) {
        return status;
    }
    memset(&frame, 0, sizeof(frame));
    frame.type = JUNQ_PROXY_FRAME_OPEN;
    frame.stream_id = stream_id;
    frame.payload = target_buf;
    frame.payload_len = target_len;
    status = junq_proxy_frame_encode_padded(&frame, frame_buf,
                                            sizeof(frame_buf), &frame_len);
    if (status != JUNQ_OK) {
        return status;
    }
    return junq_circuit_send_proxy(client, circuit, frame_buf, frame_len,
                                   now_ms);
}

static junq_status proxy_send_data(junq_client *client, junq_circuit *circuit,
                                   uint32_t stream_id, uint64_t seq,
                                   const uint8_t *payload, size_t len,
                                   uint64_t now_ms)
{
    uint8_t frame_buf[JUNQ_PROXY_FRAME_MAX];
    size_t frame_len = 0u;
    junq_proxy_frame frame;
    junq_status status;

    memset(&frame, 0, sizeof(frame));
    frame.type = JUNQ_PROXY_FRAME_DATA;
    frame.stream_id = stream_id;
    frame.seq = seq;
    frame.payload = payload;
    frame.payload_len = len;
    status = junq_proxy_frame_encode_padded(&frame, frame_buf,
                                            sizeof(frame_buf), &frame_len);
    if (status != JUNQ_OK) {
        return status;
    }
    return junq_circuit_send_proxy(client, circuit, frame_buf, frame_len,
                                   now_ms);
}

static junq_status proxy_send_blind(junq_client *client, junq_circuit *circuit,
                                    uint32_t stream_id,
                                    const junq_blind_msg *msg,
                                    const uint8_t *payload,
                                    size_t payload_len, uint64_t seq,
                                    uint64_t now_ms)
{
    uint8_t app_buf[JUNQ_PROXY_MAX_PAYLOAD];
    size_t app_len = 0u;
    junq_status status;

    status = junq_blind_msg_encode(msg, payload, payload_len, app_buf,
                                   sizeof(app_buf), &app_len);
    if (status != JUNQ_OK) {
        return status;
    }
    return proxy_send_data(client, circuit, stream_id, seq, app_buf, app_len,
                           now_ms);
}

static int proxy_wait_response(client_ctx *ctx, junq_transport *transport,
                               junq_service *service, junq_clock *clock,
                               proxy_cover_ctx *cover, uint64_t timeout_ms)
{
    uint64_t start = 0u;
    uint64_t now = 0u;

    if (junq_clock_now_ms(clock, &start) != JUNQ_OK) {
        return 0;
    }
    while (junq_clock_now_ms(clock, &now) == JUNQ_OK &&
           now <= start + timeout_ms) {
        (void)junq_transport_poll(transport, now, 64u);
        (void)junq_service_tick(service, now);
        proxy_cover_tick(cover, now);
        if (ctx->proxy_bad != 0u) {
            return 0;
        }
        if (ctx->proxy_count > 0u &&
            (ctx->proxy_flags[ctx->proxy_count - 1u] &
             JUNQ_PROXY_FRAME_FLAG_MORE) == 0u) {
            return 1;
        }
        junq_cli_sleep_ms(10u);
    }
    return 0;
}

static int proxy_blind_get_ready(const client_ctx *ctx, uint32_t request_id,
                                 uint16_t *out_chunk_count)
{
    uint8_t seen[256];
    uint16_t count = 0u;
    unsigned seen_count = 0u;
    size_t i;

    memset(seen, 0, sizeof(seen));
    for (i = 0u; i < ctx->proxy_count; i++) {
        junq_blind_msg reply;
        const uint8_t *payload = NULL;
        size_t payload_len = 0u;

        if (junq_blind_msg_decode(ctx->proxy_payloads[i],
                                  ctx->proxy_payload_len[i], &reply,
                                  &payload, &payload_len) != JUNQ_OK ||
            reply.request_id != request_id) {
            continue;
        }
        if (reply.op == (uint8_t)JUNQ_BLIND_OP_ERROR) {
            *out_chunk_count = 0u;
            return 1;
        }
        if (reply.op != (uint8_t)JUNQ_BLIND_OP_COLUMN_DATA) {
            continue;
        }
        if (reply.chunk_count == 0u || reply.chunk_count > 256u) {
            return -1;
        }
        if (count == 0u) {
            count = reply.chunk_count;
        } else if (count != reply.chunk_count) {
            return -1;
        }
        if (reply.chunk_index < count && !seen[reply.chunk_index]) {
            seen[reply.chunk_index] = 1u;
            seen_count++;
        }
    }
    if (count != 0u && seen_count == count) {
        *out_chunk_count = count;
        return 1;
    }
    return 0;
}

static int proxy_put_record(junq_client *client, junq_circuit *circuit,
                            client_ctx *ctx, junq_transport *transport,
                            junq_service *service, junq_clock *clock,
                            proxy_cover_ctx *cover, const junq_node_id *node_id,
                            int bs_global, uint32_t stream_id,
                            const uint8_t *record, size_t record_len,
                            uint32_t column, uint32_t request_id,
                            uint64_t wait_ms, uint64_t open_wait_ms,
                            int *out_result)
{
    junq_proxy_target target;
    junq_blind_msg msg;
    uint32_t chunk_count;
    uint32_t chunk;
    uint64_t seq = 1u;
    uint64_t now = 0u;
    size_t i;

    proxy_make_target(&target, bs_global ? (uint8_t)JUNQ_PROXY_TARGET_BS_GLOBAL
                                   : (uint8_t)JUNQ_PROXY_TARGET_BS_LOCAL,
                node_id);
    ctx->proxy_count = 0u;
    ctx->proxy_bad = 0u;
    ctx->proxy_overflow = 0u;
    if (junq_clock_now_ms(clock, &now) != JUNQ_OK ||
        proxy_send_open(client, circuit, stream_id, &target, now) !=
            JUNQ_OK) {
        return 0;
    }
    proxy_pump_ms(transport, service, clock, cover,
                  (unsigned)((open_wait_ms > 60000u) ? 60000u : open_wait_ms));
    chunk_count = ((uint32_t)record_len + JUNQ_BLIND_MAX_CHUNK - 1u) /
                  JUNQ_BLIND_MAX_CHUNK;
    for (chunk = 0u; chunk < chunk_count; chunk++) {
        size_t offset = (size_t)chunk * JUNQ_BLIND_MAX_CHUNK;
        size_t len = record_len - offset;

        if (len > JUNQ_BLIND_MAX_CHUNK) {
            len = JUNQ_BLIND_MAX_CHUNK;
        }
        memset(&msg, 0, sizeof(msg));
        msg.op = (uint8_t)JUNQ_BLIND_OP_PUT;
        msg.request_id = request_id;
        msg.column = column;
        msg.generation_version = 0u;
        msg.total_len = (uint32_t)record_len;
        msg.chunk_index = (uint16_t)chunk;
        msg.chunk_count = (uint16_t)chunk_count;
        if (junq_clock_now_ms(clock, &now) != JUNQ_OK ||
            proxy_send_blind(client, circuit, stream_id, &msg,
                             record + offset, len, seq++, now) != JUNQ_OK) {
            return 0;
        }
        if (chunk + 1u < chunk_count) {
            proxy_pump_ms(transport, service, clock, cover, 5u);
        }
    }
    if (!proxy_wait_response(ctx, transport, service, clock, cover,
                             wait_ms)) {
        return 0;
    }
    for (i = 0u; i < ctx->proxy_count; i++) {
        junq_blind_msg ack;
        const uint8_t *payload = NULL;
        size_t payload_len = 0u;

        if (junq_blind_msg_decode(ctx->proxy_payloads[i], ctx->proxy_payload_len[i],
                                  &ack, &payload, &payload_len) == JUNQ_OK &&
            ack.request_id == request_id &&
            ack.op == (uint8_t)JUNQ_BLIND_OP_PUT_ACK) {
            *out_result = ack.result;
            return 1;
        }
    }
    return 0;
}

static int proxy_get_column_raw(junq_client *client, junq_circuit *circuit,
                                client_ctx *ctx, junq_transport *transport,
                                junq_service *service, junq_clock *clock,
                                proxy_cover_ctx *cover,
                                const junq_node_id *node_id, int bs_global,
                                uint32_t stream_id, uint32_t column,
                                uint64_t wait_ms, uint64_t open_wait_ms,
                                uint8_t *out, size_t out_cap, size_t *out_len,
                                int *out_error)
{
    junq_proxy_target target;
    junq_blind_msg msg;
    uint64_t now = 0u;
    uint64_t deadline = 0u;
    uint16_t chunk_count = 0u;
    uint32_t chunk;
    size_t total = 0u;
    int ready = 0;

    *out_error = 0;
    *out_len = 0u;
    proxy_make_target(&target, bs_global ? (uint8_t)JUNQ_PROXY_TARGET_BS_GLOBAL
                                   : (uint8_t)JUNQ_PROXY_TARGET_BS_LOCAL,
                node_id);
    ctx->proxy_count = 0u;
    ctx->proxy_bad = 0u;
    ctx->proxy_overflow = 0u;
    if (junq_clock_now_ms(clock, &now) != JUNQ_OK ||
        proxy_send_open(client, circuit, stream_id, &target, now) !=
            JUNQ_OK) {
        return 0;
    }
    proxy_pump_ms(transport, service, clock, cover,
                  (unsigned)((open_wait_ms > 60000u) ? 60000u : open_wait_ms));
    memset(&msg, 0, sizeof(msg));
    msg.op = (uint8_t)JUNQ_BLIND_OP_GET_COLUMN;
    msg.request_id = 2u;
    msg.column = column;
    msg.generation_version = 0u;
    if (junq_clock_now_ms(clock, &now) != JUNQ_OK ||
        proxy_send_blind(client, circuit, stream_id, &msg, NULL, 0u, 1u,
                         now) != JUNQ_OK) {
        return 0;
    }
    if (junq_clock_now_ms(clock, &now) != JUNQ_OK) {
        return 0;
    }
    deadline = now + wait_ms;
    while (junq_clock_now_ms(clock, &now) == JUNQ_OK && now <= deadline) {
        int state;

        (void)junq_transport_poll(transport, now, 64u);
        (void)junq_service_tick(service, now);
        proxy_cover_tick(cover, now);
        if (ctx->proxy_bad != 0u) {
            return 0;
        }
        state = proxy_blind_get_ready(ctx, 2u, &chunk_count);
        if (state < 0) {
            return 0;
        }
        if (state > 0) {
            ready = 1;
            break;
        }
        junq_cli_sleep_ms(10u);
    }
    if (!ready || ctx->proxy_overflow != 0u) {
        return 0;
    }
    {
        size_t i;

        for (i = 0u; i < ctx->proxy_count; i++) {
            junq_blind_msg reply;
            const uint8_t *payload = NULL;
            size_t payload_len = 0u;

            if (junq_blind_msg_decode(ctx->proxy_payloads[i],
                                      ctx->proxy_payload_len[i], &reply,
                                      &payload, &payload_len) == JUNQ_OK &&
                reply.request_id == 2u &&
                reply.op == (uint8_t)JUNQ_BLIND_OP_ERROR) {
                *out_error = 1;
                return 0;
            }
        }
    }
    for (chunk = 0u; chunk < chunk_count; chunk++) {
        int found = 0;
        size_t i;

        for (i = 0u; i < ctx->proxy_count; i++) {
            junq_blind_msg reply;
            const uint8_t *payload = NULL;
            size_t payload_len = 0u;

            if (junq_blind_msg_decode(ctx->proxy_payloads[i],
                                      ctx->proxy_payload_len[i], &reply,
                                      &payload, &payload_len) != JUNQ_OK ||
                reply.request_id != 2u ||
                reply.op != (uint8_t)JUNQ_BLIND_OP_COLUMN_DATA ||
                reply.chunk_index != chunk) {
                continue;
            }
            if (total + payload_len > out_cap) {
                return 0;
            }
            memcpy(out + total, payload, payload_len);
            total += payload_len;
            found = 1;
            break;
        }
        if (!found) {
            return 0;
        }
    }
    *out_len = total;
    return 1;
}

static int proxy_history_ready(const client_ctx *ctx, uint64_t first_seq,
                               uint64_t *out_last_seq)
{
    uint64_t last = 0u;
    size_t i;

    for (i = 0u; i < ctx->proxy_count; i++) {
        if ((ctx->proxy_flags[i] & JUNQ_PROXY_FRAME_FLAG_MORE) == 0u) {
            if (ctx->proxy_seq[i] > last) {
                last = ctx->proxy_seq[i];
            }
        }
    }
    if (last < first_seq) {
        return 0;
    }
    for (i = 0u; i < ctx->proxy_count; i++) {
        if (ctx->proxy_seq[i] == last &&
            (ctx->proxy_flags[i] & JUNQ_PROXY_FRAME_FLAG_MORE) != 0u) {
            return 0;
        }
    }
    {
        uint64_t seq;

        for (seq = first_seq; seq <= last; seq++) {
            int found = 0;

            for (i = 0u; i < ctx->proxy_count; i++) {
                if (ctx->proxy_seq[i] == seq) {
                    found = 1;
                    break;
                }
            }
            if (!found) {
                return 0;
            }
        }
    }
    *out_last_seq = last;
    return 1;
}

static int proxy_fetch_history(junq_client *client, junq_circuit *circuit,
                               client_ctx *ctx, junq_transport *transport,
                               junq_service *service, junq_clock *clock,
                               proxy_cover_ctx *cover,
                               const junq_node_id *node_id, uint64_t from_epoch,
                               uint64_t timeout_ms, uint64_t open_wait_ms,
                               junq_seedchain_entry *entries, size_t cap,
                               size_t *out_count,
                               junq_seedchain_checkpoint *out_checkpoint)
{
    junq_proxy_target target;
    junq_seed_history_request request;
    uint8_t req_bytes[JUNQ_SEED_HISTORY_REQ_SIZE];
    uint8_t *response = NULL;
    size_t response_len = 0u;
    uint64_t now = 0u;
    uint64_t last_seq = 0u;
    uint64_t deadline_ms = 0u;
    size_t i;
    int ok = 0;

    if (cap > PROXY_HISTORY_REQ_SIZE / JUNQ_SEED_HISTORY_ENTRY_WIRE_SIZE) {
        return 0;
    }
    response = (uint8_t *)calloc(1u, PROXY_HISTORY_REQ_SIZE);
    if (response == NULL) {
        return 0;
    }
    ctx->proxy_count = 0u;
    ctx->proxy_bad = 0u;
    ctx->proxy_overflow = 0u;
    proxy_make_target(&target,
                      (uint8_t)JUNQ_PROXY_TARGET_FEDERATION_SERVICE, node_id);
    if (junq_clock_now_ms(clock, &now) != JUNQ_OK ||
        proxy_send_open(client, circuit, PROXY_SESSION_HISTORY, &target,
                        now) != JUNQ_OK) {
        goto cleanup;
    }
    proxy_pump_ms(transport, service, clock, cover,
                  (unsigned)((open_wait_ms > 60000u) ? 60000u : open_wait_ms));
    memset(&request, 0, sizeof(request));
    request.from_epoch = from_epoch;
    if (junq_seed_history_request_encode(&request, req_bytes) != JUNQ_OK ||
        junq_clock_now_ms(clock, &now) != JUNQ_OK ||
        proxy_send_data(client, circuit, PROXY_SESSION_HISTORY, 1u,
                        req_bytes, sizeof(req_bytes), now) != JUNQ_OK) {
        goto cleanup;
    }
    if (junq_clock_now_ms(clock, &now) != JUNQ_OK) {
        goto cleanup;
    }
    deadline_ms = now + timeout_ms;
    while (junq_clock_now_ms(clock, &now) == JUNQ_OK &&
           now <= deadline_ms) {
        (void)junq_transport_poll(transport, now, 64u);
        (void)junq_service_tick(service, now);
        proxy_cover_tick(cover, now);
        if (ctx->proxy_bad != 0u) {
            goto cleanup;
        }
        if (proxy_history_ready(ctx, 2u, &last_seq)) {
            break;
        }
        junq_cli_sleep_ms(10u);
    }
    if (!proxy_history_ready(ctx, 2u, &last_seq)) {
        goto cleanup;
    }
    for (i = 2u; i <= last_seq; i++) {
        size_t j;
        int found = 0;

        for (j = 0u; j < ctx->proxy_count; j++) {
            if (ctx->proxy_seq[j] != i) {
                continue;
            }
            found = 1;
            if (response_len + ctx->proxy_payload_len[j] >
                PROXY_HISTORY_REQ_SIZE) {
                ctx->proxy_overflow++;
                goto cleanup;
            }
            memcpy(response + response_len, ctx->proxy_payloads[j],
                   ctx->proxy_payload_len[j]);
            response_len += ctx->proxy_payload_len[j];
            break;
        }
        if (!found) {
            goto cleanup;
        }
    }
    if (junq_seed_history_response_decode(response, response_len, entries,
                                          cap, out_count,
                                          out_checkpoint) != JUNQ_OK) {
        goto cleanup;
    }
    ok = 1;

cleanup:
    free(response);
    return ok;
}

static int proxy_mode(const char *dir, const char *passphrase,
                      const char *peer_text, const char *const *hops,
                      size_t hop_count, const char *trusted_entry,
                      int do_history, int do_bs_put, int do_bs_get,
                      int do_fc_put, int do_fc_get,
                      int bs_global, const char *to_file, const char *message,
                      const char *salt, int have_column,
                      uint32_t column_arg, uint64_t from_epoch,
                      uint64_t wait_ms, uint64_t cover_ms,
                      const char *history_out, uint64_t open_wait_ms,
                      uint32_t bs_columns)
{
    jnet_identity jnet_id;
    junq_identity junq_id;
    junq_identity hop_pub;
    junq_identity recipient;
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
    proxy_cover_ctx cover;
    junq_clock clock;
    uint64_t deadline_ms;
    junq_service_trusted_entry trusted;
    junq_seedchain_allowlist_entry allowlist[1];
    junq_seedchain_entry history[128];
    junq_seedchain_checkpoint checkpoint;
    size_t history_count = 0u;
    junq_storage_params params;
    uint8_t seed_hour[JUNQ_HASH_SIZE];
    uint8_t *record = NULL;
    uint8_t *rx = NULL;
    uint8_t *opened = NULL;
    size_t record_len = 0u;
    size_t rx_len = 0u;
    uint32_t col = column_arg;
    const char *salt_text = (salt != NULL) ? salt : "junq-cli-salt";
    uint64_t now_ms = 0u;
    uint64_t hour_epoch = 0u;
    int have_seed_hour = 0;
    int have_trusted = 0;
    int rc = 1;
    size_t i;

    memset(&route, 0, sizeof(route));
    memset(&circuit, 0, sizeof(circuit));
    memset(&ctx, 0, sizeof(ctx));
    memset(&recipient, 0, sizeof(recipient));
    memset(&trusted, 0, sizeof(trusted));
    memset(&cover, 0, sizeof(cover));
    memset(&checkpoint, 0, sizeof(checkpoint));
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
    if ((do_bs_put || do_fc_put) &&
        (to_file == NULL || message == NULL ||
         junq_identity_public_load(to_file, &recipient) != JUNQ_OK)) {
        fprintf(stderr, "--bs-put/--first-contact need valid --to and "
                        "--message\n");
        goto cleanup_ids;
    }
    if (trusted_entry != NULL) {
        if (!load_trusted_entry(trusted_entry, &trusted)) {
            fprintf(stderr, "bad --trusted-entry (want NODE_HEX:PUB_FILE)\n");
            goto cleanup_ids;
        }
        memset(allowlist, 0, sizeof(allowlist));
        allowlist[0].node_id = trusted.node_id;
        memcpy(allowlist[0].sign_pk, trusted.sign_pk,
               JUNQ_HYBRID_SIGN_PUBLIC_SIZE);
        have_trusted = 1;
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
    service_config.on_reverse_circuit = on_reverse_circuit;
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
        uint8_t circuit_id[JUNQ_CIRCUIT_ID_SIZE];
        const junq_node_id *local_id = junq_transport_local_id(transport);
        junq_status admission_status = JUNQ_OK;

        if (local_id == NULL ||
            junq_clock_now_ms(&clock, &now_ms) != JUNQ_OK ||
            junq_random(circuit_id, sizeof(circuit_id)) != JUNQ_OK) {
            admission_status = JUNQ_ERR_STATE;
        }
        if (admission_status == JUNQ_OK) {
            uint8_t digest[JUNQ_HASH_SIZE];
            uint8_t signature[JUNQ_HYBRID_SIGNATURE_SIZE];
            uint8_t admission_msg[JUNQ_CIRCUIT_ADMISSION_SIZE];
            uint64_t expires = now_ms + 60000u;

            admission_status = junq_circuit_admission_digest(
                circuit_id, local_id, expires, digest);
            if (admission_status == JUNQ_OK) {
                admission_status = junq_identity_sign(
                    &junq_id, digest, sizeof(digest), signature);
            }
            if (admission_status == JUNQ_OK) {
                admission_status = junq_circuit_admission_encode(
                    circuit_id, local_id, expires, signature, admission_msg);
            }
            if (admission_status == JUNQ_OK) {
                admission_status = junq_transport_send(
                    transport, &route.hops[0].node_id,
                    JUNQ_CHANNEL_CONTROL, admission_msg,
                    sizeof(admission_msg));
            }
        }
        if (admission_status != JUNQ_OK ||
            junq_circuit_open_with_id(client, &route, now_ms, circuit_id,
                                      &circuit) != JUNQ_OK) {
            fprintf(stderr, "circuit open failed\n");
            goto cleanup;
        }
    }
    deadline_ms = now_ms + wait_ms;
    while (!ctx.ready) {
        uint64_t now = 0u;

        if (junq_clock_now_ms(&clock, &now) != JUNQ_OK ||
            now > deadline_ms) {
            break;
        }
        (void)junq_transport_poll(transport, now, 64u);
        (void)junq_service_tick(service, now);
        junq_cli_sleep_ms(10u);
    }
    if (!ctx.ready) {
        fprintf(stderr, "circuit ready timeout\n");
        goto cleanup;
    }
    if (cover_ms != 0u) {
        junq_proxy_cover_config cover_config;

        memset(&cover_config, 0, sizeof(cover_config));
        cover_config.send = proxy_cover_send_fn;
        cover_config.ctx = &cover;
        cover_config.frame_size = JUNQ_PROXY_FRAME_MAX;
        cover_config.interval_ms = cover_ms;
        cover_config.jitter_ms = cover_ms / 2u;
        if (junq_proxy_cover_init(&cover.cover, &cover_config) != JUNQ_OK) {
            fprintf(stderr, "cannot init proxy cover\n");
            goto cleanup;
        }
        cover.client = client;
        cover.circuit = &circuit;
        cover.enabled = 1;
    }

    if (do_history || do_bs_put || do_fc_put || do_fc_get ||
        (do_bs_get && !have_column)) {
        uint64_t fetch_from = from_epoch;
        int need_hour = do_bs_put || do_fc_put || do_fc_get ||
                        (do_bs_get && !have_column);

        if (need_hour) {
            junq_storage_params_default(&params);
            if (junq_clock_now_ms(&clock, &now_ms) != JUNQ_OK ||
                junq_storage_hour_seed_epoch(&params, now_ms,
                                             &hour_epoch) != JUNQ_OK) {
                fprintf(stderr, "cannot compute hour epoch\n");
                goto cleanup;
            }
            fetch_from = (hour_epoch > 0u) ? hour_epoch - 1u : 0u;
        }
        if (!proxy_fetch_history(
                client, &circuit, &ctx, transport, service, &clock, &cover,
                &route.hops[hop_count - 1u].node_id, fetch_from, wait_ms,
                open_wait_ms, history, 128u, &history_count, &checkpoint)) {
            fprintf(stderr, "seed history request failed (bad=%u)\n",
                    ctx.proxy_bad);
            goto cleanup;
        }
        if (history_count == 0u) {
            fprintf(stderr, "seed history is empty\n");
            goto cleanup;
        }
        if (have_trusted) {
            if (junq_seedchain_verify_history(
                    history, history_count, history[0].epoch,
                    history[0].hash, &checkpoint, allowlist, 1u, 1u) !=
                JUNQ_OK) {
                fprintf(stderr, "seed history verification failed\n");
                goto cleanup;
            }
        }
        if (need_hour) {
            for (i = 0u; i < history_count; i++) {
                if (history[i].epoch == hour_epoch) {
                    memcpy(seed_hour, history[i].seed, sizeof(seed_hour));
                    have_seed_hour = 1;
                    break;
                }
            }
            if (!have_seed_hour) {
                fprintf(stderr,
                        "seed history has no seed for hour-start epoch %llu\n",
                        (unsigned long long)hour_epoch);
                goto cleanup;
            }
        }
    }

    if (do_history) {
        char hex[JUNQ_HASH_SIZE * 2u + 1u];

        memset(hex, 0, sizeof(hex));
        (void)junq_cli_hex_encode(checkpoint.head_hash, JUNQ_HASH_SIZE, hex,
                                  sizeof(hex));
        printf("history entries=%zu head_epoch=%llu head_hash=%s "
               "verified=%d\n",
               history_count, (unsigned long long)checkpoint.epoch, hex,
               have_trusted ? 1 : 0);
        for (i = 0u; i < history_count; i++) {
            char seed_hex[JUNQ_HASH_SIZE * 2u + 1u];
            char hash_hex[JUNQ_HASH_SIZE * 2u + 1u];

            memset(seed_hex, 0, sizeof(seed_hex));
            memset(hash_hex, 0, sizeof(hash_hex));
            (void)junq_cli_hex_encode(history[i].seed, JUNQ_HASH_SIZE,
                                      seed_hex, sizeof(seed_hex));
            (void)junq_cli_hex_encode(history[i].hash, JUNQ_HASH_SIZE,
                                      hash_hex, sizeof(hash_hex));
            printf("entry epoch=%llu seed=%s hash=%s\n",
                   (unsigned long long)history[i].epoch, seed_hex, hash_hex);
        }
        if (history_out != NULL) {
            size_t cp_len =
                JUNQ_SEEDCHAIN_CP_HEADER_SIZE +
                (size_t)checkpoint.signer_count *
                    JUNQ_SEEDCHAIN_SIGNER_WIRE_SIZE;
            size_t cap = JUNQ_SEED_HISTORY_RESP_HEADER_SIZE +
                         history_count * JUNQ_SEED_HISTORY_ENTRY_WIRE_SIZE +
                         cp_len;
            uint8_t *out_bytes = (uint8_t *)calloc(1u, cap);
            size_t out_len = 0u;
            FILE *out_file;

            if (out_bytes == NULL ||
                junq_seed_history_response_encode(history, history_count,
                                                  &checkpoint, out_bytes, cap,
                                                  &out_len) != JUNQ_OK) {
                free(out_bytes);
                fprintf(stderr, "cannot encode seed history output\n");
                goto cleanup;
            }
            out_file = fopen(history_out, "wb");
            if (out_file == NULL ||
                fwrite(out_bytes, 1u, out_len, out_file) != out_len ||
                fflush(out_file) != 0) {
                if (out_file != NULL) {
                    (void)fclose(out_file);
                }
                free(out_bytes);
                fprintf(stderr, "cannot write %s\n", history_out);
                goto cleanup;
            }
            (void)fclose(out_file);
            free(out_bytes);
            printf("history_out=%s bytes=%zu\n", history_out, out_len);
        }
        rc = 0;
        goto cleanup;
    }

    if (do_fc_put) {
        uint8_t fc_salt[64];
        size_t fc_salt_len = 0u;
        uint8_t *svc_rec = NULL;
        uint8_t *cnt_rec = NULL;
        uint32_t col_service = 0u;
        uint32_t col_content = 0u;
        int res1 = -1;
        int res2 = -1;
        int distinct = 0;
        unsigned attempt;
        char salt_hex[JUNQ_STORAGE_SALT_MAX * 2u + 2u];

        junq_storage_params_default(&params);
        if (bs_columns != 0u) {
            params.column_count = bs_columns;
        }
        if (salt != NULL) {
            fc_salt_len = strlen(salt);
            if (fc_salt_len == 0u || fc_salt_len > sizeof(fc_salt)) {
                fprintf(stderr, "bad --salt length (1..64)\n");
                goto cleanup;
            }
            memcpy(fc_salt, salt, fc_salt_len);
        } else {
            if (junq_random(fc_salt, 16u) != JUNQ_OK) {
                goto cleanup;
            }
            fc_salt_len = 16u;
        }
        svc_rec = (uint8_t *)calloc(1u, params.record_size);
        cnt_rec = (uint8_t *)calloc(1u, params.record_size);
        if (svc_rec == NULL || cnt_rec == NULL) {
            free(svc_rec);
            free(cnt_rec);
            fprintf(stderr, "out of memory\n");
            goto cleanup;
        }
        if (junq_clock_now_ms(&clock, &now_ms) != JUNQ_OK) {
            free(svc_rec);
            free(cnt_rec);
            goto cleanup;
        }
        for (attempt = 0u; attempt < 32u; attempt++) {
            if (attempt != 0u) {
                fc_salt[fc_salt_len - 1u] =
                    (uint8_t)('a' + (attempt % 26u));
            }
            if (junq_blind_first_contact_seal(
                    &params, seed_hour, now_ms, 0u, recipient.kem_pk,
                    fc_salt, fc_salt_len, (const uint8_t *)message,
                    strlen(message), &col_service, svc_rec,
                    params.record_size, &col_content, cnt_rec,
                    params.record_size) != JUNQ_OK) {
                break;
            }
            if (col_service != col_content) {
                distinct = 1;
                break;
            }
        }
        if (!distinct) {
            free(svc_rec);
            free(cnt_rec);
            fprintf(stderr, "cannot choose distinct first-contact columns\n");
            goto cleanup;
        }
        (void)proxy_put_record(
            client, &circuit, &ctx, transport, service, &clock, &cover,
            &route.hops[hop_count - 1u].node_id, bs_global, PROXY_SESSION_BS,
            svc_rec, params.record_size, col_service, 20u, wait_ms,
            open_wait_ms, &res1);
        (void)proxy_put_record(
            client, &circuit, &ctx, transport, service, &clock, &cover,
            &route.hops[hop_count - 1u].node_id, bs_global, PROXY_SESSION_BS,
            cnt_rec, params.record_size, col_content, 21u, wait_ms,
            open_wait_ms, &res2);
        free(svc_rec);
        free(cnt_rec);
        memset(salt_hex, 0, sizeof(salt_hex));
        (void)junq_cli_hex_encode(fc_salt, fc_salt_len, salt_hex,
                                  sizeof(salt_hex));
        printf("first_contact service_result=%d content_result=%d "
               "service_column=%u content_column=%u salt=%s\n",
               res1, res2, col_service, col_content, salt_hex);
        rc = (res1 == 0 && res2 == 0) ? 0 : 1;
        goto cleanup;
    }

    if (do_fc_get) {
        uint32_t col_service = 0u;
        uint32_t col_content = 0u;
        uint8_t fc_salt[JUNQ_STORAGE_SALT_MAX];
        size_t fc_salt_len = 0u;
        size_t raw_len = 0u;
        int have_salt = 0;
        int server_error = 0;
        size_t records;
        char salt_hex[JUNQ_STORAGE_SALT_MAX * 2u + 2u];

        junq_storage_params_default(&params);
        if (bs_columns != 0u) {
            params.column_count = bs_columns;
        }
        if (junq_storage_column_for_pk(&params, seed_hour, junq_id.kem_pk,
                                       &col_service) != JUNQ_OK) {
            fprintf(stderr, "cannot derive unsalted column\n");
            goto cleanup;
        }
        rx = (uint8_t *)calloc(1u, PROXY_BS_RX_MAX);
        opened = (uint8_t *)calloc(1u, params.record_size);
        if (rx == NULL || opened == NULL) {
            fprintf(stderr, "out of memory\n");
            goto cleanup;
        }
        if (!proxy_get_column_raw(
                client, &circuit, &ctx, transport, service, &clock, &cover,
                &route.hops[hop_count - 1u].node_id, bs_global,
                PROXY_SESSION_BS, col_service, wait_ms, open_wait_ms, rx,
                PROXY_BS_RX_MAX, &raw_len, &server_error)) {
            fprintf(stderr, "first-contact service column read failed "
                            "(error=%d)\n",
                    server_error);
            goto cleanup;
        }
        records = raw_len / params.record_size;
        for (i = 0u; i < records; i++) {
            size_t opened_len = 0u;

            if (junq_storage_record_open(
                    &junq_id, rx + i * params.record_size,
                    params.record_size, opened, params.record_size,
                    &opened_len, NULL) == JUNQ_OK &&
                junq_blind_first_contact_decode(opened, opened_len, fc_salt,
                                                sizeof(fc_salt),
                                                &fc_salt_len) == JUNQ_OK) {
                have_salt = 1;
                break;
            }
        }
        if (!have_salt) {
            fprintf(stderr, "first-contact service record not found\n");
            goto cleanup;
        }
        if (junq_storage_column_for_salt(&params, seed_hour, fc_salt,
                                         fc_salt_len,
                                         &col_content) != JUNQ_OK) {
            goto cleanup;
        }
        memset(salt_hex, 0, sizeof(salt_hex));
        (void)junq_cli_hex_encode(fc_salt, fc_salt_len, salt_hex,
                                  sizeof(salt_hex));
        printf("first_contact salt=%s service_column=%u content_column=%u\n",
               salt_hex, col_service, col_content);
        raw_len = 0u;
        server_error = 0;
        if (!proxy_get_column_raw(
                client, &circuit, &ctx, transport, service, &clock, &cover,
                &route.hops[hop_count - 1u].node_id, bs_global,
                PROXY_SESSION_BS, col_content, wait_ms, open_wait_ms, rx,
                PROXY_BS_RX_MAX, &raw_len, &server_error)) {
            fprintf(stderr, "first-contact content column read failed "
                            "(error=%d)\n",
                    server_error);
            goto cleanup;
        }
        records = raw_len / params.record_size;
        printf("column column=%u bytes=%zu records=%zu\n", col_content,
               raw_len, records);
        for (i = 0u; i < records; i++) {
            size_t opened_len = 0u;

            if (junq_storage_record_open(
                    &junq_id, rx + i * params.record_size,
                    params.record_size, opened, params.record_size,
                    &opened_len, NULL) == JUNQ_OK) {
                printf("record %zu: ", i);
                if (opened_len != 0u) {
                    (void)fwrite(opened, 1u, opened_len, stdout);
                }
                fputc('\n', stdout);
            }
        }
        rc = 0;
        goto cleanup;
    }

    if (do_bs_put) {
        junq_proxy_target target;
        uint32_t chunk_count;
        unsigned chunk;
        uint64_t seq = 1u;

        junq_storage_params_default(&params);
        if (bs_columns != 0u) {
            params.column_count = bs_columns;
        }
        if (have_column) {
            col = column_arg;
        } else if (junq_storage_column_for_salt(
                       &params, seed_hour, (const uint8_t *)salt_text,
                       strlen(salt_text), &col) != JUNQ_OK) {
            fprintf(stderr, "cannot derive column\n");
            goto cleanup;
        }
        if (col >= params.column_count) {
            fprintf(stderr, "column out of range (max %u)\n",
                    params.column_count - 1u);
            goto cleanup;
        }
        record = (uint8_t *)calloc(1u, params.record_size);
        if (record == NULL) {
            fprintf(stderr, "out of memory\n");
            goto cleanup;
        }
        if (junq_clock_now_ms(&clock, &now_ms) != JUNQ_OK ||
            junq_storage_record_seal(
                &params, seed_hour, now_ms, 0u, 0u, recipient.kem_pk,
                (const uint8_t *)message, strlen(message), record,
                params.record_size, &record_len) != JUNQ_OK) {
            fprintf(stderr, "cannot seal record\n");
            goto cleanup;
        }
        ctx.proxy_count = 0u;
        ctx.proxy_bad = 0u;
        ctx.proxy_overflow = 0u;
        proxy_make_target(&target,
                          bs_global
                              ? (uint8_t)JUNQ_PROXY_TARGET_BS_GLOBAL
                              : (uint8_t)JUNQ_PROXY_TARGET_BS_LOCAL,
                          &route.hops[hop_count - 1u].node_id);
        if (junq_clock_now_ms(&clock, &now_ms) != JUNQ_OK ||
            proxy_send_open(client, &circuit, PROXY_SESSION_BS, &target,
                            now_ms) != JUNQ_OK) {
            fprintf(stderr, "proxy open failed\n");
            goto cleanup;
        }
        proxy_pump_ms(transport, service, &clock, &cover,
                      (unsigned)((open_wait_ms > 60000u) ? 60000u
                                                         : open_wait_ms));
        chunk_count = ((uint32_t)record_len + JUNQ_BLIND_MAX_CHUNK - 1u) /
                      JUNQ_BLIND_MAX_CHUNK;
        for (chunk = 0u; chunk < chunk_count; chunk++) {
            junq_blind_msg msg;
            size_t offset = (size_t)chunk * JUNQ_BLIND_MAX_CHUNK;
            size_t len = record_len - offset;

            if (len > JUNQ_BLIND_MAX_CHUNK) {
                len = JUNQ_BLIND_MAX_CHUNK;
            }
            memset(&msg, 0, sizeof(msg));
            msg.op = JUNQ_BLIND_OP_PUT;
            msg.request_id = 1u;
            msg.column = col;
            msg.generation_version = 0u;
            msg.total_len = (uint32_t)record_len;
            msg.chunk_index = (uint16_t)chunk;
            msg.chunk_count = (uint16_t)chunk_count;
            if (junq_clock_now_ms(&clock, &now_ms) != JUNQ_OK ||
                proxy_send_blind(client, &circuit, PROXY_SESSION_BS, &msg,
                                 record + offset, len, seq++, now_ms) !=
                    JUNQ_OK) {
                fprintf(stderr, "proxy send failed\n");
                goto cleanup;
            }
            if (chunk + 1u < chunk_count) {
                proxy_pump_ms(transport, service, &clock, &cover, 5u);
            }
        }
        if (!proxy_wait_response(&ctx, transport, service, &clock, &cover,
                                 wait_ms)) {
            fprintf(stderr, "put acknowledgement timeout (bad=%u)\n",
                    ctx.proxy_bad);
            goto cleanup;
        }
        {
            junq_blind_msg ack;
            const uint8_t *ack_payload = NULL;
            size_t ack_len = 0u;

            if (junq_blind_msg_decode(ctx.proxy_payloads[0],
                                      ctx.proxy_payload_len[0], &ack,
                                      &ack_payload, &ack_len) != JUNQ_OK) {
                fprintf(stderr, "bad put acknowledgement\n");
                goto cleanup;
            }
            printf("put op=%u request_id=%u column=%u result=%d\n",
                   (unsigned)ack.op, ack.request_id, col, ack.result);
            rc = (ack.op == (uint8_t)JUNQ_BLIND_OP_PUT_ACK &&
                  ack.result == (int32_t)JUNQ_OK)
                     ? 0
                     : 1;
        }
        goto cleanup;
    }

    if (do_bs_get) {
        junq_proxy_target target;
        junq_blind_msg msg;
        uint64_t seq = 1u;

        junq_storage_params_default(&params);
        if (bs_columns != 0u) {
            params.column_count = bs_columns;
        }
        if (!have_column) {
            if (junq_storage_column_for_salt(
                    &params, seed_hour, (const uint8_t *)salt_text,
                    strlen(salt_text), &col) != JUNQ_OK) {
                fprintf(stderr, "cannot derive column\n");
                goto cleanup;
            }
        }
        if (col >= params.column_count) {
            fprintf(stderr, "column out of range (max %u)\n",
                    params.column_count - 1u);
            goto cleanup;
        }
        ctx.proxy_count = 0u;
        ctx.proxy_bad = 0u;
        ctx.proxy_overflow = 0u;
        proxy_make_target(&target,
                          bs_global
                              ? (uint8_t)JUNQ_PROXY_TARGET_BS_GLOBAL
                              : (uint8_t)JUNQ_PROXY_TARGET_BS_LOCAL,
                          &route.hops[hop_count - 1u].node_id);
        if (junq_clock_now_ms(&clock, &now_ms) != JUNQ_OK ||
            proxy_send_open(client, &circuit, PROXY_SESSION_BS, &target,
                            now_ms) != JUNQ_OK) {
            fprintf(stderr, "proxy open failed\n");
            goto cleanup;
        }
        proxy_pump_ms(transport, service, &clock, &cover,
                      (unsigned)((open_wait_ms > 60000u) ? 60000u
                                                         : open_wait_ms));
        memset(&msg, 0, sizeof(msg));
        msg.op = JUNQ_BLIND_OP_GET_COLUMN;
        msg.request_id = 2u;
        msg.column = col;
        msg.generation_version = 0u;
        if (junq_clock_now_ms(&clock, &now_ms) != JUNQ_OK ||
            proxy_send_blind(client, &circuit, PROXY_SESSION_BS, &msg,
                             NULL, 0u, seq, now_ms) != JUNQ_OK) {
            fprintf(stderr, "proxy send failed\n");
            goto cleanup;
        }
        {
            uint64_t deadline = 0u;
            uint16_t response_chunks = 0u;
            int ready = 0;

            if (junq_clock_now_ms(&clock, &now_ms) != JUNQ_OK) {
                goto cleanup;
            }
            deadline = now_ms + wait_ms;
            while (junq_clock_now_ms(&clock, &now_ms) == JUNQ_OK &&
                   now_ms <= deadline) {
                int state;

                (void)junq_transport_poll(transport, now_ms, 64u);
                (void)junq_service_tick(service, now_ms);
                proxy_cover_tick(&cover, now_ms);
                if (ctx.proxy_bad != 0u) {
                    break;
                }
                state = proxy_blind_get_ready(&ctx, 2u, &response_chunks);
                if (state < 0) {
                    fprintf(stderr, "bad column response\n");
                    goto cleanup;
                }
                if (state > 0) {
                    ready = 1;
                    break;
                }
                junq_cli_sleep_ms(10u);
            }
            if (!ready) {
                fprintf(stderr, "column response timeout (bad=%u)\n",
                        ctx.proxy_bad);
                goto cleanup;
            }
            if (ctx.proxy_overflow != 0u) {
                fprintf(stderr, "column response too large\n");
                goto cleanup;
            }
        }
        {
            uint8_t *out_buf = (uint8_t *)calloc(1u, PROXY_BS_RX_MAX);
            size_t total_expected = 0u;
            int first = 1;

            if (out_buf == NULL) {
                fprintf(stderr, "out of memory\n");
                goto cleanup;
            }
            for (i = 0u; i < ctx.proxy_count; i++) {
                junq_blind_msg reply;
                const uint8_t *reply_payload = NULL;
                size_t reply_len = 0u;

                if (junq_blind_msg_decode(ctx.proxy_payloads[i],
                                          ctx.proxy_payload_len[i], &reply,
                                          &reply_payload,
                                          &reply_len) != JUNQ_OK) {
                    continue;
                }
                if (reply.op == (uint8_t)JUNQ_BLIND_OP_ERROR) {
                    free(out_buf);
                    fprintf(stderr, "server error result=%d\n",
                            (int)reply.result);
                    goto cleanup;
                }
                if (reply.op != (uint8_t)JUNQ_BLIND_OP_COLUMN_DATA) {
                    continue;
                }
                if (first) {
                    total_expected = reply.total_len;
                    first = 0;
                }
                if (reply.chunk_count == 0u ||
                    reply.chunk_index >= reply.chunk_count) {
                    free(out_buf);
                    fprintf(stderr, "bad column chunk\n");
                    goto cleanup;
                }
                if (reply.total_len != total_expected) {
                    free(out_buf);
                    fprintf(stderr, "inconsistent column chunks\n");
                    goto cleanup;
                }
            }
            {
                uint16_t chunk;
                uint16_t chunk_count = 0u;

                for (i = 0u; i < ctx.proxy_count; i++) {
                    junq_blind_msg reply;
                    const uint8_t *reply_payload = NULL;
                    size_t reply_len = 0u;

                    if (junq_blind_msg_decode(
                            ctx.proxy_payloads[i], ctx.proxy_payload_len[i],
                            &reply, &reply_payload, &reply_len) != JUNQ_OK ||
                        reply.op != (uint8_t)JUNQ_BLIND_OP_COLUMN_DATA) {
                        continue;
                    }
                    chunk_count = reply.chunk_count;
                    break;
                }
                if (chunk_count == 0u && first) {
                    free(out_buf);
                    printf("column column=%u bytes=0 records=0\n", col);
                    rc = 0;
                    goto cleanup;
                }
                for (chunk = 0u; chunk < chunk_count; chunk++) {
                    int found = 0;

                    for (i = 0u; i < ctx.proxy_count; i++) {
                        junq_blind_msg reply;
                        const uint8_t *reply_payload = NULL;
                        size_t reply_len = 0u;

                        if (junq_blind_msg_decode(
                                ctx.proxy_payloads[i],
                                ctx.proxy_payload_len[i], &reply,
                                &reply_payload,
                                &reply_len) != JUNQ_OK ||
                            reply.op !=
                                (uint8_t)JUNQ_BLIND_OP_COLUMN_DATA ||
                            reply.chunk_index != chunk) {
                            continue;
                        }
                        found = 1;
                        if (rx_len + reply_len > PROXY_BS_RX_MAX) {
                            free(out_buf);
                            fprintf(stderr, "column data too large\n");
                            goto cleanup;
                        }
                        memcpy(out_buf + rx_len, reply_payload, reply_len);
                        rx_len += reply_len;
                        break;
                    }
                    if (!found) {
                        free(out_buf);
                        fprintf(stderr, "missing column chunk %u\n",
                                (unsigned)chunk);
                        goto cleanup;
                    }
                }
                if (chunk_count == 0u) {
                    free(out_buf);
                    fprintf(stderr, "server error\n");
                    goto cleanup;
                }
            }
            {
                uint8_t *rx_data = out_buf;

                if (rx_len != total_expected) {
                    free(out_buf);
                    fprintf(stderr, "column data incomplete (%zu/%zu)\n",
                            rx_len, total_expected);
                    goto cleanup;
                }
                /* continue using out_buf below */
                (void)rx_data;
            }
            /* Rebind out_buf usage below through rx_data rename. */
            {
                uint8_t *rx_data = out_buf;

                printf("column column=%u bytes=%zu records=%zu\n", col,
                       rx_len, rx_len / params.record_size);
                opened = (uint8_t *)calloc(1u, params.record_size);
                if (opened != NULL) {
                    size_t records = rx_len / params.record_size;

                    for (i = 0u; i < records; i++) {
                        size_t opened_len = 0u;

                        if (junq_storage_record_open(
                                &junq_id, rx_data + i * params.record_size,
                                params.record_size, opened,
                                params.record_size, &opened_len,
                                NULL) == JUNQ_OK) {
                            printf("record %zu: ", i);
                            if (opened_len != 0u) {
                                (void)fwrite(opened, 1u, opened_len,
                                             stdout);
                            }
                            fputc('\n', stdout);
                        } else {
                            printf("record %zu: <not decryptable>\n", i);
                        }
                    }
                }
                free(opened);
                opened = NULL;
                free(out_buf);
            }
        }
        rc = 0;
        goto cleanup;
    }

cleanup:
    if (cover.enabled && rc == 0) {
        printf("cover_sent=%llu\n",
               (unsigned long long)junq_proxy_cover_sent(&cover.cover));
    }
    free(record);
    free(rx);
    free(opened);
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
    const char *salt = NULL;
    const char *history_out = NULL;
    const char *hops[MAX_HOPS];
    size_t hop_count = 0u;
    uint64_t wait_ms = 20000u;
    uint64_t cover_ms = 5000u;
    uint64_t open_wait_ms = 1200u;
    uint64_t from_epoch = 0u;
    uint32_t column_arg = 0u;
    uint32_t bs_columns = 0u;
    int have_column = 0;
    int bs_global = 0;
    int init = 0;
    int send = 0;
    int chat = 0;
    int history = 0;
    int bs_put = 0;
    int bs_get = 0;
    int fc_put = 0;
    int fc_get = 0;
    int once = 0;
    int instant = 0;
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
        } else if (strcmp(argv[i], "--history") == 0) {
            history = 1;
        } else if (strcmp(argv[i], "--bs-put") == 0) {
            bs_put = 1;
        } else if (strcmp(argv[i], "--bs-get") == 0) {
            bs_get = 1;
        } else if (strcmp(argv[i], "--first-contact") == 0) {
            fc_put = 1;
        } else if (strcmp(argv[i], "--first-contact-get") == 0) {
            fc_get = 1;
        } else if (strcmp(argv[i], "--bs") == 0 && i + 1 < argc) {
            const char *mode = argv[++i];

            if (strcmp(mode, "global") == 0) {
                bs_global = 1;
            } else if (strcmp(mode, "local") == 0) {
                bs_global = 0;
            } else {
                fprintf(stderr, "--bs must be local or global\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--salt") == 0 && i + 1 < argc) {
            salt = argv[++i];
        } else if (strcmp(argv[i], "--history-out") == 0 &&
                   i + 1 < argc) {
            history_out = argv[++i];
        } else if (strcmp(argv[i], "--column") == 0 && i + 1 < argc) {
            char *end = NULL;
            unsigned long value = strtoul(argv[++i], &end, 10);

            if (end == argv[i] || *end != '\0' || value > 0xFFFFFFFFul) {
                fprintf(stderr, "bad --column\n");
                return 2;
            }
            column_arg = (uint32_t)value;
            have_column = 1;
        } else if (strcmp(argv[i], "--from-epoch") == 0 && i + 1 < argc) {
            char *end = NULL;
            unsigned long long value = strtoull(argv[++i], &end, 10);

            if (end == argv[i] || *end != '\0') {
                fprintf(stderr, "bad --from-epoch\n");
                return 2;
            }
            from_epoch = (uint64_t)value;
        } else if (strcmp(argv[i], "--bs-columns") == 0 && i + 1 < argc) {
            char *end = NULL;
            unsigned long value = strtoul(argv[++i], &end, 10);

            if (end == argv[i] || *end != '\0' || value == 0u ||
                value > JUNQ_STORAGE_MAX_COLUMNS) {
                fprintf(stderr, "bad --bs-columns\n");
                return 2;
            }
            bs_columns = (uint32_t)value;
        } else if (strcmp(argv[i], "--open-wait-ms") == 0 &&
                   i + 1 < argc) {
            char *end = NULL;
            unsigned long long value = strtoull(argv[++i], &end, 10);

            if (end == argv[i] || *end != '\0') {
                fprintf(stderr, "bad --open-wait-ms\n");
                return 2;
            }
            open_wait_ms = (uint64_t)value;
        } else if (strcmp(argv[i], "--cover-ms") == 0 && i + 1 < argc) {
            char *end = NULL;
            unsigned long long value = strtoull(argv[++i], &end, 10);

            if (end == argv[i] || *end != '\0') {
                fprintf(stderr, "bad --cover-ms\n");
                return 2;
            }
            cover_ms = (uint64_t)value;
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
        } else if (strcmp(argv[i], "--instant") == 0) {
            instant = 1;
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
        if ((init ? 1 : 0) + (send ? 1 : 0) + (chat ? 1 : 0) +
                (history ? 1 : 0) + (bs_put ? 1 : 0) + (bs_get ? 1 : 0) +
                (fc_put ? 1 : 0) + (fc_get ? 1 : 0) != 1) {
            usage();
            return 2;
        }
        if (init) {
            (void)junq_cli_mkdir(dir);
            return init_client(dir, passphrase, name);
        }
        if (history || bs_put || bs_get || fc_put || fc_get) {
            if (peer == NULL || hop_count == 0u) {
                fprintf(stderr,
                        "--history/--bs-*/--first-contact* need --peer and "
                        "--hop\n");
                return 2;
            }
            return proxy_mode(dir, passphrase, peer, hops, hop_count,
                              trusted_entry, history, bs_put, bs_get, fc_put,
                              fc_get, bs_global, to_file, message, salt,
                              have_column, column_arg, from_epoch, wait_ms,
                              cover_ms, history_out, open_wait_ms,
                              bs_columns);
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
                             message, once, instant);
        }
        if (message == NULL) {
            fprintf(stderr, "--send needs --message\n");
            return 2;
        }
        return send_message(dir, passphrase, peer, hops, hop_count, to_file,
                            message, wait_ms, instant);
    }
}
