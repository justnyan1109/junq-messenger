#include "junq/beacon.h"
#include "junq/circuit.h"
#include "junq/client.h"
#include "junq/cover.h"
#include "junq/envelope.h"
#include "junq/identity.h"
#include "junq/onion.h"
#include "junq/pow.h"
#include "junq/service.h"
#include "junq/transport.h"

#include <string.h>

#include "circuit/circuit_wire.h"
#include "test.h"

#define NODE_COUNT 4u
#define IDX_A 0u
#define IDX_R1 1u
#define IDX_R2 2u
#define IDX_R3 3u

typedef struct seed_net {
    junq_beacon *beacons[NODE_COUNT];
    junq_transport *transports[NODE_COUNT];
    junq_node_id ids[NODE_COUNT];
    size_t count;
    size_t self;
} seed_net;

typedef struct circuit_ready_ctx {
    junq_circuit *circuit;
    junq_identity identity;
    junq_node_id final_hop;
    int ready;
    int direct_ready;
    int onion_ready;
    unsigned rekey_acks;
} circuit_ready_ctx;

static void on_circuit_ready(void *ctx, const junq_node_id *src,
                             const uint8_t circuit_id[16], uint8_t status)
{
    circuit_ready_ctx *ready = (circuit_ready_ctx *)ctx;

    if (ready == NULL || ready->circuit == NULL || src == NULL ||
        status != 1u ||
        !junq_node_id_equal(src, &ready->final_hop) ||
        memcmp(circuit_id, ready->circuit->circuit_id,
               JUNQ_CIRCUIT_ID_SIZE) != 0) {
        return;
    }
    ready->circuit->ready = 1;
    ready->ready = 1;
    ready->direct_ready = 1;
}

static void on_ack_envelope(void *ctx, const junq_node_id *prev_hop,
                            const uint8_t *envelope, size_t len,
                            uint64_t now_ms)
{
    circuit_ready_ctx *ready = (circuit_ready_ctx *)ctx;
    junq_envelope_info info;
    uint8_t payload[JUNQ_CIRCUIT_REKEY_ACK_SIZE];
    size_t payload_len = 0u;

    (void)prev_hop;
    if (ready == NULL || ready->circuit == NULL || envelope == NULL ||
        len == 0u) {
        return;
    }
    if (junq_envelope_open(&ready->identity, &ready->identity, envelope, len,
                           now_ms, payload, sizeof(payload), &payload_len,
                           &info) != JUNQ_OK) {
        return;
    }
    if (info.type != JUNQ_ENVELOPE_CONTROL) {
        return;
    }
    if (payload_len == JUNQ_CIRCUIT_ID_SIZE &&
        memcmp(payload, ready->circuit->circuit_id,
               JUNQ_CIRCUIT_ID_SIZE) == 0) {
        ready->circuit->ready = 1;
        ready->ready = 1;
        ready->onion_ready = 1;
        return;
    }
    if (payload_len == JUNQ_CIRCUIT_REKEY_ACK_SIZE &&
        junq_circuit_on_rekey_ack(ready->circuit, payload, payload_len,
                                  now_ms) == JUNQ_OK) {
        ready->rekey_acks++;
    }
}

typedef struct recipient_ctx_t {
    junq_identity recipient;
    junq_identity sender;
    junq_identity decoy;
    unsigned count;
    junq_status last_status;
    uint8_t data[256];
    size_t len;
    junq_node_id prev_hop;
    size_t last_sender_index;
} recipient_ctx_t;

static junq_node_id make_id(uint8_t tag)
{
    junq_node_id id = {{0u}};

    id.bytes[0] = 0xC0u;
    id.bytes[31] = tag;
    return id;
}

static void seed_broadcast(void *ctx, const uint8_t *data, size_t len)
{
    seed_net *net = (seed_net *)ctx;
    size_t i;

    for (i = 0u; i < net->count; i++) {
        if (i != net->self) {
            (void)junq_transport_send(net->transports[net->self],
                                      &net->ids[i], JUNQ_CHANNEL_CONTROL,
                                      data, len);
        }
    }
}

static void pump_rounds(seed_net *net, uint64_t now_ms, unsigned rounds)
{
    unsigned r;
    size_t i;

    for (r = 0u; r < rounds; r++) {
        for (i = 0u; i < net->count; i++) {
            (void)junq_transport_poll(net->transports[i], now_ms, 64u);
        }
    }
}

static void pump_until(seed_net *net, uint64_t now_ms, unsigned *counter,
                       unsigned want, unsigned max_rounds)
{
    unsigned r;

    for (r = 0u; r < max_rounds && *counter < want; r++) {
        pump_rounds(net, now_ms, 1u);
    }
}

static void tick_seeds(seed_net *net, junq_manual_clock *manual,
                       uint64_t now_ms)
{
    size_t i;

    junq_manual_clock_set(manual, now_ms);
    for (i = 0u; i < net->count; i++) {
        net->self = i;
        JUNQ_TEST_CHECK_EQ(junq_beacon_tick(net->beacons[i], now_ms), JUNQ_OK);
    }
    pump_rounds(net, now_ms, 8u);
}

static void on_recipient(void *ctx, const junq_node_id *prev_hop,
                         const uint8_t *envelope, size_t len, uint64_t now_ms)
{
    recipient_ctx_t *recipient = (recipient_ctx_t *)ctx;
    junq_identity contacts[2];
    size_t sender_index = 0u;
    size_t out_len = 0u;

    if (prev_hop == NULL || envelope == NULL || len == 0u) {
        recipient->last_status = JUNQ_ERR_INVALID;
        return;
    }
    contacts[0] = recipient->decoy;
    contacts[1] = recipient->sender;
    recipient->last_status = junq_envelope_open_any(
        &recipient->recipient, contacts, 2u, envelope, len, now_ms,
        recipient->data, sizeof(recipient->data), &out_len, NULL,
        &sender_index);
    if (recipient->last_status == JUNQ_OK) {
        recipient->last_sender_index = sender_index;
        if (sender_index != 1u) {
            recipient->last_status = JUNQ_ERR_CRYPTO;
            return;
        }
        recipient->count++;
        recipient->len = out_len;
        recipient->prev_hop = *prev_hop;
    }
}

static void make_route(junq_onion_route *route, const junq_node_id *ids,
                       const junq_identity *identities,
                       const junq_policy *policy)
{
    size_t i;

    memset(route, 0, sizeof(*route));
    route->hop_count = policy->hop_count;
    for (i = 0u; i < route->hop_count; i++) {
        size_t pk_len = 0u;
        const uint8_t *pk = junq_identity_kem_pk_for(
            &identities[IDX_R1 + i], policy->onion_kem, &pk_len);

        route->hops[i].node_id = ids[IDX_R1 + i];
        if (pk != NULL) {
            memcpy(route->hops[i].kem_pk, pk, pk_len);
            route->hops[i].kem_pk_len = pk_len;
        }
    }
}

int main(void)
{
    junq_loopback_net *net = NULL;
    junq_transport *transports[NODE_COUNT] = {NULL, NULL, NULL, NULL};
    junq_service *services[NODE_COUNT] = {NULL, NULL, NULL, NULL};
    junq_beacon *beacons[NODE_COUNT] = {NULL, NULL, NULL, NULL};
    junq_client *client = NULL;
    junq_client *compact_client = NULL;
    junq_cover *cover = NULL;
    junq_client *batch_client = NULL;
    junq_circuit circuit;
    circuit_ready_ctx circuit_ready;
    junq_identity identities[NODE_COUNT];
    junq_identity recipient;
    junq_manual_clock manual;
    junq_clock clock;
    seed_net seed;
    recipient_ctx_t recipient_ctx;
    junq_onion_route route;
    junq_onion_route compact_route;
    junq_policy compact_policy;
    junq_node_id ids[NODE_COUNT];
    uint8_t seed_epoch1[JUNQ_BEACON_SEED_SIZE];
    uint8_t seed_other[JUNQ_BEACON_SEED_SIZE];
    uint8_t route_id[JUNQ_ROUTE_ID_SIZE];
    uint8_t envelope[JUNQ_ENVELOPE_MAX_SIZE];
    size_t envelope_len = 0u;
    junq_policy policy;
    junq_service_descriptor descriptor;
    junq_service_reputation reputation;
    junq_cell cell;
    junq_route_ticket bad_ticket;
    junq_route_ticket good_ticket;
    size_t i;
    uint64_t latest_epoch = 0u;
    int fallback = 0;
    static const char message[] = "post-quantum onion through three relays";
    static const char compact_message[] = "compact: ec onion, pq envelope";
    static const char batch_message[] = "batched message";

    memset(identities, 0, sizeof(identities));
    memset(&recipient, 0, sizeof(recipient));
    memset(&seed, 0, sizeof(seed));
    memset(&recipient_ctx, 0, sizeof(recipient_ctx));
    memset(&route, 0, sizeof(route));
    memset(&circuit, 0, sizeof(circuit));
    memset(&circuit_ready, 0, sizeof(circuit_ready));
    circuit_ready.circuit = &circuit;

    JUNQ_TEST_CHECK_EQ(junq_crypto_init(), JUNQ_OK);
    net = junq_loopback_net_new(8u);
    JUNQ_TEST_CHECK(net != NULL);
    if (net == NULL) {
        goto cleanup;
    }
    junq_manual_clock_init(&manual, 0u);
    JUNQ_TEST_CHECK_EQ(junq_manual_clock_as_clock(&manual, &clock), JUNQ_OK);

    seed.count = NODE_COUNT;
    for (i = 0u; i < NODE_COUNT; i++) {
        junq_beacon_config beacon_config;
        junq_role_flags roles =
            (i == IDX_A) ? JUNQ_ROLE_CLIENT : JUNQ_ROLE_RELAY;

        JUNQ_TEST_CHECK_EQ(junq_identity_generate(&identities[i]), JUNQ_OK);
        ids[i] = make_id((uint8_t)(1u + i));
        transports[i] = junq_loopback_transport_new(net, &ids[i], roles);
        JUNQ_TEST_CHECK(transports[i] != NULL);
        if (transports[i] == NULL) {
            goto cleanup;
        }
        seed.ids[i] = ids[i];
        seed.transports[i] = transports[i];

        JUNQ_TEST_CHECK_EQ(junq_beacon_config_default(&ids[i],
                                                      &beacon_config),
                           JUNQ_OK);
        beacon_config.identity = &identities[i];
        beacon_config.epoch_ms = 1000u;
        beacon_config.threshold = 2u;
        beacon_config.max_participants = NODE_COUNT;
        beacons[i] = junq_beacon_new(&beacon_config, seed_broadcast, &seed);
        JUNQ_TEST_CHECK(beacons[i] != NULL);
        if (beacons[i] == NULL) {
            goto cleanup;
        }
        seed.beacons[i] = beacons[i];
    }
    JUNQ_TEST_CHECK_EQ(junq_identity_generate(&recipient), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_identity_generate(&recipient_ctx.decoy),
                       JUNQ_OK);
    recipient_ctx.recipient = recipient;
    recipient_ctx.sender = identities[IDX_A];
    circuit_ready.final_hop = ids[IDX_R3];
    circuit_ready.identity = identities[IDX_A];

    for (i = 0u; i < NODE_COUNT; i++) {
        junq_service_config service_config;
        junq_service_peer_policy peer_policies[2];

        memset(&service_config, 0, sizeof(service_config));
        memset(peer_policies, 0, sizeof(peer_policies));
        service_config.identity = &identities[i];
        service_config.transport = transports[i];
        service_config.roles = (i == IDX_A) ? JUNQ_ROLE_CLIENT
                                            : JUNQ_ROLE_RELAY;
        service_config.beacon = beacons[i];
        service_config.allow_transitive_descriptors = 1;
        service_config.disable_forward_delay = 1;
        if (i == IDX_R2) {
            service_config.require_peer_policy = 1;
            peer_policies[0].node_id = ids[IDX_R1];
            peer_policies[0].required_roles = JUNQ_ROLE_RELAY;
            service_config.peer_policies = peer_policies;
            service_config.peer_policy_count = 1u;
        } else if (i == IDX_R3) {
            service_config.require_peer_policy = 1;
            peer_policies[0].node_id = ids[IDX_R2];
            peer_policies[0].required_roles = JUNQ_ROLE_RELAY;
            peer_policies[1].node_id = ids[IDX_R1];
            peer_policies[1].required_roles = JUNQ_ROLE_RELAY;
            service_config.peer_policies = peer_policies;
            service_config.peer_policy_count = 2u;
        }
        service_config.pow_params_id = JUNQ_POW_PARAMS_TEST;
        service_config.require_pow = (i == IDX_A) ? 0 : 1;
        service_config.clock = clock;
        if (i == IDX_R3) {
            service_config.on_envelope = on_recipient;
            service_config.ctx = &recipient_ctx;
        } else if (i == IDX_A) {
            service_config.tofu_trust = 1;
            service_config.trust_initial_score = 2u;
            service_config.trust_min_score = 1u;
            service_config.trust_penalty = 3u;
            service_config.on_circuit_ready = on_circuit_ready;
            service_config.on_envelope = on_ack_envelope;
            service_config.ctx = &circuit_ready;
        }
        services[i] = junq_service_new(&service_config);
        JUNQ_TEST_CHECK(services[i] != NULL);
        if (services[i] == NULL) {
            goto cleanup;
        }
    }

    {
        junq_client_config client_config;

        memset(&client_config, 0, sizeof(client_config));
        client_config.identity = &identities[IDX_A];
        client_config.transport = transports[IDX_A];
        client_config.beacon = beacons[IDX_A];
        junq_policy_default(&client_config.policy);
        client_config.pow_params_id = JUNQ_POW_PARAMS_TEST;
        client_config.ttl_ms = 60000u;
        client_config.reopen_burst = 4u;
        client_config.reopen_refill_ms = 60000u;
        client = junq_client_new(&client_config);
        JUNQ_TEST_CHECK(client != NULL);
        if (client == NULL) {
            goto cleanup;
        }
    }

    memset(&compact_policy, 0, sizeof(compact_policy));
    compact_policy.onion_kem = JUNQ_KEM_X25519;
    compact_policy.e2e_kem = JUNQ_KEM_X25519_MLKEM768;
    compact_policy.e2e_sig = JUNQ_SIG_ED25519_MLDSA65;
    compact_policy.cell_size = 8192u;
    compact_policy.plaintext_size = 2048u;
    compact_policy.hop_count = 3u;
    {
        junq_client_config client_config;

        memset(&client_config, 0, sizeof(client_config));
        client_config.identity = &identities[IDX_A];
        client_config.transport = transports[IDX_A];
        client_config.beacon = beacons[IDX_A];
        client_config.policy = compact_policy;
        client_config.pow_params_id = JUNQ_POW_PARAMS_TEST;
        client_config.ttl_ms = 60000u;
        compact_client = junq_client_new(&client_config);
        JUNQ_TEST_CHECK(compact_client != NULL);
        if (compact_client == NULL) {
            goto cleanup;
        }
    }

    tick_seeds(&seed, &manual, 1000u);
    tick_seeds(&seed, &manual, 1500u);
    tick_seeds(&seed, &manual, 2000u);

    for (i = 0u; i < NODE_COUNT; i++) {
        fallback = -1;
        JUNQ_TEST_CHECK_EQ(junq_beacon_latest_seed(beacons[i], &latest_epoch,
                                                   seed_other, &fallback),
                           JUNQ_OK);
        JUNQ_TEST_CHECK_EQ(latest_epoch, 1u);
        JUNQ_TEST_CHECK_EQ(fallback, 0);
        if (i == 0u) {
            memcpy(seed_epoch1, seed_other, sizeof(seed_epoch1));
        } else {
            JUNQ_TEST_CHECK(junq_ct_equal(seed_epoch1, seed_other,
                                          JUNQ_BEACON_SEED_SIZE));
        }
    }

    junq_policy_default(&policy);
    JUNQ_TEST_CHECK_EQ(junq_service_publish_descriptor(
                           services[IDX_R1], &ids[IDX_R2], 2000u),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_service_publish_descriptor(
                           services[IDX_R2], &ids[IDX_R1], 2000u),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_service_publish_descriptor(
                           services[IDX_R2], &ids[IDX_R3], 2000u),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_service_publish_descriptor(
                           services[IDX_R3], &ids[IDX_R2], 2000u),
                       JUNQ_OK);
    pump_rounds(&seed, 2000u, 8u);
    JUNQ_TEST_CHECK_EQ(junq_service_descriptor_get(
                           services[IDX_R2], &ids[IDX_R1], 2000u,
                           &descriptor),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(descriptor.roles, JUNQ_ROLE_RELAY);
    JUNQ_TEST_CHECK(memcmp(descriptor.sign_pk, identities[IDX_R1].sign_pk,
                           JUNQ_HYBRID_SIGN_PUBLIC_SIZE) == 0);
    JUNQ_TEST_CHECK_EQ(junq_service_descriptor_get(
                           services[IDX_R3], &ids[IDX_R2], 2000u,
                           &descriptor),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_service_forward_descriptors(
                           services[IDX_R2], &ids[IDX_R3], 2000u),
                       JUNQ_OK);
    pump_rounds(&seed, 2000u, 8u);
    {
        int direct = -1;

        JUNQ_TEST_CHECK_EQ(junq_service_descriptor_get_ex(
                               services[IDX_R3], &ids[IDX_R1], 2000u,
                               &descriptor, &direct),
                           JUNQ_OK);
        JUNQ_TEST_CHECK_EQ(direct, 0);
    }
    JUNQ_TEST_CHECK_EQ(junq_service_publish_descriptor(
                           services[IDX_A], &ids[IDX_R2], 2000u),
                       JUNQ_OK);
    pump_rounds(&seed, 2000u, 8u);
    JUNQ_TEST_CHECK_EQ(junq_service_descriptor_get(
                           services[IDX_R2], &ids[IDX_A], 2000u,
                           &descriptor),
                       JUNQ_ERR_NOT_FOUND);

    /* Dynamic trust: A pins R1 via TOFU, rejects forwarded strangers. */
    JUNQ_TEST_CHECK_EQ(junq_service_publish_descriptor(
                           services[IDX_R1], &ids[IDX_A], 2000u),
                       JUNQ_OK);
    pump_rounds(&seed, 2000u, 8u);
    JUNQ_TEST_CHECK_EQ(junq_service_descriptor_get(
                           services[IDX_A], &ids[IDX_R1], 2000u,
                           &descriptor),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_service_reputation_get(
                           services[IDX_A], &ids[IDX_R1], 2000u,
                           &reputation),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(reputation.score, 2u);
    JUNQ_TEST_CHECK_EQ(reputation.pinned, 1);
    JUNQ_TEST_CHECK_EQ(junq_service_forward_descriptors(
                           services[IDX_R1], &ids[IDX_A], 2000u),
                       JUNQ_OK);
    pump_rounds(&seed, 2000u, 8u);
    JUNQ_TEST_CHECK_EQ(junq_service_descriptor_get(
                           services[IDX_A], &ids[IDX_R2], 2000u,
                           &descriptor),
                       JUNQ_ERR_NOT_FOUND);

    /* A valid admission rewards the peer; a bad signature revokes the pin. */
    {
        uint8_t circuit_id[JUNQ_CIRCUIT_ID_SIZE];
        uint8_t digest[JUNQ_HASH_SIZE];
        uint8_t signature[JUNQ_HYBRID_SIGNATURE_SIZE];
        uint8_t admission[JUNQ_CIRCUIT_ADMISSION_SIZE];
        uint64_t expires = 6000u;

        memset(circuit_id, 0x5a, sizeof(circuit_id));
        JUNQ_TEST_CHECK_EQ(junq_circuit_admission_digest(
                               circuit_id, &ids[IDX_R1], expires, digest),
                           JUNQ_OK);
        JUNQ_TEST_CHECK_EQ(junq_identity_sign(
                               &identities[IDX_R1], digest, sizeof(digest),
                               signature),
                           JUNQ_OK);
        JUNQ_TEST_CHECK_EQ(junq_circuit_admission_encode(
                               circuit_id, &ids[IDX_R1], expires, signature,
                               admission),
                           JUNQ_OK);
        JUNQ_TEST_CHECK_EQ(junq_transport_send(
                               transports[IDX_R1], &ids[IDX_A],
                               JUNQ_CHANNEL_CONTROL, admission,
                               sizeof(admission)),
                           JUNQ_OK);
        pump_rounds(&seed, 2000u, 8u);
        JUNQ_TEST_CHECK_EQ(junq_service_reputation_get(
                               services[IDX_A], &ids[IDX_R1], 2000u,
                               &reputation),
                           JUNQ_OK);
        JUNQ_TEST_CHECK_EQ(reputation.score, 3u);

        admission[sizeof(admission) - 1u] ^= 0x01u;
        JUNQ_TEST_CHECK_EQ(junq_transport_send(
                               transports[IDX_R1], &ids[IDX_A],
                               JUNQ_CHANNEL_CONTROL, admission,
                               sizeof(admission)),
                           JUNQ_OK);
        pump_rounds(&seed, 2000u, 8u);
        JUNQ_TEST_CHECK_EQ(junq_service_reputation_get(
                               services[IDX_A], &ids[IDX_R1], 2000u,
                               &reputation),
                           JUNQ_ERR_NOT_FOUND);
        JUNQ_TEST_CHECK_EQ(junq_service_descriptor_get(
                               services[IDX_A], &ids[IDX_R1], 2000u,
                               &descriptor),
                           JUNQ_ERR_NOT_FOUND);
    }

    make_route(&route, ids, identities, &policy);
    make_route(&compact_route, ids, identities, &compact_policy);
    junq_manual_clock_set(&manual, 2500u);
    JUNQ_TEST_CHECK_EQ(junq_client_send_onion(
                           client, &route, &recipient,
                           (const uint8_t *)message, sizeof(message) - 1u,
                           2500u, route_id),
                       JUNQ_OK);
    pump_until(&seed, 2500u, &recipient_ctx.count, 1u, 200u);
    JUNQ_TEST_CHECK_EQ(recipient_ctx.count, 1u);
    JUNQ_TEST_CHECK_EQ(recipient_ctx.last_status, JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(recipient_ctx.last_sender_index, 1u);
    JUNQ_TEST_CHECK_EQ(recipient_ctx.len, sizeof(message) - 1u);
    JUNQ_TEST_CHECK(memcmp(recipient_ctx.data, message,
                           sizeof(message) - 1u) == 0);
    JUNQ_TEST_CHECK(junq_node_id_equal(&recipient_ctx.prev_hop, &ids[IDX_R2]));

    {
        const junq_service_stats *r1 = junq_service_stats_get(services[IDX_R1]);
        const junq_service_stats *r2 = junq_service_stats_get(services[IDX_R2]);
        const junq_service_stats *r3 = junq_service_stats_get(services[IDX_R3]);

        JUNQ_TEST_CHECK(r1 != NULL && r2 != NULL && r3 != NULL);
        if (r1 != NULL && r2 != NULL && r3 != NULL) {
            JUNQ_TEST_CHECK(r1->pow_ok >= 1u);
            JUNQ_TEST_CHECK_EQ(r1->pow_fail, 0u);
            JUNQ_TEST_CHECK(r1->forwarded >= 1u);
            JUNQ_TEST_CHECK_EQ(r1->delivered, 0u);
            JUNQ_TEST_CHECK_EQ(r2->pow_ok, 0u);
            JUNQ_TEST_CHECK(r2->forwarded >= 1u);
            JUNQ_TEST_CHECK_EQ(r2->delivered, 0u);
            JUNQ_TEST_CHECK_EQ(r3->pow_ok, 0u);
            JUNQ_TEST_CHECK_EQ(r3->delivered, 1u);
        }
    }

    /* Finalize epoch 2 so epoch 1 becomes the allowed previous PoW epoch. */
    tick_seeds(&seed, &manual, 2500u);
    tick_seeds(&seed, &manual, 3000u);

    /* Bad Argon2id ticket must be rejected at the entry relay. */
    memset(&bad_ticket, 0, sizeof(bad_ticket));
    JUNQ_TEST_CHECK_EQ(junq_random(bad_ticket.route_id,
                                   JUNQ_ROUTE_ID_SIZE),
                       JUNQ_OK);
    bad_ticket.epoch = 1u;
    bad_ticket.params_id = JUNQ_POW_PARAMS_TEST;
    JUNQ_TEST_CHECK_EQ(junq_envelope_seal(
                           &identities[IDX_A], &recipient, &policy,
                           JUNQ_ENVELOPE_DATA, 0u, (const uint8_t *)"bad", 3u,
                           2500u, 0u, NULL, envelope, sizeof(envelope),
                           &envelope_len),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_onion_build(&route, &policy, envelope,
                                        envelope_len, &bad_ticket, &cell),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_transport_send(transports[IDX_A], &ids[IDX_R1],
                                           JUNQ_CHANNEL_CELL, cell.bytes,
                                           cell.len),
                       JUNQ_OK);
    pump_rounds(&seed, 3000u, 50u);
    JUNQ_TEST_CHECK_EQ(recipient_ctx.count, 1u);
    {
        const junq_service_stats *r1 = junq_service_stats_get(services[IDX_R1]);

        JUNQ_TEST_CHECK(r1 != NULL && r1->pow_fail >= 1u);
    }

    /* Replay of the same outer cell must be dropped at the entry relay. */
    memset(&good_ticket, 0, sizeof(good_ticket));
    JUNQ_TEST_CHECK_EQ(junq_random(good_ticket.route_id,
                                   JUNQ_ROUTE_ID_SIZE),
                       JUNQ_OK);
    good_ticket.epoch = 1u;
    good_ticket.params_id = JUNQ_POW_PARAMS_TEST;
    JUNQ_TEST_CHECK_EQ(junq_pow_route_ticket(
                           good_ticket.params_id, seed_epoch1,
                           good_ticket.route_id, ids[IDX_A].bytes,
                           good_ticket.ticket),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_envelope_seal(
                           &identities[IDX_A], &recipient, &policy,
                           JUNQ_ENVELOPE_DATA, 0u,
                           (const uint8_t *)"replay", 6u, 2500u, 0u, NULL,
                           envelope, sizeof(envelope), &envelope_len),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_onion_build(&route, &policy, envelope,
                                        envelope_len, &good_ticket, &cell),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_transport_send(transports[IDX_A], &ids[IDX_R1],
                                           JUNQ_CHANNEL_CELL, cell.bytes,
                                           cell.len),
                       JUNQ_OK);
    pump_until(&seed, 3000u, &recipient_ctx.count, 2u, 200u);
    JUNQ_TEST_CHECK_EQ(recipient_ctx.count, 2u);
    JUNQ_TEST_CHECK_EQ(junq_transport_send(transports[IDX_A], &ids[IDX_R1],
                                           JUNQ_CHANNEL_CELL, cell.bytes,
                                           cell.len),
                       JUNQ_OK);
    pump_rounds(&seed, 3000u, 50u);
    JUNQ_TEST_CHECK_EQ(recipient_ctx.count, 2u);
    {
        const junq_service_stats *r1 = junq_service_stats_get(services[IDX_R1]);

        JUNQ_TEST_CHECK(r1 != NULL && r1->replay_drops >= 1u);
    }

    /* Client-selected compact policy: EC onion, hybrid PQ envelope. */
    JUNQ_TEST_CHECK_EQ(junq_client_send_onion(
                           compact_client, &compact_route, &recipient,
                           (const uint8_t *)compact_message,
                           sizeof(compact_message) - 1u, 3000u, route_id),
                       JUNQ_OK);
    pump_until(&seed, 3000u, &recipient_ctx.count, 3u, 200u);
    JUNQ_TEST_CHECK_EQ(recipient_ctx.count, 3u);
    JUNQ_TEST_CHECK_EQ(recipient_ctx.last_status, JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(recipient_ctx.len, sizeof(compact_message) - 1u);
    JUNQ_TEST_CHECK(memcmp(recipient_ctx.data, compact_message,
                           sizeof(compact_message) - 1u) == 0);

    /* Cover must be a valid onion cell and must not reach the recipient. */
    {
        const junq_service_stats *r3 = junq_service_stats_get(services[IDX_R3]);
        uint64_t cover_before;

        JUNQ_TEST_CHECK(r3 != NULL);
        cover_before = (r3 != NULL) ? r3->cover_drops : 0u;
        JUNQ_TEST_CHECK_EQ(junq_client_send_cover(client, &route, 3000u,
                                                  route_id),
                           JUNQ_OK);
        pump_rounds(&seed, 3000u, 50u);
        JUNQ_TEST_CHECK_EQ(recipient_ctx.count, 3u);
        JUNQ_TEST_CHECK(r3 != NULL && r3->cover_drops > cover_before);

        {
            junq_cover_config cover_config;

            memset(&cover_config, 0, sizeof(cover_config));
            cover_config.client = client;
            cover_config.route = route;
            cover_config.interval_ms = 100u;
            cover_config.jitter_ms = 0u;
            cover = junq_cover_new(&cover_config);
            JUNQ_TEST_CHECK(cover != NULL);
            if (cover != NULL) {
                JUNQ_TEST_CHECK_EQ(junq_cover_tick(cover, 3000u), JUNQ_OK);
                JUNQ_TEST_CHECK_EQ(junq_cover_tick(cover, 3100u), JUNQ_OK);
                junq_manual_clock_set(&manual, 3100u);
                pump_rounds(&seed, 3100u, 50u);
                JUNQ_TEST_CHECK_EQ(junq_cover_sent(cover), 1u);
                JUNQ_TEST_CHECK_EQ(recipient_ctx.count, 3u);
                JUNQ_TEST_CHECK(r3 != NULL &&
                                r3->cover_drops > cover_before + 1u);
            }
        }
    }

    /* Batching: one real cell + one cover, then two real cells. */
    {
        junq_client_config batch_config;

        memset(&batch_config, 0, sizeof(batch_config));
        batch_config.identity = &identities[IDX_A];
        batch_config.transport = transports[IDX_A];
        batch_config.beacon = beacons[IDX_A];
        junq_policy_default(&batch_config.policy);
        batch_config.pow_params_id = JUNQ_POW_PARAMS_TEST;
        batch_config.ttl_ms = 60000u;
        batch_config.batch_interval_ms = 100u;
        batch_config.batch_min = 2u;
        batch_config.batch_max = 2u;
        batch_config.cover_enabled = 1;
        batch_config.cover_route = route;
        batch_client = junq_client_new(&batch_config);
        JUNQ_TEST_CHECK(batch_client != NULL);
        if (batch_client != NULL) {
            const junq_client_stats *bstats;

            JUNQ_TEST_CHECK_EQ(junq_client_send_onion(
                                   batch_client, &route, &recipient,
                                   (const uint8_t *)batch_message,
                                   sizeof(batch_message) - 1u, 3000u,
                                   route_id),
                               JUNQ_OK);
            JUNQ_TEST_CHECK_EQ(junq_client_tick(batch_client, 3000u),
                               JUNQ_OK);
            JUNQ_TEST_CHECK_EQ(junq_client_tick(batch_client, 3100u),
                               JUNQ_OK);
            pump_until(&seed, 3100u, &recipient_ctx.count, 4u, 200u);
            JUNQ_TEST_CHECK_EQ(recipient_ctx.count, 4u);
            bstats = junq_client_stats_get(batch_client);
            JUNQ_TEST_CHECK(bstats != NULL);
            if (bstats != NULL) {
                JUNQ_TEST_CHECK_EQ(bstats->queued, 1u);
                JUNQ_TEST_CHECK_EQ(bstats->sent, 1u);
                JUNQ_TEST_CHECK_EQ(bstats->cover_sent, 1u);
            }

            JUNQ_TEST_CHECK_EQ(junq_client_send_onion(
                                   batch_client, &route, &recipient,
                                   (const uint8_t *)batch_message,
                                   sizeof(batch_message) - 1u, 3100u,
                                   route_id),
                               JUNQ_OK);
            JUNQ_TEST_CHECK_EQ(junq_client_send_onion(
                                   batch_client, &route, &recipient,
                                   (const uint8_t *)batch_message,
                                   sizeof(batch_message) - 1u, 3100u,
                                   route_id),
                               JUNQ_OK);
            JUNQ_TEST_CHECK_EQ(junq_client_tick(batch_client, 3100u),
                               JUNQ_OK);
            JUNQ_TEST_CHECK_EQ(junq_client_tick(batch_client, 3200u),
                               JUNQ_OK);
            pump_until(&seed, 3200u, &recipient_ctx.count, 6u, 200u);
            JUNQ_TEST_CHECK_EQ(recipient_ctx.count, 6u);
            if (bstats != NULL) {
                JUNQ_TEST_CHECK_EQ(bstats->sent, 3u);
                JUNQ_TEST_CHECK_EQ(bstats->cover_sent, 1u);
            }
        }
    }

    /* Stateful circuit: setup once, then data/cover without per-cell KEM/PoW. */
    {
        const junq_service_stats *r3 = junq_service_stats_get(services[IDX_R3]);
        uint64_t cover_before = (r3 != NULL) ? r3->cover_drops : 0u;

        JUNQ_TEST_CHECK_EQ(junq_circuit_open(client, &route, 3200u, &circuit),
                           JUNQ_OK);
        pump_rounds(&seed, 3200u, 50u);
        JUNQ_TEST_CHECK_EQ(junq_circuit_is_ready(&circuit), 1);
        JUNQ_TEST_CHECK_EQ(circuit_ready.ready, 1);
        JUNQ_TEST_CHECK_EQ(circuit_ready.onion_ready, 1);
        JUNQ_TEST_CHECK_EQ(circuit_ready.direct_ready, 0);
        JUNQ_TEST_CHECK_EQ(junq_circuit_send(
                               client, &circuit, &recipient,
                               (const uint8_t *)batch_message,
                               sizeof(batch_message) - 1u, 3200u),
                           JUNQ_OK);
        pump_until(&seed, 3200u, &recipient_ctx.count, 7u, 200u);
        JUNQ_TEST_CHECK_EQ(recipient_ctx.count, 7u);
        JUNQ_TEST_CHECK_EQ(recipient_ctx.last_status, JUNQ_OK);

        JUNQ_TEST_CHECK_EQ(junq_circuit_send_cover(client, &circuit, 3200u),
                           JUNQ_OK);
        pump_rounds(&seed, 3200u, 50u);
        JUNQ_TEST_CHECK_EQ(recipient_ctx.count, 7u);
        JUNQ_TEST_CHECK(r3 != NULL && r3->cover_drops > cover_before);

        {
            const junq_service_stats *r1 =
                junq_service_stats_get(services[IDX_R1]);
            const junq_service_stats *r2 =
                junq_service_stats_get(services[IDX_R2]);

            JUNQ_TEST_CHECK(r1 != NULL && r1->circuit_setups >= 1u);
            JUNQ_TEST_CHECK(r2 != NULL && r2->circuit_setups >= 1u);
            JUNQ_TEST_CHECK(r3 != NULL && r3->circuit_setups >= 1u);
            JUNQ_TEST_CHECK(r1 != NULL && r1->circuit_cells >= 1u);
            JUNQ_TEST_CHECK(r2 != NULL && r2->circuit_cells >= 1u);
            JUNQ_TEST_CHECK(r3 != NULL && r3->circuit_cells >= 1u);
        }

        /* Rotate all hop keys; the ACK switches the client and keeps data. */
        {
            const junq_service_stats *r1 =
                junq_service_stats_get(services[IDX_R1]);
            const junq_service_stats *r2 =
                junq_service_stats_get(services[IDX_R2]);

            JUNQ_TEST_CHECK_EQ(junq_circuit_rekey(client, &circuit, 3400u),
                               JUNQ_OK);
            JUNQ_TEST_CHECK_EQ(circuit.key_generation, 0u);
            JUNQ_TEST_CHECK_EQ(circuit.rekey.pending, 1);
            pump_rounds(&seed, 3400u, 50u);
            JUNQ_TEST_CHECK_EQ(circuit.rekey.pending, 0);
            JUNQ_TEST_CHECK_EQ(circuit.key_generation, 1u);
            JUNQ_TEST_CHECK_EQ(circuit_ready.rekey_acks, 3u);
            JUNQ_TEST_CHECK(r1 != NULL && r1->circuit_rekeys >= 1u);
            JUNQ_TEST_CHECK(r2 != NULL && r2->circuit_rekeys >= 1u);
            JUNQ_TEST_CHECK(r3 != NULL && r3->circuit_rekeys >= 1u);
            JUNQ_TEST_CHECK_EQ(junq_circuit_send(
                                   client, &circuit, &recipient,
                                   (const uint8_t *)batch_message,
                                   sizeof(batch_message) - 1u, 3400u),
                               JUNQ_OK);
            pump_until(&seed, 3400u, &recipient_ctx.count, 8u, 200u);
            JUNQ_TEST_CHECK_EQ(recipient_ctx.count, 8u);
            JUNQ_TEST_CHECK_EQ(recipient_ctx.last_status, JUNQ_OK);
        }

        /* Retry path: tick before the ACK arrives resends the same cells. */
        {
            JUNQ_TEST_CHECK_EQ(junq_circuit_rekey(client, &circuit, 3500u),
                               JUNQ_OK);
            JUNQ_TEST_CHECK_EQ(junq_circuit_tick(
                                   client, &circuit,
                                   3500u + JUNQ_CIRCUIT_REKEY_RETRY_MS + 1u),
                               JUNQ_OK);
            JUNQ_TEST_CHECK_EQ(circuit.rekey.retries, 1u);
            pump_rounds(&seed, 4501u, 50u);
            JUNQ_TEST_CHECK_EQ(circuit.rekey.pending, 0);
            JUNQ_TEST_CHECK_EQ(circuit.key_generation, 2u);
            JUNQ_TEST_CHECK_EQ(junq_circuit_send(
                                   client, &circuit, &recipient,
                                   (const uint8_t *)batch_message,
                                   sizeof(batch_message) - 1u, 4501u),
                               JUNQ_OK);
            pump_until(&seed, 4501u, &recipient_ctx.count, 9u, 200u);
            JUNQ_TEST_CHECK_EQ(recipient_ctx.count, 9u);
        }

        /* Timed rotation: tick at next_rekey_ms starts a fresh rekey. */
        {
            uint64_t rotate_at = 4501u + JUNQ_CIRCUIT_REKEY_INTERVAL_MS;

            JUNQ_TEST_CHECK_EQ(junq_circuit_tick(client, &circuit, rotate_at),
                               JUNQ_OK);
            JUNQ_TEST_CHECK_EQ(circuit.rekey.pending, 1);
            pump_rounds(&seed, rotate_at, 50u);
            JUNQ_TEST_CHECK_EQ(circuit.rekey.pending, 0);
            JUNQ_TEST_CHECK_EQ(circuit.key_generation, 3u);
            JUNQ_TEST_CHECK_EQ(junq_circuit_send(
                                   client, &circuit, &recipient,
                                   (const uint8_t *)batch_message,
                                   sizeof(batch_message) - 1u, rotate_at),
                               JUNQ_OK);
            pump_until(&seed, rotate_at, &recipient_ctx.count, 10u, 200u);
            JUNQ_TEST_CHECK_EQ(recipient_ctx.count, 10u);
        }

        /* Without auto_reopen, retry exhaustion is reported as a timeout. */
        {
            JUNQ_TEST_CHECK_EQ(junq_circuit_rekey(client, &circuit, 34550u),
                               JUNQ_OK);
            circuit.rekey.retries = JUNQ_CIRCUIT_REKEY_MAX_RETRIES;
            circuit.rekey.deadline_ms = 34550u;
            JUNQ_TEST_CHECK_EQ(junq_circuit_tick(client, &circuit, 34550u),
                               JUNQ_ERR_TIMEOUT);
            JUNQ_TEST_CHECK_EQ(circuit.rekey.pending, 0);
        }

        /*
         * Auto-reopen: a rekey that exhausted retries replaces the circuit
         * on the same route and pays one new ticket.
         */
        {
            JUNQ_TEST_CHECK_EQ(junq_circuit_rekey(client, &circuit, 34600u),
                               JUNQ_OK);
            junq_circuit_set_auto_reopen(&circuit, 1);
            circuit.rekey.retries = JUNQ_CIRCUIT_REKEY_MAX_RETRIES;
            circuit.rekey.deadline_ms = 34600u;
            JUNQ_TEST_CHECK_EQ(junq_circuit_tick(client, &circuit, 34600u),
                               JUNQ_OK);
            JUNQ_TEST_CHECK_EQ(circuit.rekey.pending, 0);
            JUNQ_TEST_CHECK_EQ(circuit.ready, 0);
            JUNQ_TEST_CHECK_EQ(circuit.key_generation, 0u);
            pump_rounds(&seed, 34600u, 50u);
            JUNQ_TEST_CHECK_EQ(circuit.ready, 1);
            JUNQ_TEST_CHECK_EQ(junq_circuit_send(
                                   client, &circuit, &recipient,
                                   (const uint8_t *)batch_message,
                                   sizeof(batch_message) - 1u, 34600u),
                               JUNQ_OK);
            pump_until(&seed, 34600u, &recipient_ctx.count, 11u, 200u);
            JUNQ_TEST_CHECK_EQ(recipient_ctx.count, 11u);
        }

        /* Failed reopen applies exponential backoff and is counted. */
        {
            junq_onion_route saved = circuit.route;
            const junq_client_stats *stats = junq_client_stats_get(client);
            uint64_t backoff_at;

            JUNQ_TEST_CHECK(stats != NULL);
            JUNQ_TEST_CHECK_EQ(junq_circuit_rekey(client, &circuit, 34650u),
                               JUNQ_OK);
            circuit.rekey.retries = JUNQ_CIRCUIT_REKEY_MAX_RETRIES;
            circuit.rekey.deadline_ms = 34650u;
            circuit.route.hops[0].kem_pk_len = 0u;
            JUNQ_TEST_CHECK_EQ(junq_circuit_tick(client, &circuit, 34650u),
                               JUNQ_ERR_INVALID);
            JUNQ_TEST_CHECK_EQ(circuit.reopen_attempts, 1u);
            JUNQ_TEST_CHECK_EQ(
                circuit.next_reopen_ms,
                34650u + JUNQ_CIRCUIT_REOPEN_BACKOFF_MS);
            JUNQ_TEST_CHECK(stats != NULL && stats->reopen_failures >= 1u);

            circuit.route = saved;
            circuit.expires_ms = 34600u;
            JUNQ_TEST_CHECK_EQ(junq_circuit_tick(client, &circuit, 34650u),
                               JUNQ_OK);
            JUNQ_TEST_CHECK_EQ(circuit.reopen_attempts, 1u);

            backoff_at = circuit.next_reopen_ms;
            JUNQ_TEST_CHECK_EQ(junq_circuit_tick(client, &circuit,
                                                 backoff_at),
                               JUNQ_OK);
            JUNQ_TEST_CHECK_EQ(circuit.reopen_attempts, 0u);
            JUNQ_TEST_CHECK_EQ(circuit.ready, 0);
            pump_rounds(&seed, backoff_at, 50u);
            JUNQ_TEST_CHECK_EQ(circuit.ready, 1);
            JUNQ_TEST_CHECK(stats != NULL && stats->reopens >= 2u);
            JUNQ_TEST_CHECK_EQ(junq_circuit_send(
                                   client, &circuit, &recipient,
                                   (const uint8_t *)batch_message,
                                   sizeof(batch_message) - 1u, backoff_at),
                               JUNQ_OK);
            pump_until(&seed, backoff_at, &recipient_ctx.count, 12u, 200u);
            JUNQ_TEST_CHECK_EQ(recipient_ctx.count, 12u);
        }

        /* Missing CIRCUIT_READY after reopen is retried with backoff. */
        {
            const junq_client_stats *stats = junq_client_stats_get(client);
            uint64_t deadline = 36650u + JUNQ_CIRCUIT_READY_TIMEOUT_MS;
            uint64_t retry_at;

            circuit.ready = 0;
            circuit.ready_deadline_ms = deadline;
            circuit.reopen_attempts = 0u;
            JUNQ_TEST_CHECK_EQ(junq_circuit_tick(client, &circuit,
                                                 deadline - 1u),
                               JUNQ_OK);
            JUNQ_TEST_CHECK_EQ(junq_circuit_tick(client, &circuit, deadline),
                               JUNQ_ERR_TIMEOUT);
            JUNQ_TEST_CHECK_EQ(circuit.reopen_attempts, 1u);
            JUNQ_TEST_CHECK(stats != NULL && stats->ready_timeouts >= 1u);

            retry_at = circuit.next_reopen_ms;
            JUNQ_TEST_CHECK_EQ(junq_circuit_tick(client, &circuit, retry_at),
                               JUNQ_OK);
            JUNQ_TEST_CHECK_EQ(circuit.ready, 0);
            pump_rounds(&seed, retry_at, 50u);
            JUNQ_TEST_CHECK_EQ(circuit.ready, 1);
            JUNQ_TEST_CHECK_EQ(junq_circuit_send(
                                   client, &circuit, &recipient,
                                   (const uint8_t *)batch_message,
                                   sizeof(batch_message) - 1u, retry_at),
                               JUNQ_OK);
            pump_until(&seed, retry_at, &recipient_ctx.count, 13u, 200u);
            JUNQ_TEST_CHECK_EQ(recipient_ctx.count, 13u);
        }

        /* Token bucket rejects a fifth reopen inside the refill window. */
        {
            const junq_client_stats *stats = junq_client_stats_get(client);

            JUNQ_TEST_CHECK_EQ(junq_circuit_rekey(client, &circuit, 43700u),
                               JUNQ_OK);
            circuit.rekey.retries = JUNQ_CIRCUIT_REKEY_MAX_RETRIES;
            circuit.rekey.deadline_ms = 43700u;
            JUNQ_TEST_CHECK_EQ(junq_circuit_tick(client, &circuit, 43700u),
                               JUNQ_ERR_AGAIN);
            JUNQ_TEST_CHECK(stats != NULL &&
                            stats->reopen_rate_limited >= 1u);
            JUNQ_TEST_CHECK_EQ(circuit.ready, 1);
        }

        JUNQ_TEST_CHECK_EQ(junq_circuit_close(client, &circuit, 43800u),
                           JUNQ_OK);
        pump_rounds(&seed, 43800u, 50u);
        JUNQ_TEST_CHECK_EQ(junq_circuit_send(
                               client, &circuit, &recipient,
                               (const uint8_t *)batch_message,
                               sizeof(batch_message) - 1u, 43800u),
                           JUNQ_ERR_INVALID);
        {
            const junq_service_stats *r1 =
                junq_service_stats_get(services[IDX_R1]);
            const junq_service_stats *r2 =
                junq_service_stats_get(services[IDX_R2]);

            JUNQ_TEST_CHECK(r1 != NULL && r1->circuit_closes >= 1u);
            JUNQ_TEST_CHECK(r2 != NULL && r2->circuit_closes >= 1u);
            JUNQ_TEST_CHECK(r3 != NULL && r3->circuit_closes >= 1u);
        }

        /*
         * Direct setup to R2 is treated as a new (paid) entry, but the
         * client expects R3 as the final hop, so no valid READY arrives.
         */
        {
            junq_onion_route bypass_route;
            junq_circuit bypass;

            memset(&bypass_route, 0, sizeof(bypass_route));
            bypass_route.hop_count = 3u;
            bypass_route.hops[0].node_id = ids[IDX_R2];
            memcpy(bypass_route.hops[0].kem_pk, identities[IDX_R2].kem_pk,
                   JUNQ_HYBRID_KEM_PUBLIC_SIZE);
            bypass_route.hops[0].kem_pk_len = JUNQ_HYBRID_KEM_PUBLIC_SIZE;
            bypass_route.hops[1].node_id = ids[IDX_R3];
            memcpy(bypass_route.hops[1].kem_pk, identities[IDX_R3].kem_pk,
                   JUNQ_HYBRID_KEM_PUBLIC_SIZE);
            bypass_route.hops[1].kem_pk_len = JUNQ_HYBRID_KEM_PUBLIC_SIZE;
            bypass_route.hops[2].node_id = ids[IDX_R1];
            memcpy(bypass_route.hops[2].kem_pk, identities[IDX_R1].kem_pk,
                   JUNQ_HYBRID_KEM_PUBLIC_SIZE);
            bypass_route.hops[2].kem_pk_len = JUNQ_HYBRID_KEM_PUBLIC_SIZE;
            memset(&bypass, 0, sizeof(bypass));
            JUNQ_TEST_CHECK_EQ(junq_circuit_open(client, &bypass_route,
                                                 3200u, &bypass),
                               JUNQ_OK);
            pump_rounds(&seed, 3200u, 50u);
            JUNQ_TEST_CHECK_EQ(junq_circuit_is_ready(&bypass), 0);
        }
    }

cleanup:
    junq_client_free(batch_client);
    junq_cover_free(cover);
    junq_client_free(compact_client);
    junq_client_free(client);
    for (i = NODE_COUNT; i-- > 0u;) {
        junq_service_free(services[i]);
        services[i] = NULL;
    }
    for (i = NODE_COUNT; i-- > 0u;) {
        junq_transport_destroy(transports[i]);
        transports[i] = NULL;
    }
    junq_loopback_net_free(net);
    for (i = NODE_COUNT; i-- > 0u;) {
        junq_beacon_free(beacons[i]);
        beacons[i] = NULL;
    }
    for (i = 0u; i < NODE_COUNT; i++) {
        junq_identity_clear(&identities[i]);
    }
    junq_identity_clear(&recipient);
    junq_identity_clear(&recipient_ctx.recipient);
    junq_identity_clear(&recipient_ctx.sender);
    return junq_test_finish("test_e2e_onion");
}
