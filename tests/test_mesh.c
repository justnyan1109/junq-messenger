#include "junq/mesh.h"

#include <string.h>

#include "junq/crypto.h"
#include "junq/descriptor.h"
#include "junq/identity.h"
#include "junq/roles.h"
#include "junq/service.h"
#include "junq/transport.h"
#include "test.h"

static junq_node_id make_id(uint8_t seed)
{
    junq_node_id id;

    memset(&id, 0, sizeof(id));
    id.bytes[0] = 0x70u;
    id.bytes[31] = seed;
    return id;
}

static void pump(junq_transport **transports, size_t count,
                 junq_manual_clock *manual, uint64_t now_ms, unsigned rounds)
{
    unsigned r;
    size_t i;

    junq_manual_clock_set(manual, now_ms);
    for (r = 0u; r < rounds; r++) {
        for (i = 0u; i < count; i++) {
            if (transports[i] != NULL) {
                (void)junq_transport_poll(transports[i], now_ms, 64u);
            }
        }
    }
}

static int map_has(const junq_service_map_entry *entries, size_t count,
                   const junq_node_id *id, int want_local,
                   junq_role_flags want_roles)
{
    size_t i;

    for (i = 0u; i < count; i++) {
        if (junq_node_id_equal(&entries[i].node_id, id)) {
            if (entries[i].local != want_local) {
                return 0;
            }
            if ((entries[i].roles & want_roles) == 0u) {
                return 0;
            }
            return 1;
        }
    }
    return 0;
}

static int test_full_map(void)
{
    enum { N = 4 };
    junq_role_flags roles = JUNQ_ROLE_FEDERATION | JUNQ_ROLE_RELAY |
                           JUNQ_ROLE_STORAGE | JUNQ_ROLE_BEACON;
    junq_loopback_net *net;
    junq_node_id ids[N];
    junq_identity identities[N];
    junq_transport *raw[N];
    junq_transport *wrappers[N];
    junq_mesh *mesh[N];
    junq_service *services[N];
    junq_manual_clock manual;
    junq_clock clock;
    size_t i;

    junq_manual_clock_init(&manual, 0u);
    JUNQ_TEST_CHECK_EQ(junq_manual_clock_as_clock(&manual, &clock), JUNQ_OK);
    memset(raw, 0, sizeof(raw));
    memset(wrappers, 0, sizeof(wrappers));
    memset(mesh, 0, sizeof(mesh));
    memset(services, 0, sizeof(services));
    JUNQ_TEST_CHECK_EQ(junq_crypto_init(), JUNQ_OK);
    net = junq_loopback_net_new(8u);
    JUNQ_TEST_CHECK(net != NULL);
    if (net == NULL) {
        return 1;
    }
    for (i = 0u; i < N; i++) {
        ids[i] = make_id((uint8_t)(0x10u + i));
    }
    for (i = 0u; i < N; i++) {
        JUNQ_TEST_CHECK_EQ(junq_identity_generate(&identities[i]), JUNQ_OK);
        if (i < 3u) {
            raw[i] = junq_loopback_transport_new(net, &ids[i], roles);
            JUNQ_TEST_CHECK(raw[i] != NULL);
        }
    }
    for (i = 0u; i < 3u; i++) {
        junq_node_id peers[2];
        junq_mesh_config mesh_config;
        junq_service_config service_config;
        size_t p = 0u;
        size_t j;

        for (j = 0u; j < 3u; j++) {
            if (j != i) {
                peers[p++] = ids[j];
            }
        }
        memset(&mesh_config, 0, sizeof(mesh_config));
        mesh_config.transport = raw[i];
        mesh_config.bootstrap_peers = peers;
        mesh_config.bootstrap_peer_count = p;
        mesh_config.tick_ms = 1000u;
        mesh_config.cells_per_peer = 2u;
        mesh_config.cell_size = 16384u;
        mesh_config.descriptor_interval_ms = 1000u;
        mesh_config.disable_constant_traffic = 1;
        mesh[i] = junq_mesh_new(&mesh_config);
        JUNQ_TEST_CHECK(mesh[i] != NULL);
        wrappers[i] = junq_mesh_transport(mesh[i]);
        JUNQ_TEST_CHECK(wrappers[i] != NULL);

        memset(&service_config, 0, sizeof(service_config));
        service_config.identity = &identities[i];
        service_config.transport = wrappers[i];
        service_config.roles = roles;
        service_config.clock = clock;
        service_config.allow_transitive_descriptors = 1;
        service_config.tofu_transitive = 1;
        service_config.tofu_trust = 1;
        services[i] = junq_service_new(&service_config);
        JUNQ_TEST_CHECK(services[i] != NULL);
        junq_mesh_attach(mesh[i], services[i]);
    }
    pump(wrappers, 3u, &manual, 0u, 8u);
    for (i = 0u; i < 3u; i++) {
        junq_service_map_entry entries[8];
        size_t count = junq_service_map_snapshot(services[i], 0u, entries, 8u);

        JUNQ_TEST_CHECK_EQ(count, 3u);
        JUNQ_TEST_CHECK(map_has(entries, count, &ids[i], 1, roles));
        JUNQ_TEST_CHECK_EQ(junq_mesh_peer_count(mesh[i]), 2u);
    }

    /* A fourth service node bootstraps through node 0; the full map must
     * reach every service node through descriptor gossip. */
    {
        junq_node_id peers[1];
        junq_mesh_config mesh_config;
        junq_service_config service_config;

        peers[0] = ids[0];
        raw[3] = junq_loopback_transport_new(net, &ids[3], roles);
        JUNQ_TEST_CHECK(raw[3] != NULL);
        memset(&mesh_config, 0, sizeof(mesh_config));
        mesh_config.transport = raw[3];
        mesh_config.bootstrap_peers = peers;
        mesh_config.bootstrap_peer_count = 1u;
        mesh_config.tick_ms = 1000u;
        mesh_config.cells_per_peer = 1u;
        mesh_config.descriptor_interval_ms = 1000u;
        mesh_config.disable_constant_traffic = 1;
        mesh[3] = junq_mesh_new(&mesh_config);
        JUNQ_TEST_CHECK(mesh[3] != NULL);
        wrappers[3] = junq_mesh_transport(mesh[3]);
        JUNQ_TEST_CHECK(wrappers[3] != NULL);

        memset(&service_config, 0, sizeof(service_config));
        service_config.identity = &identities[3];
        service_config.transport = wrappers[3];
        service_config.roles = roles;
        service_config.clock = clock;
        service_config.allow_transitive_descriptors = 1;
        service_config.tofu_transitive = 1;
        service_config.tofu_trust = 1;
        services[3] = junq_service_new(&service_config);
        JUNQ_TEST_CHECK(services[3] != NULL);
        junq_mesh_attach(mesh[3], services[3]);
    }
    for (uint64_t now = 1000u; now <= 5000u; now += 1000u) {
        pump(wrappers, N, &manual, now, 6u);
        {
            int all_four = 1;

            for (i = 0u; i < N; i++) {
                junq_service_map_entry entries[8];
                size_t count = junq_service_map_snapshot(services[i], now,
                                                         entries, 8u);

                if (count != 4u ||
                    !map_has(entries, count, &ids[3], 0, roles)) {
                    all_four = 0;
                }
            }
            if (all_four) {
                break;
            }
        }
    }
    for (i = 0u; i < N; i++) {
        junq_service_map_entry entries[8];
        size_t count = junq_service_map_snapshot(services[i], 5000u, entries,
                                                 8u);
        size_t j;

        JUNQ_TEST_CHECK_EQ(count, 4u);
        for (j = 0u; j < N; j++) {
            JUNQ_TEST_CHECK(map_has(entries, count, &ids[j], j == i, roles));
        }
    }

    /* A client-side service that is not part of the mesh can query the full
     * map snapshot from any service node over the control channel. */
    {
        junq_node_id client_id = make_id(0x55u);
        junq_identity client_identity;
        junq_transport *client_transport;
        junq_service *client_service;
        junq_service_config client_config;
        junq_service_map_entry entries[8];
        size_t count;

        memset(&client_identity, 0, sizeof(client_identity));
        JUNQ_TEST_CHECK_EQ(junq_identity_generate(&client_identity), JUNQ_OK);
        client_transport =
            junq_loopback_transport_new(net, &client_id, JUNQ_ROLE_RELAY);
        JUNQ_TEST_CHECK(client_transport != NULL);
        memset(&client_config, 0, sizeof(client_config));
        client_config.identity = &client_identity;
        client_config.transport = client_transport;
        client_config.roles = JUNQ_ROLE_RELAY;
        client_config.clock = clock;
        client_config.allow_transitive_descriptors = 1;
        client_config.tofu_transitive = 1;
        client_config.tofu_trust = 1;
        client_service = junq_service_new(&client_config);
        JUNQ_TEST_CHECK(client_service != NULL);
        if (client_transport != NULL && client_service != NULL) {
            JUNQ_TEST_CHECK_EQ(junq_service_request_map(client_service,
                                                        &ids[0]),
                               JUNQ_OK);
            (void)junq_transport_poll(client_transport, 5000u, 64u);
            pump(wrappers, N, &manual, 5000u, 8u);
            (void)junq_transport_poll(client_transport, 5000u, 64u);
            count = junq_service_map_snapshot(client_service, 5000u, entries,
                                              8u);
            JUNQ_TEST_CHECK_EQ(count, 5u);
            JUNQ_TEST_CHECK(map_has(entries, count, &client_id, 1, roles));
            for (i = 0u; i < N; i++) {
                JUNQ_TEST_CHECK(
                    map_has(entries, count, &ids[i], 0, roles));
            }
            JUNQ_TEST_CHECK(
                junq_service_stats_get(services[0])->map_requests >= 1u);

            /* Route selection uses the full map: distinct remote relays with
             * usable onion keys, and respects exclusions. */
            {
                junq_policy policy;
                junq_onion_route selected;
                junq_node_id excluded[3];
                size_t h;
                size_t k;

                junq_policy_default(&policy);
                policy.hop_count = 2u;
                JUNQ_TEST_CHECK_EQ(
                    junq_service_select_route(client_service, &policy, 5000u,
                                              NULL, 0u, &selected),
                    JUNQ_OK);
                JUNQ_TEST_CHECK_EQ(selected.hop_count, 2u);
                for (h = 0u; h < selected.hop_count; h++) {
                    size_t source = N;
                    size_t pk_len = 0u;
                    const uint8_t *pk;

                    JUNQ_TEST_CHECK(!junq_node_id_equal(
                        &selected.hops[h].node_id, &client_id));
                    JUNQ_TEST_CHECK_EQ(
                        selected.hops[h].kem_pk_len,
                        junq_kem_public_size(policy.onion_kem));
                    for (k = 0u; k < N; k++) {
                        if (junq_node_id_equal(&selected.hops[h].node_id,
                                               &ids[k])) {
                            source = k;
                        }
                    }
                    JUNQ_TEST_CHECK(source < N);
                    if (source < N) {
                        pk = junq_identity_kem_pk_for(
                            &identities[source], policy.onion_kem, &pk_len);
                        JUNQ_TEST_CHECK(pk != NULL);
                        JUNQ_TEST_CHECK(
                            memcmp(selected.hops[h].kem_pk, pk, pk_len) == 0);
                    }
                }
                JUNQ_TEST_CHECK(
                    !junq_node_id_equal(&selected.hops[0].node_id,
                                        &selected.hops[1].node_id));

                excluded[0] = ids[0];
                excluded[1] = ids[1];
                excluded[2] = ids[2];
                JUNQ_TEST_CHECK_EQ(
                    junq_service_select_route(client_service, &policy, 5000u,
                                              excluded, 3u, &selected),
                    JUNQ_ERR_NO_ROUTE);
                JUNQ_TEST_CHECK_EQ(
                    junq_service_select_route(client_service, NULL, 5000u,
                                              NULL, 0u, &selected),
                    JUNQ_ERR_INVALID);
            }
        }
        junq_service_free(client_service);
        junq_transport_destroy(client_transport);
        junq_identity_clear(&client_identity);
    }

    for (i = 0u; i < N; i++) {
        if (services[i] != NULL) {
            junq_service_free(services[i]);
        }
        if (mesh[i] != NULL) {
            junq_mesh_free(mesh[i]);
        }
        junq_transport_destroy(raw[i]);
        junq_identity_clear(&identities[i]);
    }
    junq_loopback_net_free(net);
    return 0;
}

static int test_constant_mesh_traffic(void)
{
    enum { N = 3 };
    junq_role_flags roles = JUNQ_ROLE_FEDERATION | JUNQ_ROLE_RELAY;
    junq_loopback_net *net;
    junq_node_id ids[N];
    junq_identity identities[N];
    junq_transport *raw[N];
    junq_transport *wrappers[N];
    junq_mesh *mesh[N];
    junq_service *services[N];
    uint8_t dummy[JUNQ_MESH_MAX_CELL_SIZE];
    junq_manual_clock manual;
    junq_clock clock;
    size_t i;

    junq_manual_clock_init(&manual, 0u);
    JUNQ_TEST_CHECK_EQ(junq_manual_clock_as_clock(&manual, &clock), JUNQ_OK);
    memset(raw, 0, sizeof(raw));
    memset(wrappers, 0, sizeof(wrappers));
    memset(mesh, 0, sizeof(mesh));
    memset(services, 0, sizeof(services));
    memset(dummy, 0x5a, sizeof(dummy));
    JUNQ_TEST_CHECK_EQ(junq_crypto_init(), JUNQ_OK);
    net = junq_loopback_net_new(8u);
    JUNQ_TEST_CHECK(net != NULL);
    if (net == NULL) {
        return 1;
    }
    for (i = 0u; i < N; i++) {
        ids[i] = make_id((uint8_t)(0x20u + i));
    }
    for (i = 0u; i < N; i++) {
        JUNQ_TEST_CHECK_EQ(junq_identity_generate(&identities[i]), JUNQ_OK);
        raw[i] = junq_loopback_transport_new(net, &ids[i], roles);
        JUNQ_TEST_CHECK(raw[i] != NULL);
    }
    for (i = 0u; i < N; i++) {
        junq_node_id peers[2];
        junq_mesh_config mesh_config;
        junq_service_config service_config;
        size_t p = 0u;
        size_t j;

        for (j = 0u; j < N; j++) {
            if (j != i) {
                peers[p++] = ids[j];
            }
        }
        memset(&mesh_config, 0, sizeof(mesh_config));
        mesh_config.transport = raw[i];
        mesh_config.bootstrap_peers = peers;
        mesh_config.bootstrap_peer_count = p;
        mesh_config.tick_ms = 1000u;
        mesh_config.cells_per_peer = 2u;
        mesh_config.cell_size = 16384u;
        mesh_config.descriptor_interval_ms = 1000u;
        mesh[i] = junq_mesh_new(&mesh_config);
        JUNQ_TEST_CHECK(mesh[i] != NULL);
        wrappers[i] = junq_mesh_transport(mesh[i]);
        JUNQ_TEST_CHECK(wrappers[i] != NULL);

        memset(&service_config, 0, sizeof(service_config));
        service_config.identity = &identities[i];
        service_config.transport = wrappers[i];
        service_config.roles = roles;
        service_config.clock = clock;
        service_config.allow_transitive_descriptors = 1;
        service_config.tofu_transitive = 1;
        service_config.tofu_trust = 1;
        services[i] = junq_service_new(&service_config);
        JUNQ_TEST_CHECK(services[i] != NULL);
        junq_mesh_attach(mesh[i], services[i]);
    }

    pump(wrappers, N, &manual, 0u, 8u);
    for (i = 0u; i < N; i++) {
        junq_service_map_entry entries[8];
        size_t count = junq_service_map_snapshot(services[i], 0u, entries, 8u);

        JUNQ_TEST_CHECK_EQ(count, N);
        JUNQ_TEST_CHECK_EQ(junq_mesh_stats_get(mesh[i])->cells_sent, 0u);
    }

    /* One tick: each node sends exactly cells_per_peer cells to every peer,
     * all cover cells when no real cells are queued. */
    pump(wrappers, N, &manual, 1000u, 2u);
    for (i = 0u; i < N; i++) {
        const junq_mesh_stats *stats = junq_mesh_stats_get(mesh[i]);
        const junq_service_stats *service_stats =
            junq_service_stats_get(services[i]);

        JUNQ_TEST_CHECK_EQ(stats->cells_sent, 4u);
        JUNQ_TEST_CHECK_EQ(stats->cover_sent, 4u);
        JUNQ_TEST_CHECK_EQ(stats->real_sent, 0u);
        JUNQ_TEST_CHECK(stats->dropped == 0u);
        JUNQ_TEST_CHECK(service_stats->cover_drops >= 4u);
    }

    /* A real cell queued through the mesh transport is emitted in a scheduled
     * slot rather than immediately. */
    JUNQ_TEST_CHECK_EQ(junq_transport_send(wrappers[0], &ids[1],
                                           JUNQ_CHANNEL_CELL, dummy,
                                           sizeof(dummy)),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_mesh_stats_get(mesh[0])->real_sent, 0u);
    pump(wrappers, N, &manual, 2000u, 2u);
    for (i = 0u; i < N; i++) {
        const junq_mesh_stats *stats = junq_mesh_stats_get(mesh[i]);

        JUNQ_TEST_CHECK_EQ(stats->cells_sent, 8u);
    }
    JUNQ_TEST_CHECK_EQ(junq_mesh_stats_get(mesh[0])->real_sent, 1u);
    JUNQ_TEST_CHECK_EQ(junq_mesh_stats_get(mesh[0])->cover_sent, 7u);

    /* Circuit-channel cells use the same mixing queue and scheduled slots. */
    JUNQ_TEST_CHECK_EQ(junq_transport_send(wrappers[0], &ids[1],
                                           JUNQ_CHANNEL_CIRCUIT, dummy,
                                           sizeof(dummy)),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_mesh_stats_get(mesh[0])->real_sent, 1u);
    pump(wrappers, N, &manual, 3000u, 2u);
    for (i = 0u; i < N; i++) {
        const junq_mesh_stats *stats = junq_mesh_stats_get(mesh[i]);

        JUNQ_TEST_CHECK_EQ(stats->cells_sent, 12u);
    }
    JUNQ_TEST_CHECK_EQ(junq_mesh_stats_get(mesh[0])->real_sent, 2u);
    JUNQ_TEST_CHECK_EQ(junq_mesh_stats_get(mesh[0])->cover_sent, 10u);

    for (i = 0u; i < N; i++) {
        if (services[i] != NULL) {
            junq_service_free(services[i]);
        }
        if (mesh[i] != NULL) {
            junq_mesh_free(mesh[i]);
        }
        junq_transport_destroy(raw[i]);
        junq_identity_clear(&identities[i]);
    }
    junq_loopback_net_free(net);
    return 0;
}

static int test_sparse_neighbor_degree(void)
{
    enum { N = 6 };
    junq_role_flags roles = JUNQ_ROLE_FEDERATION | JUNQ_ROLE_RELAY;
    junq_loopback_net *net;
    junq_node_id ids[N];
    junq_identity identities[N];
    junq_transport *raw[N];
    junq_transport *wrappers[N];
    junq_mesh *mesh[N];
    junq_manual_clock manual;
    junq_clock clock;
    size_t i;

    junq_manual_clock_init(&manual, 0u);
    JUNQ_TEST_CHECK_EQ(junq_manual_clock_as_clock(&manual, &clock), JUNQ_OK);
    memset(raw, 0, sizeof(raw));
    memset(wrappers, 0, sizeof(wrappers));
    memset(mesh, 0, sizeof(mesh));
    memset(identities, 0, sizeof(identities));
    JUNQ_TEST_CHECK_EQ(junq_crypto_init(), JUNQ_OK);
    net = junq_loopback_net_new(8u);
    JUNQ_TEST_CHECK(net != NULL);
    if (net == NULL) {
        return 1;
    }
    for (i = 0u; i < N; i++) {
        ids[i] = make_id((uint8_t)(0x40u + i));
        JUNQ_TEST_CHECK_EQ(junq_identity_generate(&identities[i]), JUNQ_OK);
        raw[i] = junq_loopback_transport_new(net, &ids[i], roles);
        JUNQ_TEST_CHECK(raw[i] != NULL);
    }
    for (i = 0u; i < N; i++) {
        junq_node_id peers[N - 1u];
        junq_mesh_config mesh_config;
        size_t p = 0u;
        size_t j;

        for (j = 0u; j < N; j++) {
            if (j != i) {
                peers[p++] = ids[j];
            }
        }
        memset(&mesh_config, 0, sizeof(mesh_config));
        mesh_config.transport = raw[i];
        mesh_config.bootstrap_peers = peers;
        mesh_config.bootstrap_peer_count = p;
        mesh_config.tick_ms = 1000u;
        mesh_config.cells_per_peer = 1u;
        mesh_config.neighbor_count = 4u;
        mesh_config.cell_size = 16384u;
        mesh_config.disable_descriptor_sync = 1;
        mesh[i] = junq_mesh_new(&mesh_config);
        JUNQ_TEST_CHECK(mesh[i] != NULL);
        wrappers[i] = junq_mesh_transport(mesh[i]);
        JUNQ_TEST_CHECK(wrappers[i] != NULL);
    }
    pump(wrappers, N, &manual, 0u, 2u);
    pump(wrappers, N, &manual, 1000u, 2u);
    for (i = 0u; i < N; i++) {
        const junq_mesh_stats *stats = junq_mesh_stats_get(mesh[i]);

        JUNQ_TEST_CHECK_EQ(junq_mesh_peer_count(mesh[i]), N - 1u);
        JUNQ_TEST_CHECK_EQ(junq_mesh_neighbor_count(mesh[i]), 4u);
        JUNQ_TEST_CHECK_EQ(stats->neighbors, 4u);
        JUNQ_TEST_CHECK_EQ(stats->cells_sent, 4u);
        JUNQ_TEST_CHECK_EQ(stats->cover_sent, 4u);
    }
    {
        junq_mesh_config bad;

        memset(&bad, 0, sizeof(bad));
        bad.transport = raw[0];
        bad.neighbor_count = 2u;
        JUNQ_TEST_CHECK(junq_mesh_new(&bad) == NULL);
        bad.neighbor_count = 6u;
        JUNQ_TEST_CHECK(junq_mesh_new(&bad) == NULL);
    }
    for (i = 0u; i < N; i++) {
        junq_mesh_free(mesh[i]);
        junq_transport_destroy(raw[i]);
        junq_identity_clear(&identities[i]);
    }
    junq_loopback_net_free(net);
    return 0;
}

int main(void)
{
    (void)test_full_map();
    (void)test_constant_mesh_traffic();
    (void)test_sparse_neighbor_degree();
    return junq_test_finish("test_mesh");
}
