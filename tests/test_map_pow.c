#include "junq/service.h"

#include <string.h>

#include "junq/beacon.h"
#include "junq/clock.h"
#include "junq/crypto.h"
#include "junq/identity.h"
#include "junq/pow.h"
#include "junq/roles.h"
#include "junq/transport.h"
#include "test.h"

static junq_node_id make_id(uint8_t tag)
{
    junq_node_id id = {{0u}};

    id.bytes[0] = 0xE0u;
    id.bytes[31] = tag;
    return id;
}

int main(void)
{
    junq_loopback_net *net = NULL;
    junq_node_id ids[2];
    junq_identity identities[2];
    junq_transport *transports[2] = {NULL, NULL};
    junq_service *services[2] = {NULL, NULL};
    junq_manual_clock manual;
    junq_clock clock;
    junq_beacon_config beacon_config;
    junq_beacon *beacon = NULL;
    junq_service_map_entry entries[4];
    size_t i;
    uint8_t bad[4u + 1u + 1u + 8u + JUNQ_POW_ANTISYBIL_NONCE_SIZE +
                JUNQ_HASH_SIZE];
    junq_service_config bad_config;

    memset(identities, 0, sizeof(identities));
    JUNQ_TEST_CHECK_EQ(junq_crypto_init(), JUNQ_OK);
    junq_manual_clock_init(&manual, 0u);
    JUNQ_TEST_CHECK_EQ(junq_manual_clock_as_clock(&manual, &clock), JUNQ_OK);
    net = junq_loopback_net_new(4u);
    JUNQ_TEST_CHECK(net != NULL);
    if (net == NULL) {
        return junq_test_finish("test_map_pow");
    }
    for (i = 0u; i < 2u; i++) {
        ids[i] = make_id((uint8_t)(0x11u + i));
        JUNQ_TEST_CHECK_EQ(junq_identity_generate(&identities[i]), JUNQ_OK);
        transports[i] =
            junq_loopback_transport_new(net, &ids[i], JUNQ_ROLE_RELAY);
        JUNQ_TEST_CHECK(transports[i] != NULL);
    }
    JUNQ_TEST_CHECK_EQ(junq_beacon_config_default(&ids[0], &beacon_config),
                       JUNQ_OK);
    beacon_config.identity = &identities[0];
    beacon_config.epoch_ms = 1000u;
    beacon_config.threshold = 1u;
    beacon_config.max_participants = 1u;
    beacon = junq_beacon_new(&beacon_config, NULL, NULL);
    JUNQ_TEST_CHECK(beacon != NULL);
    JUNQ_TEST_CHECK_EQ(junq_beacon_tick(beacon, 1000u), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_beacon_tick(beacon, 1500u), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_beacon_tick(beacon, 2000u), JUNQ_OK);

    for (i = 0u; i < 2u; i++) {
        junq_service_config config;

        memset(&config, 0, sizeof(config));
        config.identity = &identities[i];
        config.transport = transports[i];
        config.roles = JUNQ_ROLE_RELAY;
        config.clock = clock;
        config.beacon = beacon;
        config.allow_transitive_descriptors = 1;
        config.tofu_transitive = 1;
        config.tofu_trust = 1;
        config.control_pow_difficulty = 1u;
        services[i] = junq_service_new(&config);
        JUNQ_TEST_CHECK(services[i] != NULL);
    }

    junq_manual_clock_set(&manual, 2500u);
    JUNQ_TEST_CHECK_EQ(junq_service_request_map_pow(services[1], &ids[0]),
                       JUNQ_OK);
    (void)junq_transport_poll(transports[0], 2500u, 64u);
    (void)junq_transport_poll(transports[1], 2500u, 64u);
    {
        size_t count = junq_service_map_snapshot(services[1], 2500u,
                                                 entries, 4u);

        JUNQ_TEST_CHECK_EQ(count, 2u);
        JUNQ_TEST_CHECK(junq_node_id_equal(&entries[0].node_id, &ids[1]));
        JUNQ_TEST_CHECK(junq_node_id_equal(&entries[1].node_id, &ids[0]));
        JUNQ_TEST_CHECK(
            junq_service_stats_get(services[0])->map_requests == 1u);
        JUNQ_TEST_CHECK_EQ(
            junq_service_stats_get(services[0])->map_served, 1u);
        JUNQ_TEST_CHECK_EQ(
            junq_service_stats_get(services[0])->map_pow_rejected, 0u);
    }

    /* Control ping/pong RTT table. */
    junq_manual_clock_set(&manual, 3000u);
    JUNQ_TEST_CHECK_EQ(junq_service_ping(services[1], &ids[0], 3000u),
                       JUNQ_OK);
    (void)junq_transport_poll(transports[0], 3000u, 64u);
    manual.now_ms = 3030u;
    (void)junq_transport_poll(transports[1], 3030u, 64u);
    {
        uint32_t rtt = 0u;
        uint64_t sample = 0u;

        JUNQ_TEST_CHECK_EQ(junq_service_latency_get(services[1], &ids[0],
                                                    3030u, &rtt, &sample),
                           JUNQ_OK);
        JUNQ_TEST_CHECK_EQ(rtt, 30u);
        JUNQ_TEST_CHECK_EQ(sample, 3030u);
        JUNQ_TEST_CHECK_EQ(junq_service_latency_get(services[1], &ids[1],
                                                    3030u, &rtt, &sample),
                           JUNQ_ERR_NOT_FOUND);
    }

    /* A payload claiming an easier difficulty must be rejected. */
    memset(bad, 0, sizeof(bad));
    bad[0] = 'J';
    bad[1] = 'M';
    bad[2] = 'P';
    bad[3] = '2';
    bad[4] = JUNQ_POW_PARAMS_CONTROL;
    bad[5] = 0u;
    bad[13] = 1u; /* epoch = 1 */
    JUNQ_TEST_CHECK_EQ(junq_transport_send(transports[1], &ids[0],
                                           JUNQ_CHANNEL_CONTROL, bad,
                                           sizeof(bad)),
                       JUNQ_OK);
    (void)junq_transport_poll(transports[0], 2500u, 64u);
    JUNQ_TEST_CHECK(
        junq_service_stats_get(services[0])->map_pow_rejected >= 1u);
    JUNQ_TEST_CHECK_EQ(junq_service_stats_get(services[0])->map_served, 1u);

    /* Invalid configuration is rejected. */
    memset(&bad_config, 0, sizeof(bad_config));
    bad_config.identity = &identities[0];
    bad_config.transport = transports[0];
    bad_config.roles = JUNQ_ROLE_RELAY;
    bad_config.control_pow_params_id = 99u;
    JUNQ_TEST_CHECK(junq_service_new(&bad_config) == NULL);
    bad_config.control_pow_params_id = 0u;
    bad_config.control_pow_difficulty = JUNQ_POW_ANTISYBIL_MAX_BITS + 1u;
    JUNQ_TEST_CHECK(junq_service_new(&bad_config) == NULL);

    for (i = 0u; i < 2u; i++) {
        junq_service_free(services[i]);
        junq_transport_destroy(transports[i]);
        junq_identity_clear(&identities[i]);
    }
    junq_beacon_free(beacon);
    junq_loopback_net_free(net);
    return junq_test_finish("test_map_pow");
}
