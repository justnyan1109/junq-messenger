#include "junq/service_policy.h"

#include <stdio.h>
#include <string.h>

#include "junq/node_id.h"
#include "test.h"

static void make_peer_value(char *out, size_t cap, const junq_node_id *id,
                            const char *roles)
{
    char hex[JUNQ_NODE_ID_TEXT_SIZE];

    JUNQ_TEST_CHECK_EQ(junq_node_id_to_hex(id, hex), JUNQ_OK);
    (void)snprintf(out, cap, "%s:%s", hex, roles);
}

int main(void)
{
    junq_config config;
    junq_service_policy_store store;
    junq_node_id first = {{0u}};
    junq_node_id second = {{0u}};
    char value[256];

    first.bytes[0] = 0x11u;
    first.bytes[31] = 0x01u;
    second.bytes[0] = 0x22u;
    second.bytes[31] = 0x02u;

    junq_config_init(&config);
    junq_service_policy_store_init(&store);
    JUNQ_TEST_CHECK_EQ(junq_config_set(&config, "trust.require_peer_policy",
                                       "1"),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_config_set(&config, "trust.allow_transitive",
                                       "true"),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_config_set(&config, "trust.tofu", "1"),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_config_set(&config, "trust.tofu_transitive",
                                       "1"),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_config_set(&config, "trust.min_score", "2"),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_config_set(&config, "trust.initial_score", "3"),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_config_set(&config, "trust.penalty", "4"),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_config_set(&config, "trust.pin_ttl_ms", "1234"),
                       JUNQ_OK);
    make_peer_value(value, sizeof(value), &first, "relay,storage");
    JUNQ_TEST_CHECK_EQ(junq_config_set(&config, "trust.peer.0", value),
                       JUNQ_OK);
    make_peer_value(value, sizeof(value), &second, "relay");
    JUNQ_TEST_CHECK_EQ(junq_config_set(&config, "trust.peer.1", value),
                       JUNQ_OK);

    JUNQ_TEST_CHECK_EQ(junq_service_policy_load(&store, &config), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(store.peer_count, 2u);
    JUNQ_TEST_CHECK_EQ(store.require_peer_policy, 1);
    JUNQ_TEST_CHECK_EQ(store.allow_transitive_descriptors, 1);
    JUNQ_TEST_CHECK_EQ(store.tofu_trust, 1);
    JUNQ_TEST_CHECK_EQ(store.tofu_transitive, 1);
    JUNQ_TEST_CHECK_EQ(store.trust_min_score, 2u);
    JUNQ_TEST_CHECK_EQ(store.trust_initial_score, 3u);
    JUNQ_TEST_CHECK_EQ(store.trust_penalty, 4u);
    JUNQ_TEST_CHECK_EQ(store.trust_pin_ttl_ms, 1234u);
    JUNQ_TEST_CHECK(junq_node_id_equal(&store.peers[0].node_id, &first));
    JUNQ_TEST_CHECK_EQ(store.peers[0].required_roles,
                       JUNQ_ROLE_RELAY | JUNQ_ROLE_STORAGE);
    JUNQ_TEST_CHECK(junq_node_id_equal(&store.peers[1].node_id, &second));
    JUNQ_TEST_CHECK_EQ(store.peers[1].required_roles, JUNQ_ROLE_RELAY);

    junq_config_init(&config);
    JUNQ_TEST_CHECK_EQ(junq_config_set(&config, "trust.tofu", "1"),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_config_set(&config, "trust.min_score", "5"),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_config_set(&config, "trust.initial_score", "1"),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_service_policy_load(&store, &config),
                       JUNQ_ERR_CONFIG);

    junq_config_init(&config);
    JUNQ_TEST_CHECK_EQ(junq_config_set(&config, "trust.min_score", "1001"),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_service_policy_load(&store, &config),
                       JUNQ_ERR_CONFIG);

    junq_config_init(&config);
    JUNQ_TEST_CHECK_EQ(junq_config_set(&config, "trust.require_peer_policy",
                                       "1"),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_service_policy_load(&store, &config),
                       JUNQ_ERR_CONFIG);

    junq_config_init(&config);
    junq_config_set(&config, "trust.peer.0", "not-a-peer");
    JUNQ_TEST_CHECK_EQ(junq_service_policy_load(&store, &config),
                       JUNQ_ERR_CONFIG);

    junq_config_init(&config);
    make_peer_value(value, sizeof(value), &first, "client");
    junq_config_set(&config, "trust.peer.0", value);
    JUNQ_TEST_CHECK_EQ(junq_service_policy_load(&store, &config),
                       JUNQ_ERR_CONFIG);

    junq_config_init(&config);
    make_peer_value(value, sizeof(value), &first, "relay");
    junq_config_set(&config, "trust.peer.0", value);
    JUNQ_TEST_CHECK_EQ(junq_service_policy_load(&store, &config), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(store.peer_count, 1u);
    JUNQ_TEST_CHECK_EQ(store.require_peer_policy, 0);
    JUNQ_TEST_CHECK_EQ(store.allow_transitive_descriptors, 0);

    JUNQ_TEST_CHECK_EQ(junq_service_policy_load(NULL, &config),
                       JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_service_policy_load(&store, NULL),
                       JUNQ_ERR_INVALID);
    return junq_test_finish("test_service_policy");
}
