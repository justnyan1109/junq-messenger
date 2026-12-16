#include "junq/service.h"

#include <stdio.h>
#include <string.h>

#include "junq/crypto.h"
#include "junq/identity.h"
#include "junq/node_id.h"
#include "junq/transport.h"
#include "test.h"

static junq_node_id make_id(uint8_t seed)
{
    junq_node_id id;

    memset(&id, 0, sizeof(id));
    id.bytes[0] = seed;
    id.bytes[31] = (uint8_t)(seed ^ 0xffu);
    return id;
}

int main(void)
{
    junq_loopback_net *net;
    junq_transport *transport;
    junq_service *service;
    junq_identity identity;
    junq_node_id local_id;
    junq_node_id peer;
    junq_node_id zero_id;
    junq_service_reputation reputation;
    junq_service_reputation list[4];
    junq_service_config config;
    uint8_t exported[JUNQ_SERVICE_TRUST_EXPORT_MAX];
    uint8_t broken[JUNQ_SERVICE_TRUST_EXPORT_MAX];
    size_t exported_len = 0u;
    size_t count = 0u;

    JUNQ_TEST_CHECK_EQ(junq_crypto_init(), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_identity_generate(&identity), JUNQ_OK);
    local_id = make_id(0x11u);
    peer = make_id(0x22u);
    memset(&zero_id, 0, sizeof(zero_id));
    net = junq_loopback_net_new(2u);
    JUNQ_TEST_CHECK(net != NULL);
    transport = junq_loopback_transport_new(net, &local_id, JUNQ_ROLE_RELAY);
    JUNQ_TEST_CHECK(transport != NULL);

    memset(&config, 0, sizeof(config));
    config.identity = &identity;
    config.transport = transport;
    config.roles = JUNQ_ROLE_RELAY;
    config.tofu_trust = 1;
    config.trust_min_score = 1u;
    config.trust_initial_score = 2u;
    config.trust_penalty = 3u;
    config.trust_pin_ttl_ms = 1000u;
    service = junq_service_new(&config);
    JUNQ_TEST_CHECK(service != NULL);

    JUNQ_TEST_CHECK_EQ(junq_service_reputation_get(service, &peer, 0u,
                                                   &reputation),
                       JUNQ_ERR_NOT_FOUND);
    JUNQ_TEST_CHECK_EQ(junq_service_trust_pin(service, &peer, 7u, 5000u,
                                              1000u),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_service_reputation_get(service, &peer, 1000u,
                                                   &reputation),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(reputation.score, 7u);
    JUNQ_TEST_CHECK_EQ(reputation.expires_ms, 6000u);
    JUNQ_TEST_CHECK_EQ(reputation.pinned, 1);

    JUNQ_TEST_CHECK_EQ(junq_service_trust_list(service, 1000u, list, 4u,
                                               &count),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(count, 1u);
    JUNQ_TEST_CHECK(junq_node_id_equal(&list[0].node_id, &peer));
    JUNQ_TEST_CHECK_EQ(junq_service_trust_list(service, 1000u, NULL, 0u,
                                               &count),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(count, 1u);

    JUNQ_TEST_CHECK_EQ(junq_service_trust_export(service, 1000u, exported,
                                                 sizeof(exported),
                                                 &exported_len),
                       JUNQ_OK);
    JUNQ_TEST_CHECK(exported_len > 6u);
    JUNQ_TEST_CHECK(memcmp(exported, "JRPT1\n", 6u) == 0);

    JUNQ_TEST_CHECK_EQ(junq_service_trust_revoke(service, &peer), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_service_reputation_get(service, &peer, 1000u,
                                                   &reputation),
                       JUNQ_ERR_NOT_FOUND);
    JUNQ_TEST_CHECK_EQ(junq_service_trust_revoke(service, &peer),
                       JUNQ_ERR_NOT_FOUND);

    JUNQ_TEST_CHECK_EQ(junq_service_trust_import(service, exported,
                                                 exported_len, 2000u),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_service_reputation_get(service, &peer, 2000u,
                                                   &reputation),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(reputation.score, 7u);
    JUNQ_TEST_CHECK_EQ(reputation.expires_ms, 6000u);
    JUNQ_TEST_CHECK_EQ(junq_service_reputation_get(service, &peer, 6001u,
                                                   &reputation),
                       JUNQ_ERR_NOT_FOUND);
    JUNQ_TEST_CHECK_EQ(junq_service_trust_export(service, 6001u, exported,
                                                 sizeof(exported),
                                                 &exported_len),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(exported_len, 6u);

    JUNQ_TEST_CHECK_EQ(junq_service_trust_pin(service, &peer, 0u, 1000u,
                                              1000u),
                       JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_service_trust_pin(
                           service, &peer,
                           JUNQ_SERVICE_TRUST_MAX_SCORE + 1u, 1000u, 1000u),
                       JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_service_trust_pin(service, &zero_id, 2u, 1000u,
                                              1000u),
                       JUNQ_ERR_INVALID);

    JUNQ_TEST_CHECK_EQ(junq_service_trust_import(service,
                                                 (const uint8_t *)"bad", 3u,
                                                 0u),
                       JUNQ_ERR_INVALID);
    memcpy(broken, "JRPT1\n", 6u);
    memcpy(broken + 6u, "zz\n", 3u);
    JUNQ_TEST_CHECK_EQ(junq_service_trust_import(service, broken, 9u, 0u),
                       JUNQ_ERR_INVALID);

    /* Malformed import must leave the current table untouched. */
    JUNQ_TEST_CHECK_EQ(junq_service_trust_pin(service, &peer, 5u, 1000u,
                                              1000u),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_service_trust_import(service, broken, 9u, 0u),
                       JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_service_reputation_get(service, &peer, 1000u,
                                                   &reputation),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(reputation.score, 5u);

    {
        char hex[JUNQ_NODE_ID_TEXT_SIZE];
        char text[256];
        int text_len;

        JUNQ_TEST_CHECK_EQ(junq_node_id_to_hex(&peer, hex), JUNQ_OK);

        text_len = snprintf(text, sizeof(text), "JRPT1\n%s %u %llu %u\n",
                            hex, 1001u, 0ull, 1u);
        JUNQ_TEST_CHECK_EQ(junq_service_trust_import(
                               service, (const uint8_t *)text,
                               (size_t)text_len, 1000u),
                           JUNQ_ERR_INVALID);

        text_len = snprintf(text, sizeof(text), "JRPT1\n%s %u %llu %u\n",
                            hex, 2u, 5ull, 0u);
        JUNQ_TEST_CHECK_EQ(junq_service_trust_import(
                               service, (const uint8_t *)text,
                               (size_t)text_len, 1000u),
                           JUNQ_ERR_INVALID);

        text_len = snprintf(text, sizeof(text),
                            "JRPT1\n%s %u %llu %u extra\n", hex, 2u, 0ull,
                            1u);
        JUNQ_TEST_CHECK_EQ(junq_service_trust_import(
                               service, (const uint8_t *)text,
                               (size_t)text_len, 1000u),
                           JUNQ_ERR_INVALID);

        text_len = snprintf(text, sizeof(text), "JRPT1\n%s %u %llu %u\n",
                            hex, 2u, 500ull, 1u);
        JUNQ_TEST_CHECK_EQ(junq_service_trust_import(
                               service, (const uint8_t *)text,
                               (size_t)text_len, 1000u),
                           JUNQ_OK);
        JUNQ_TEST_CHECK_EQ(junq_service_reputation_get(service, &peer, 1000u,
                                                       &reputation),
                           JUNQ_ERR_NOT_FOUND);
    }

    junq_service_free(service);
    junq_transport_destroy(transport);
    junq_loopback_net_free(net);
    return junq_test_finish("test_trust");
}
