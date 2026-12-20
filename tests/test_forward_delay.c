#include "junq/onion.h"

#include <string.h>

#include "junq/clock.h"
#include "junq/crypto.h"
#include "junq/envelope.h"
#include "junq/identity.h"
#include "junq/policy.h"
#include "junq/roles.h"
#include "junq/service.h"
#include "junq/transport.h"
#include "test.h"

#define NODE_COUNT 3u
#define TRIALS 5u

typedef struct delay_ctx {
    uint64_t times[TRIALS];
    unsigned count;
} delay_ctx;

static junq_node_id make_id(uint8_t tag)
{
    junq_node_id id = {{0u}};

    id.bytes[0] = 0xD0u;
    id.bytes[31] = tag;
    return id;
}

static void on_envelope(void *ctx, const junq_node_id *prev_hop,
                        const uint8_t *envelope, size_t len, uint64_t now_ms)
{
    delay_ctx *delay = (delay_ctx *)ctx;

    (void)prev_hop;
    (void)envelope;
    (void)len;
    if (delay != NULL && delay->count < TRIALS) {
        delay->times[delay->count] = now_ms;
    }
    if (delay != NULL) {
        delay->count++;
    }
}

int main(void)
{
    junq_loopback_net *net = NULL;
    junq_node_id ids[NODE_COUNT];
    junq_identity identities[NODE_COUNT];
    junq_transport *transports[NODE_COUNT] = {NULL, NULL, NULL};
    junq_service *services[NODE_COUNT] = {NULL, NULL, NULL};
    junq_manual_clock manual;
    junq_clock clock;
    junq_policy policy;
    junq_onion_route route;
    junq_identity sender;
    junq_node_id sender_id;
    delay_ctx ctx;
    size_t i;
    unsigned trial;
    unsigned distinct = 0u;

    memset(identities, 0, sizeof(identities));
    memset(transports, 0, sizeof(transports));
    memset(services, 0, sizeof(services));
    memset(&route, 0, sizeof(route));
    memset(&ctx, 0, sizeof(ctx));
    JUNQ_TEST_CHECK_EQ(junq_crypto_init(), JUNQ_OK);
    junq_manual_clock_init(&manual, 0u);
    JUNQ_TEST_CHECK_EQ(junq_manual_clock_as_clock(&manual, &clock), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_identity_generate(&sender), JUNQ_OK);
    sender_id = make_id(0xEEu);
    net = junq_loopback_net_new(4u);
    JUNQ_TEST_CHECK(net != NULL);
    if (net == NULL) {
        return junq_test_finish("test_forward_delay");
    }
    for (i = 0u; i < NODE_COUNT; i++) {
        junq_service_config config;

        ids[i] = make_id((uint8_t)(0x10u + i));
        JUNQ_TEST_CHECK_EQ(junq_identity_generate(&identities[i]), JUNQ_OK);
        transports[i] =
            junq_loopback_transport_new(net, &ids[i], JUNQ_ROLE_RELAY);
        JUNQ_TEST_CHECK(transports[i] != NULL);
        memset(&config, 0, sizeof(config));
        config.identity = &identities[i];
        config.transport = transports[i];
        config.roles = JUNQ_ROLE_RELAY;
        config.clock = clock;
        if (i + 1u == NODE_COUNT) {
            config.on_envelope = on_envelope;
            config.ctx = &ctx;
        }
        /* Zero delay fields intentionally exercise the 1000..3000 ms
         * per-hop defaults. */
        services[i] = junq_service_new(&config);
        JUNQ_TEST_CHECK(services[i] != NULL);
    }

    junq_policy_default(&policy);
    route.hop_count = NODE_COUNT;
    for (i = 0u; i < NODE_COUNT; i++) {
        const uint8_t *pk;
        size_t pk_len = 0u;

        route.hops[i].node_id = ids[i];
        pk = junq_identity_kem_pk_for(&identities[i], policy.onion_kem,
                                      &pk_len);
        JUNQ_TEST_CHECK(pk != NULL);
        if (pk != NULL) {
            memcpy(route.hops[i].kem_pk, pk, pk_len);
            route.hops[i].kem_pk_len = pk_len;
        }
    }

    for (trial = 0u; trial < TRIALS; trial++) {
        uint8_t envelope[JUNQ_ENVELOPE_MAX_SIZE];
        size_t envelope_len = junq_policy_envelope_size(&policy);
        junq_cell cell;

        JUNQ_TEST_CHECK(envelope_len > 4u);
        JUNQ_TEST_CHECK(envelope_len <= sizeof(envelope));
        JUNQ_TEST_CHECK_EQ(junq_random(envelope, envelope_len), JUNQ_OK);
        envelope[0] = JUNQ_ENVELOPE_VERSION;
        envelope[1] = (uint8_t)policy.e2e_kem;
        envelope[2] = (uint8_t)policy.e2e_sig;
        envelope[3] = (uint8_t)JUNQ_ENVELOPE_DATA;
        JUNQ_TEST_CHECK_EQ(junq_onion_build(&route, &policy, envelope,
                                            envelope_len, NULL, &cell),
                           JUNQ_OK);
        JUNQ_TEST_CHECK_EQ(junq_service_on_cell(services[0], &sender_id,
                                                cell.bytes, cell.len, 0u),
                           JUNQ_OK);
    }
    JUNQ_TEST_CHECK_EQ(ctx.count, 0u);
    JUNQ_TEST_CHECK_EQ(junq_service_stats_get(services[0])->delayed,
                       TRIALS);
    JUNQ_TEST_CHECK_EQ(junq_service_stats_get(services[1])->delayed, 0u);

    for (uint64_t now = 0u; now <= 6100u; now += 25u) {
        junq_manual_clock_set(&manual, now);
        JUNQ_TEST_CHECK_EQ(junq_service_tick(services[0], now), JUNQ_OK);
        JUNQ_TEST_CHECK_EQ(junq_service_tick(services[1], now), JUNQ_OK);
        (void)junq_transport_poll(transports[0], now, 64u);
        (void)junq_transport_poll(transports[1], now, 64u);
        (void)junq_transport_poll(transports[2], now, 64u);
    }
    JUNQ_TEST_CHECK_EQ(ctx.count, TRIALS);
    JUNQ_TEST_CHECK_EQ(junq_service_stats_get(services[0])->delayed,
                       TRIALS);
    JUNQ_TEST_CHECK_EQ(junq_service_stats_get(services[1])->delayed,
                       TRIALS);
    JUNQ_TEST_CHECK_EQ(junq_service_stats_get(services[0])->delay_drops, 0u);
    JUNQ_TEST_CHECK_EQ(junq_service_stats_get(services[1])->delay_drops, 0u);
    for (trial = 0u; trial < TRIALS; trial++) {
        JUNQ_TEST_CHECK(ctx.times[trial] >= 2000u);
        JUNQ_TEST_CHECK(ctx.times[trial] <= 6025u);
        if (trial > 0u && ctx.times[trial] != ctx.times[0]) {
            distinct = 1u;
        }
    }
    JUNQ_TEST_CHECK_EQ(distinct, 1u);

    /* Instant cell flag bypasses relay delay on every hop. */
    {
        uint64_t before0 = junq_service_stats_get(services[0])->delayed;
        uint64_t before1 = junq_service_stats_get(services[1])->delayed;
        uint8_t envelope[JUNQ_ENVELOPE_MAX_SIZE];
        size_t envelope_len = junq_policy_envelope_size(&policy);
        junq_cell cell;
        size_t hop;

        JUNQ_TEST_CHECK_EQ(junq_random(envelope, envelope_len), JUNQ_OK);
        envelope[0] = JUNQ_ENVELOPE_VERSION;
        envelope[1] = (uint8_t)policy.e2e_kem;
        envelope[2] = (uint8_t)policy.e2e_sig;
        envelope[3] = (uint8_t)JUNQ_ENVELOPE_DATA;
        JUNQ_TEST_CHECK_EQ(
            junq_onion_build_ex(&route, &policy, envelope, envelope_len, NULL,
                                JUNQ_CELL_FLAG_INSTANT, &cell),
            JUNQ_OK);
        ctx.count = 0u;
        JUNQ_TEST_CHECK_EQ(junq_service_on_cell(services[0], &sender_id,
                                                cell.bytes, cell.len, 6100u),
                           JUNQ_OK);
        JUNQ_TEST_CHECK_EQ(junq_service_stats_get(services[0])->delayed,
                           before0);
        for (hop = 0u; hop < 3u; hop++) {
            (void)junq_transport_poll(transports[hop], 6100u, 64u);
        }
        JUNQ_TEST_CHECK_EQ(ctx.count, 1u);
        JUNQ_TEST_CHECK_EQ(junq_service_stats_get(services[1])->delayed,
                           before1);
        JUNQ_TEST_CHECK_EQ(ctx.times[0], 6100u);
        /* Unsupported flag bits are rejected by onion cell build. */
        JUNQ_TEST_CHECK_EQ(
            junq_onion_build_ex(&route, &policy, envelope, envelope_len, NULL,
                                2u, &cell),
            JUNQ_ERR_INVALID);
    }

    /* Relay with disable_instant ignores the client instant request. */
    {
        junq_loopback_net *dnet = junq_loopback_net_new(3u);
        junq_transport *dtrans[2] = {NULL, NULL};
        junq_service *dservices[2] = {NULL, NULL};
        junq_policy dpolicy;
        junq_onion_route droute;

        JUNQ_TEST_CHECK(dnet != NULL);
        if (dnet != NULL) {
            memset(&droute, 0, sizeof(droute));
            for (i = 0u; i < 2u; i++) {
                junq_service_config config;

                dtrans[i] = junq_loopback_transport_new(dnet, &ids[i],
                                                        JUNQ_ROLE_RELAY);
                JUNQ_TEST_CHECK(dtrans[i] != NULL);
                memset(&config, 0, sizeof(config));
                config.identity = &identities[i];
                config.transport = dtrans[i];
                config.roles = JUNQ_ROLE_RELAY;
                config.clock = clock;
                if (i == 0u) {
                    config.disable_instant = 1;
                } else {
                    config.on_envelope = on_envelope;
                    config.ctx = &ctx;
                }
                dservices[i] = junq_service_new(&config);
                JUNQ_TEST_CHECK(dservices[i] != NULL);
            }
            if (dtrans[0] != NULL && dtrans[1] != NULL &&
                dservices[0] != NULL && dservices[1] != NULL) {
                junq_policy_default(&dpolicy);
                dpolicy.hop_count = 2u;
                droute.hop_count = 2u;
                droute.hops[0] = route.hops[0];
                droute.hops[1] = route.hops[1];
                {
                    uint8_t envelope[JUNQ_ENVELOPE_MAX_SIZE];
                    size_t envelope_len = junq_policy_envelope_size(&dpolicy);
                    junq_cell cell;
                    uint64_t before =
                        junq_service_stats_get(dservices[0])->delayed;

                    JUNQ_TEST_CHECK_EQ(junq_random(envelope, envelope_len),
                                       JUNQ_OK);
                    envelope[0] = JUNQ_ENVELOPE_VERSION;
                    envelope[1] = (uint8_t)dpolicy.e2e_kem;
                    envelope[2] = (uint8_t)dpolicy.e2e_sig;
                    envelope[3] = (uint8_t)JUNQ_ENVELOPE_DATA;
                    JUNQ_TEST_CHECK_EQ(
                        junq_onion_build_ex(&droute, &dpolicy, envelope,
                                            envelope_len, NULL,
                                            JUNQ_CELL_FLAG_INSTANT, &cell),
                        JUNQ_OK);
                    ctx.count = 0u;
                    JUNQ_TEST_CHECK_EQ(
                        junq_service_on_cell(dservices[0], &sender_id,
                                             cell.bytes, cell.len, 6200u),
                        JUNQ_OK);
                    JUNQ_TEST_CHECK_EQ(
                        junq_service_stats_get(dservices[0])->delayed,
                        before + 1u);
                    JUNQ_TEST_CHECK_EQ(ctx.count, 0u);
                }
            }
            for (i = 0u; i < 2u; i++) {
                if (dservices[i] != NULL) {
                    junq_service_free(dservices[i]);
                }
                if (dtrans[i] != NULL) {
                    junq_transport_destroy(dtrans[i]);
                }
            }
            junq_loopback_net_free(dnet);
        }
    }

    /* Invalid explicit delay configuration is rejected. */
    {
        junq_service_config config;

        memset(&config, 0, sizeof(config));
        config.identity = &identities[0];
        config.transport = transports[0];
        config.roles = JUNQ_ROLE_RELAY;
        config.forward_delay_min_ms = 2000u;
        config.forward_delay_max_ms = 1000u;
        JUNQ_TEST_CHECK(junq_service_new(&config) == NULL);
    }
    JUNQ_TEST_CHECK_EQ(junq_service_tick(NULL, 0u), JUNQ_ERR_INVALID);

    for (i = 0u; i < NODE_COUNT; i++) {
        junq_service_free(services[i]);
        junq_transport_destroy(transports[i]);
        junq_identity_clear(&identities[i]);
    }
    junq_identity_clear(&sender);
    junq_loopback_net_free(net);
    return junq_test_finish("test_forward_delay");
}
