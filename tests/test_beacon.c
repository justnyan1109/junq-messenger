#include "junq/beacon.h"

#include <string.h>

#include "test.h"

#define TEST_NODES 3u

typedef struct beacon_net {
    junq_beacon *nodes[TEST_NODES];
    junq_node_id ids[TEST_NODES];
    size_t count;
    size_t self;
} beacon_net;

static void beacon_broadcast(void *ctx, const uint8_t *data, size_t len)
{
    beacon_net *net = (beacon_net *)ctx;
    size_t i;

    for (i = 0u; i < net->count; i++) {
        if (i != net->self && net->nodes[i] != NULL) {
            (void)junq_beacon_on_message(net->nodes[i], &net->ids[net->self],
                                         data, len);
        }
    }
}

static junq_node_id make_id(uint8_t tag)
{
    junq_node_id id = {{0u}};

    id.bytes[0] = 0xB0u;
    id.bytes[31] = tag;
    return id;
}

static void net_init(beacon_net *net, uint32_t threshold)
{
    size_t i;

    memset(net, 0, sizeof(*net));
    net->count = TEST_NODES;
    for (i = 0u; i < TEST_NODES; i++) {
        junq_beacon_config config;

        net->ids[i] = make_id((uint8_t)(1u + i));
        JUNQ_TEST_CHECK_EQ(junq_beacon_config_default(&net->ids[i], &config),
                           JUNQ_OK);
        config.epoch_ms = 1000u;
        config.threshold = threshold;
        config.max_participants = TEST_NODES;
        net->nodes[i] = junq_beacon_new(&config, beacon_broadcast, net);
        JUNQ_TEST_CHECK(net->nodes[i] != NULL);
    }
}

static void net_free(beacon_net *net)
{
    size_t i;

    for (i = 0u; i < TEST_NODES; i++) {
        junq_beacon_free(net->nodes[i]);
        net->nodes[i] = NULL;
    }
}

static void tick_all(beacon_net *net, uint64_t now_ms)
{
    size_t i;

    for (i = 0u; i < TEST_NODES; i++) {
        net->self = i;
        JUNQ_TEST_CHECK_EQ(junq_beacon_tick(net->nodes[i], now_ms), JUNQ_OK);
    }
}

static void test_seed_agreement(void)
{
    beacon_net net;
    uint8_t seeds[TEST_NODES][JUNQ_BEACON_SEED_SIZE];
    int fallback[TEST_NODES];
    uint64_t latest_epoch = 0u;
    uint8_t latest[JUNQ_BEACON_SEED_SIZE];
    size_t i;

    net_init(&net, 2u);
    tick_all(&net, 1000u);
    tick_all(&net, 1500u);
    tick_all(&net, 2000u);

    for (i = 0u; i < TEST_NODES; i++) {
        fallback[i] = -1;
        JUNQ_TEST_CHECK_EQ(junq_beacon_seed_for_epoch(
                               net.nodes[i], 1u, seeds[i], &fallback[i]),
                           JUNQ_OK);
        JUNQ_TEST_CHECK_EQ(fallback[i], 0);
        JUNQ_TEST_CHECK_EQ(junq_beacon_current_epoch(net.nodes[i]), 2u);
    }
    JUNQ_TEST_CHECK(junq_ct_equal(seeds[0], seeds[1], JUNQ_BEACON_SEED_SIZE));
    JUNQ_TEST_CHECK(junq_ct_equal(seeds[0], seeds[2], JUNQ_BEACON_SEED_SIZE));

    JUNQ_TEST_CHECK_EQ(junq_beacon_latest_seed(net.nodes[0], &latest_epoch,
                                               latest, &fallback[0]),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(latest_epoch, 1u);
    JUNQ_TEST_CHECK(junq_ct_equal(latest, seeds[0], JUNQ_BEACON_SEED_SIZE));
    JUNQ_TEST_CHECK_EQ(junq_beacon_seed_for_epoch(net.nodes[0], 99u, latest,
                                                  NULL),
                       JUNQ_ERR_NOT_FOUND);
    JUNQ_TEST_CHECK_EQ(junq_beacon_seed_for_epoch(NULL, 1u, latest, NULL),
                       JUNQ_ERR_INVALID);

    net_free(&net);
}

static void test_fallback(void)
{
    beacon_net net;
    uint8_t seed_a[JUNQ_BEACON_SEED_SIZE];
    uint8_t seed_b[JUNQ_BEACON_SEED_SIZE];
    int fallback_a = -1;
    int fallback_b = -1;

    net_init(&net, 3u);
    net.self = 0u;
    JUNQ_TEST_CHECK_EQ(junq_beacon_tick(net.nodes[0], 1000u), JUNQ_OK);
    net.self = 1u;
    JUNQ_TEST_CHECK_EQ(junq_beacon_tick(net.nodes[1], 1000u), JUNQ_OK);
    net.self = 0u;
    JUNQ_TEST_CHECK_EQ(junq_beacon_tick(net.nodes[0], 1500u), JUNQ_OK);
    net.self = 1u;
    JUNQ_TEST_CHECK_EQ(junq_beacon_tick(net.nodes[1], 1500u), JUNQ_OK);
    net.self = 0u;
    JUNQ_TEST_CHECK_EQ(junq_beacon_tick(net.nodes[0], 2000u), JUNQ_OK);
    net.self = 1u;
    JUNQ_TEST_CHECK_EQ(junq_beacon_tick(net.nodes[1], 2000u), JUNQ_OK);

    JUNQ_TEST_CHECK_EQ(junq_beacon_seed_for_epoch(net.nodes[0], 1u, seed_a,
                                                  &fallback_a),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_beacon_seed_for_epoch(net.nodes[1], 1u, seed_b,
                                                  &fallback_b),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(fallback_a, 1);
    JUNQ_TEST_CHECK_EQ(fallback_b, 1);
    JUNQ_TEST_CHECK(junq_ct_equal(seed_a, seed_b, JUNQ_BEACON_SEED_SIZE));

    net_free(&net);
}

static void test_entropy(void)
{
    junq_node_id id = make_id(8u);
    junq_beacon_config config;
    junq_beacon *beacon;
    uint8_t digest0[JUNQ_HASH_SIZE];
    uint8_t digest1[JUNQ_HASH_SIZE];
    uint8_t digest2[JUNQ_HASH_SIZE];
    static const uint8_t cover[] = "cover cell bytes";

    JUNQ_TEST_CHECK_EQ(junq_beacon_config_default(&id, &config), JUNQ_OK);
    beacon = junq_beacon_new(&config, NULL, NULL);
    JUNQ_TEST_CHECK(beacon != NULL);
    if (beacon == NULL) {
        return;
    }
    JUNQ_TEST_CHECK_EQ(junq_beacon_entropy_digest(beacon, digest0), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_beacon_mix_entropy(beacon, cover,
                                               sizeof(cover) - 1u, 10u),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_beacon_entropy_digest(beacon, digest1), JUNQ_OK);
    JUNQ_TEST_CHECK(!junq_ct_equal(digest0, digest1, JUNQ_HASH_SIZE));
    JUNQ_TEST_CHECK_EQ(junq_beacon_mix_entropy(beacon, cover,
                                               sizeof(cover) - 1u, 10u),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_beacon_entropy_digest(beacon, digest2), JUNQ_OK);
    JUNQ_TEST_CHECK(!junq_ct_equal(digest1, digest2, JUNQ_HASH_SIZE));
    JUNQ_TEST_CHECK_EQ(junq_beacon_mix_entropy(beacon, NULL, 1u, 0u),
                       JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_beacon_entropy_digest(NULL, digest0),
                       JUNQ_ERR_INVALID);
    junq_beacon_free(beacon);
}

static void test_invalid(void)
{
    junq_node_id id = make_id(9u);
    junq_node_id zero = {{0u}};
    junq_beacon_config config;
    uint8_t bad[JUNQ_BEACON_MSG_SIZE];
    uint8_t seed[JUNQ_BEACON_SEED_SIZE];

    memset(bad, 0, sizeof(bad));
    JUNQ_TEST_CHECK_EQ(junq_beacon_config_default(&zero, &config),
                       JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_beacon_config_default(NULL, &config),
                       JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_beacon_new(NULL, NULL, NULL) == NULL, 1);

    JUNQ_TEST_CHECK_EQ(junq_beacon_config_default(&id, &config), JUNQ_OK);
    config.epoch_ms = 99u;
    JUNQ_TEST_CHECK(junq_beacon_new(&config, NULL, NULL) == NULL);
    config.epoch_ms = 1000u;
    config.threshold = 4u;
    config.max_participants = 3u;
    JUNQ_TEST_CHECK(junq_beacon_new(&config, NULL, NULL) == NULL);

    JUNQ_TEST_CHECK_EQ(junq_beacon_on_message(NULL, &id, bad, sizeof(bad)),
                       JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_beacon_on_message(NULL, NULL, bad, sizeof(bad)),
                       JUNQ_ERR_INVALID);

    JUNQ_TEST_CHECK_EQ(junq_beacon_tick(NULL, 0u), JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_beacon_latest_seed(NULL, NULL, seed, NULL),
                       JUNQ_ERR_INVALID);
}

int main(void)
{
    test_seed_agreement();
    test_fallback();
    test_entropy();
    test_invalid();
    return junq_test_finish("test_beacon");
}
