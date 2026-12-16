#include "junq/beacon.h"

#include <string.h>

#include "junq/identity.h"
#include "test.h"

#define TEST_NODES 3u

typedef struct beacon_net {
    junq_beacon *nodes[TEST_NODES];
    junq_node_id ids[TEST_NODES];
    junq_identity identities[TEST_NODES];
    uint8_t epoch1_reveal[TEST_NODES][JUNQ_BEACON_SEED_SIZE];
    uint8_t epoch1_commit_msg[TEST_NODES][JUNQ_BEACON_MSG_SIZE];
    int have_reveal[TEST_NODES];
    int have_commit_msg[TEST_NODES];
    size_t count;
    size_t self;
} beacon_net;

static uint64_t beacon_test_rd64(const uint8_t *in)
{
    return ((uint64_t)in[0] << 56) | ((uint64_t)in[1] << 48) |
           ((uint64_t)in[2] << 40) | ((uint64_t)in[3] << 32) |
           ((uint64_t)in[4] << 24) | ((uint64_t)in[5] << 16) |
           ((uint64_t)in[6] << 8) | (uint64_t)in[7];
}

static void beacon_broadcast(void *ctx, const uint8_t *data, size_t len)
{
    beacon_net *net = (beacon_net *)ctx;
    size_t i;

    if (len == JUNQ_BEACON_MSG_SIZE) {
        uint64_t epoch = beacon_test_rd64(data + 6u);
        uint8_t type = data[5u];

        if (epoch == 1u && type == 2u) {
            memcpy(net->epoch1_reveal[net->self], data + 14u,
                   JUNQ_BEACON_SEED_SIZE);
            net->have_reveal[net->self] = 1;
        } else if (epoch == 1u && type == 1u) {
            memcpy(net->epoch1_commit_msg[net->self], data, len);
            net->have_commit_msg[net->self] = 1;
        }
    }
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
        JUNQ_TEST_CHECK_EQ(junq_identity_generate(&net->identities[i]),
                           JUNQ_OK);
        JUNQ_TEST_CHECK_EQ(junq_beacon_config_default(&net->ids[i], &config),
                           JUNQ_OK);
        config.identity = &net->identities[i];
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
        junq_identity_clear(&net->identities[i]);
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
    junq_beacon_reveal reveals[TEST_NODES];
    uint8_t zero_seed[JUNQ_BEACON_SEED_SIZE];
    uint8_t derived[JUNQ_BEACON_SEED_SIZE];
    uint8_t seeds[TEST_NODES][JUNQ_BEACON_SEED_SIZE];
    int fallback[TEST_NODES];
    uint64_t latest_epoch = 0u;
    uint8_t latest[JUNQ_BEACON_SEED_SIZE];
    uint8_t tampered[JUNQ_BEACON_MSG_SIZE];
    size_t i;

    memset(zero_seed, 0, sizeof(zero_seed));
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
        JUNQ_TEST_CHECK(net.have_reveal[i]);
        JUNQ_TEST_CHECK(net.have_commit_msg[i]);
        memset(&reveals[i], 0, sizeof(reveals[i]));
        reveals[i].node_id = net.ids[i];
        memcpy(reveals[i].reveal, net.epoch1_reveal[i],
               JUNQ_BEACON_SEED_SIZE);
        JUNQ_TEST_CHECK_EQ(junq_beacon_commit_hash(
                               zero_seed, 1u, &net.ids[i],
                               reveals[i].reveal, reveals[i].commit),
                           JUNQ_OK);
    }
    JUNQ_TEST_CHECK(junq_ct_equal(seeds[0], seeds[1], JUNQ_BEACON_SEED_SIZE));
    JUNQ_TEST_CHECK(junq_ct_equal(seeds[0], seeds[2], JUNQ_BEACON_SEED_SIZE));
    JUNQ_TEST_CHECK_EQ(junq_beacon_derive_seed(1u, zero_seed, reveals,
                                               TEST_NODES, 2u, derived),
                       JUNQ_OK);
    JUNQ_TEST_CHECK(junq_ct_equal(derived, seeds[0], JUNQ_BEACON_SEED_SIZE));
    JUNQ_TEST_CHECK_EQ(junq_beacon_derive_seed(1u, zero_seed, reveals, 1u,
                                               2u, derived),
                       JUNQ_ERR_AGAIN);
    reveals[1].reveal[0] ^= 0x01u;
    JUNQ_TEST_CHECK_EQ(junq_beacon_derive_seed(1u, zero_seed, reveals,
                                               TEST_NODES, 2u, derived),
                       JUNQ_ERR_CRYPTO);
    reveals[1].reveal[0] ^= 0x01u;

    /* Tampered signed commit/reveal messages are rejected. */
    memcpy(tampered, net.epoch1_commit_msg[1], sizeof(tampered));
    tampered[14] ^= 0x01u;
    JUNQ_TEST_CHECK_EQ(junq_beacon_on_message(net.nodes[0], &net.ids[1],
                                              tampered, sizeof(tampered)),
                       JUNQ_ERR_CRYPTO);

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

static void test_no_fallback(void)
{
    beacon_net net;
    uint8_t seed[JUNQ_BEACON_SEED_SIZE];
    uint8_t latest[JUNQ_BEACON_SEED_SIZE];
    uint64_t epoch = 0u;
    int fallback = -1;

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

    JUNQ_TEST_CHECK_EQ(junq_beacon_seed_for_epoch(net.nodes[0], 1u, seed,
                                                  &fallback),
                       JUNQ_ERR_NOT_FOUND);
    JUNQ_TEST_CHECK_EQ(junq_beacon_latest_seed(net.nodes[1], &epoch, latest,
                                               &fallback),
                       JUNQ_ERR_NOT_FOUND);
    JUNQ_TEST_CHECK_EQ(fallback, -1);
    JUNQ_TEST_CHECK_EQ(junq_beacon_current_epoch(net.nodes[0]), 2u);

    net_free(&net);
}

static void test_entropy(void)
{
    junq_node_id id = make_id(8u);
    junq_identity identity;
    junq_beacon_config config;
    junq_beacon *beacon;
    uint8_t digest0[JUNQ_HASH_SIZE];
    uint8_t digest1[JUNQ_HASH_SIZE];
    uint8_t digest2[JUNQ_HASH_SIZE];
    static const uint8_t cover[] = "cover cell bytes";

    JUNQ_TEST_CHECK_EQ(junq_identity_generate(&identity), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_beacon_config_default(&id, &config), JUNQ_OK);
    config.identity = &identity;
    beacon = junq_beacon_new(&config, NULL, NULL);
    JUNQ_TEST_CHECK(beacon != NULL);
    if (beacon == NULL) {
        junq_identity_clear(&identity);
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
    junq_identity_clear(&identity);
}

static void test_invalid(void)
{
    junq_node_id id = make_id(9u);
    junq_node_id zero = {{0u}};
    junq_identity identity;
    junq_beacon_config config;
    uint8_t bad[JUNQ_BEACON_MSG_SIZE];
    uint8_t seed[JUNQ_BEACON_SEED_SIZE];

    memset(bad, 0, sizeof(bad));
    JUNQ_TEST_CHECK_EQ(junq_beacon_config_default(&zero, &config),
                       JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_beacon_config_default(NULL, &config),
                       JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_beacon_new(NULL, NULL, NULL) == NULL, 1);

    JUNQ_TEST_CHECK_EQ(junq_identity_generate(&identity), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_beacon_config_default(&id, &config), JUNQ_OK);
    JUNQ_TEST_CHECK(junq_beacon_new(&config, NULL, NULL) == NULL);
    config.identity = &identity;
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
    JUNQ_TEST_CHECK_EQ(junq_beacon_commit_hash(NULL, 0u, &id, seed, seed),
                       JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_beacon_derive_seed(0u, seed, NULL, 1u, 1u,
                                               seed),
                       JUNQ_ERR_INVALID);
    junq_identity_clear(&identity);
}

int main(void)
{
    test_seed_agreement();
    test_no_fallback();
    test_entropy();
    test_invalid();
    return junq_test_finish("test_beacon");
}
