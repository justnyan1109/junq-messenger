#include "junq/transport.h"

#include <string.h>

#include "test.h"

typedef struct recv_capture {
    unsigned count;
    junq_node_id last_src;
    uint32_t last_channel;
    size_t last_len;
    uint8_t last_data[JUNQ_MAX_DATAGRAM];
    junq_transport *self;
    int attempt_reentry;
    int reentry_done;
    junq_status reentry_status;
} recv_capture;

static void capture_recv(void *ctx, const junq_node_id *src, uint32_t channel,
                         const uint8_t *data, size_t len)
{
    recv_capture *capture = (recv_capture *)ctx;

    capture->count++;
    capture->last_src = *src;
    capture->last_channel = channel;
    capture->last_len = len;
    if (len != 0u && len <= sizeof(capture->last_data)) {
        memcpy(capture->last_data, data, len);
    }
    if (capture->attempt_reentry && !capture->reentry_done) {
        capture->reentry_done = 1;
        capture->reentry_status =
            junq_transport_poll(capture->self, 0u, 1u);
    }
}

static junq_node_id make_id(uint8_t tag)
{
    junq_node_id id = {{0u}};

    id.bytes[0] = 0x11u;
    id.bytes[1] = 0x22u;
    id.bytes[31] = tag;
    return id;
}

static void test_loopback_delivery(void)
{
    junq_loopback_net *net;
    junq_transport *a;
    junq_transport *b;
    junq_node_id a_id = make_id(1u);
    junq_node_id b_id = make_id(2u);
    junq_node_id unknown = make_id(99u);
    recv_capture cap_a;
    recv_capture cap_b;
    const char *message = "hello over loopback";
    junq_map_entry map[8];
    size_t map_count;

    memset(&cap_a, 0, sizeof(cap_a));
    memset(&cap_b, 0, sizeof(cap_b));

    net = junq_loopback_net_new(8u);
    JUNQ_TEST_CHECK(net != NULL);
    if (net == NULL) {
        return;
    }

    a = junq_loopback_transport_new(net, &a_id, JUNQ_ROLE_CLIENT);
    b = junq_loopback_transport_new(net, &b_id, JUNQ_ROLE_RELAY);
    JUNQ_TEST_CHECK(a != NULL);
    JUNQ_TEST_CHECK(b != NULL);
    if (a == NULL || b == NULL) {
        junq_transport_destroy(a);
        junq_transport_destroy(b);
        junq_loopback_net_free(net);
        return;
    }

    cap_b.self = b;
    JUNQ_TEST_CHECK_EQ(junq_transport_set_recv(a, capture_recv, &cap_a),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_transport_set_recv(b, capture_recv, &cap_b),
                       JUNQ_OK);
    JUNQ_TEST_CHECK(junq_node_id_equal(junq_transport_local_id(a), &a_id));
    JUNQ_TEST_CHECK(junq_node_id_equal(junq_transport_local_id(b), &b_id));

    JUNQ_TEST_CHECK_EQ(junq_transport_send(a, &b_id, JUNQ_CHANNEL_CELL,
                                           (const uint8_t *)message,
                                           strlen(message)),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(cap_b.count, 0u);
    JUNQ_TEST_CHECK_EQ(junq_transport_poll(b, 1234u, 8u), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(cap_b.count, 1u);
    JUNQ_TEST_CHECK(junq_node_id_equal(&cap_b.last_src, &a_id));
    JUNQ_TEST_CHECK_EQ(cap_b.last_channel, JUNQ_CHANNEL_CELL);
    JUNQ_TEST_CHECK_EQ(cap_b.last_len, strlen(message));
    JUNQ_TEST_CHECK(memcmp(cap_b.last_data, message, strlen(message)) == 0);
    JUNQ_TEST_CHECK_EQ(cap_a.count, 0u);

    JUNQ_TEST_CHECK_EQ(junq_transport_send(a, &unknown, JUNQ_CHANNEL_CELL,
                                           (const uint8_t *)"x", 1u),
                       JUNQ_ERR_NO_ROUTE);
    JUNQ_TEST_CHECK_EQ(junq_transport_send(a, &b_id, JUNQ_CHANNEL_CELL, NULL,
                                           1u),
                       JUNQ_ERR_INVALID);

    map_count = junq_transport_map_snapshot(a, map, 8u);
    JUNQ_TEST_CHECK_EQ(map_count, 2u);
    JUNQ_TEST_CHECK(junq_node_id_equal(&map[0].node_id, &a_id));
    JUNQ_TEST_CHECK_EQ(map[0].flags, JUNQ_ROLE_CLIENT);
    JUNQ_TEST_CHECK(junq_node_id_equal(&map[1].node_id, &b_id));
    JUNQ_TEST_CHECK_EQ(map[1].flags, JUNQ_ROLE_RELAY);
    JUNQ_TEST_CHECK_EQ(map[1].last_seen_ms, 1234u);

    JUNQ_TEST_CHECK_EQ(junq_transport_map_snapshot(a, map, 1u), 1u);
    JUNQ_TEST_CHECK_EQ(junq_transport_map_snapshot(a, NULL, 0u), 0u);

    junq_transport_destroy(b);
    b = NULL;
    JUNQ_TEST_CHECK_EQ(junq_transport_map_snapshot(a, map, 8u), 1u);
    JUNQ_TEST_CHECK(junq_node_id_equal(&map[0].node_id, &a_id));

    junq_transport_destroy(a);
    junq_loopback_net_free(net);
}

static void test_loopback_reentry(void)
{
    junq_loopback_net *net;
    junq_transport *a;
    junq_transport *b;
    junq_node_id a_id = make_id(3u);
    junq_node_id b_id = make_id(4u);
    recv_capture cap_b;

    memset(&cap_b, 0, sizeof(cap_b));
    net = junq_loopback_net_new(4u);
    JUNQ_TEST_CHECK(net != NULL);
    if (net == NULL) {
        return;
    }
    a = junq_loopback_transport_new(net, &a_id, JUNQ_ROLE_CLIENT);
    b = junq_loopback_transport_new(net, &b_id, JUNQ_ROLE_RELAY);
    JUNQ_TEST_CHECK(a != NULL);
    JUNQ_TEST_CHECK(b != NULL);
    if (a == NULL || b == NULL) {
        junq_transport_destroy(a);
        junq_transport_destroy(b);
        junq_loopback_net_free(net);
        return;
    }

    cap_b.self = b;
    cap_b.attempt_reentry = 1;
    JUNQ_TEST_CHECK_EQ(junq_transport_set_recv(b, capture_recv, &cap_b),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_transport_send(a, &b_id, JUNQ_CHANNEL_CONTROL,
                                           (const uint8_t *)"r", 1u),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_transport_poll(b, 1u, 1u), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(cap_b.reentry_done, 1);
    JUNQ_TEST_CHECK_EQ(cap_b.reentry_status, JUNQ_ERR_BUSY);

    junq_transport_destroy(b);
    junq_transport_destroy(a);
    junq_loopback_net_free(net);
}

static void test_loopback_limits(void)
{
    junq_loopback_net *net;
    junq_transport *a;
    junq_transport *b;
    junq_node_id a_id = make_id(5u);
    junq_node_id b_id = make_id(6u);
    uint8_t big[JUNQ_MAX_DATAGRAM + 1u];
    unsigned i;

    memset(big, 0x5a, sizeof(big));
    net = junq_loopback_net_new(4u);
    JUNQ_TEST_CHECK(net != NULL);
    if (net == NULL) {
        return;
    }
    a = junq_loopback_transport_new(net, &a_id, JUNQ_ROLE_CLIENT);
    b = junq_loopback_transport_new(net, &b_id, JUNQ_ROLE_RELAY);
    JUNQ_TEST_CHECK(a != NULL);
    JUNQ_TEST_CHECK(b != NULL);
    if (a == NULL || b == NULL) {
        junq_transport_destroy(a);
        junq_transport_destroy(b);
        junq_loopback_net_free(net);
        return;
    }

    JUNQ_TEST_CHECK_EQ(junq_transport_send(a, &b_id, JUNQ_CHANNEL_CELL, big,
                                           sizeof(big)),
                       JUNQ_ERR_LIMIT);
    JUNQ_TEST_CHECK_EQ(junq_transport_send(a, &b_id, JUNQ_CHANNEL_CELL,
                                           big, JUNQ_MAX_DATAGRAM),
                       JUNQ_OK);

    for (i = 1u; i < JUNQ_MAX_QUEUE; i++) {
        JUNQ_TEST_CHECK_EQ(junq_transport_send(a, &b_id, JUNQ_CHANNEL_CELL,
                                               big, 1u),
                           JUNQ_OK);
    }
    JUNQ_TEST_CHECK_EQ(junq_transport_send(a, &b_id, JUNQ_CHANNEL_CELL, big,
                                           1u),
                       JUNQ_ERR_AGAIN);

    junq_transport_destroy(b);
    junq_transport_destroy(a);
    junq_loopback_net_free(net);
}

typedef struct forward_ctx {
    junq_transport *next;
    junq_node_id next_id;
    unsigned forwarded;
    junq_status last_status;
} forward_ctx;

static void forward_recv(void *ctx, const junq_node_id *src, uint32_t channel,
                         const uint8_t *data, size_t len)
{
    forward_ctx *forward = (forward_ctx *)ctx;

    (void)src;
    forward->forwarded++;
    forward->last_status = junq_transport_send(forward->next,
                                               &forward->next_id, channel,
                                               data, len);
}

static void test_loopback_three_nodes(void)
{
    junq_loopback_net *net;
    junq_transport *a;
    junq_transport *b;
    junq_transport *c;
    junq_node_id a_id = make_id(10u);
    junq_node_id b_id = make_id(11u);
    junq_node_id c_id = make_id(12u);
    recv_capture cap_c;
    forward_ctx forward;
    junq_map_entry map[4];
    const char *message = "three node loopback";

    memset(&cap_c, 0, sizeof(cap_c));
    memset(&forward, 0, sizeof(forward));

    net = junq_loopback_net_new(4u);
    JUNQ_TEST_CHECK(net != NULL);
    if (net == NULL) {
        return;
    }
    a = junq_loopback_transport_new(net, &a_id, JUNQ_ROLE_CLIENT);
    b = junq_loopback_transport_new(net, &b_id, JUNQ_ROLE_RELAY);
    c = junq_loopback_transport_new(net, &c_id, JUNQ_ROLE_RELAY);
    JUNQ_TEST_CHECK(a != NULL);
    JUNQ_TEST_CHECK(b != NULL);
    JUNQ_TEST_CHECK(c != NULL);
    if (a == NULL || b == NULL || c == NULL) {
        junq_transport_destroy(c);
        junq_transport_destroy(b);
        junq_transport_destroy(a);
        junq_loopback_net_free(net);
        return;
    }

    forward.next = c;
    forward.next_id = c_id;
    JUNQ_TEST_CHECK_EQ(junq_transport_set_recv(b, forward_recv, &forward),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_transport_set_recv(c, capture_recv, &cap_c),
                       JUNQ_OK);

    JUNQ_TEST_CHECK_EQ(junq_transport_send(a, &b_id, JUNQ_CHANNEL_CELL,
                                           (const uint8_t *)message,
                                           strlen(message)),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_transport_poll(b, 10u, 4u), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(forward.forwarded, 1u);
    JUNQ_TEST_CHECK_EQ(forward.last_status, JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(cap_c.count, 0u);

    JUNQ_TEST_CHECK_EQ(junq_transport_poll(c, 11u, 4u), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(cap_c.count, 1u);
    JUNQ_TEST_CHECK_EQ(cap_c.last_len, strlen(message));
    JUNQ_TEST_CHECK(memcmp(cap_c.last_data, message, strlen(message)) == 0);

    JUNQ_TEST_CHECK_EQ(junq_transport_map_snapshot(a, map, 4u), 3u);

    junq_transport_destroy(c);
    junq_transport_destroy(b);
    junq_transport_destroy(a);
    junq_loopback_net_free(net);
}

static void test_loopback_creation_errors(void)
{
    junq_loopback_net *net;
    junq_node_id id = make_id(7u);
    junq_node_id duplicate = make_id(7u);
    junq_node_id zero = {{0u}};
    junq_transport *first;

    JUNQ_TEST_CHECK(junq_loopback_net_new(0u) == NULL);
    JUNQ_TEST_CHECK(junq_loopback_net_new(JUNQ_MAX_PEERS + 1u) == NULL);

    net = junq_loopback_net_new(2u);
    JUNQ_TEST_CHECK(net != NULL);
    if (net == NULL) {
        return;
    }
    JUNQ_TEST_CHECK(junq_loopback_transport_new(net, &id,
                                                JUNQ_ROLE_CLIENT |
                                                    JUNQ_ROLE_RELAY) == NULL);
    JUNQ_TEST_CHECK(junq_loopback_transport_new(net, &zero,
                                                JUNQ_ROLE_CLIENT) == NULL);
    JUNQ_TEST_CHECK(junq_loopback_transport_new(net, &id, JUNQ_ROLE_NONE) ==
                    NULL);

    first = junq_loopback_transport_new(net, &id, JUNQ_ROLE_CLIENT);
    JUNQ_TEST_CHECK(first != NULL);
    JUNQ_TEST_CHECK(junq_loopback_transport_new(net, &duplicate,
                                                JUNQ_ROLE_CLIENT) == NULL);

    JUNQ_TEST_CHECK_EQ(junq_transport_poll(NULL, 0u, 1u), JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_transport_send(NULL, &id, 0u, NULL, 0u),
                       JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_transport_set_recv(NULL, capture_recv, NULL),
                       JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK(junq_transport_local_id(NULL) == NULL);
    JUNQ_TEST_CHECK_EQ(junq_transport_map_snapshot(NULL, NULL, 0u), 0u);
    junq_transport_destroy(NULL);

    junq_transport_destroy(first);
    junq_loopback_net_free(net);
}

int main(void)
{
    test_loopback_delivery();
    test_loopback_reentry();
    test_loopback_three_nodes();
    test_loopback_limits();
    test_loopback_creation_errors();
    return junq_test_finish("test_loopback");
}
