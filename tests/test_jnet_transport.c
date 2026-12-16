#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include "junq/transport_jnet.h"

#include <string.h>

#include <jnet/crypto.h>
#include <jnet/net.h>

#include "junq/clock.h"
#include "test.h"

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
static void test_sleep_ms(unsigned ms)
{
    Sleep((DWORD)ms);
}
#else
#include <time.h>
static void test_sleep_ms(unsigned ms)
{
    struct timespec ts;

    ts.tv_sec = (time_t)(ms / 1000u);
    ts.tv_nsec = (long)(ms % 1000u) * 1000000L;
    (void)nanosleep(&ts, NULL);
}
#endif

typedef struct jnet_capture {
    unsigned count;
    junq_node_id src;
    uint32_t channel;
    size_t len;
    uint8_t data[JUNQ_MAX_DATAGRAM];
    junq_transport *self;
    int reenter_poll;
    int reentry_done;
    junq_status reentry_status;
    int forward;
    junq_transport *forward_to;
    junq_node_id forward_id;
    junq_status forward_status;
} jnet_capture;

static void jnet_capture_recv(void *ctx, const junq_node_id *src,
                              uint32_t channel, const uint8_t *data, size_t len)
{
    jnet_capture *capture = (jnet_capture *)ctx;

    capture->count++;
    capture->src = *src;
    capture->channel = channel;
    capture->len = len;
    if (len != 0u && len <= sizeof(capture->data)) {
        memcpy(capture->data, data, len);
    }

    if (capture->reenter_poll && !capture->reentry_done) {
        capture->reentry_done = 1;
        capture->reentry_status = junq_transport_poll(capture->self, 0u, 1u);
    }
    if (capture->forward) {
        static const char reply[] = "jnet reply";

        capture->forward_status = junq_transport_send(
            capture->forward_to, &capture->forward_id, JUNQ_CHANNEL_CELL,
            (const uint8_t *)reply, sizeof(reply) - 1u);
    }
}

static junq_node_id make_id(uint8_t tag)
{
    junq_node_id id = {{0u}};

    id.bytes[0] = 0xA0u;
    id.bytes[31] = tag;
    return id;
}

static int map_contains(junq_transport *transport, const junq_node_id *id,
                        junq_role_flags *out_flags)
{
    junq_map_entry entries[8];
    size_t count;
    size_t i;

    count = junq_transport_map_snapshot(transport, entries, 8u);
    for (i = 0u; i < count; i++) {
        if (junq_node_id_equal(&entries[i].node_id, id)) {
            if (out_flags != NULL) {
                *out_flags = entries[i].flags;
            }
            return 1;
        }
    }
    return 0;
}

static void pump_all(junq_transport *a, junq_transport *b, junq_transport *c,
                     unsigned rounds)
{
    junq_clock clock;
    unsigned i;

    (void)junq_clock_system(&clock);
    for (i = 0u; i < rounds; i++) {
        uint64_t now = 0u;

        (void)junq_clock_now_ms(&clock, &now);
        (void)junq_transport_poll(a, now, 16u);
        (void)junq_transport_poll(b, now, 16u);
        (void)junq_transport_poll(c, now, 16u);
        test_sleep_ms(2u);
    }
}

static int wait_for_maps(junq_transport *a, junq_transport *b,
                         junq_transport *c, size_t want, unsigned timeout_ms)
{
    unsigned elapsed = 0u;

    while (elapsed < timeout_ms) {
        junq_map_entry entries[8];

        pump_all(a, b, c, 5u);
        elapsed += 10u;
        if (junq_transport_map_snapshot(a, entries, 8u) >= want &&
            junq_transport_map_snapshot(c, entries, 8u) >= want) {
            return 1;
        }
    }
    return 0;
}

static int wait_for_count(junq_transport *a, junq_transport *b,
                          junq_transport *c, const jnet_capture *capture,
                          unsigned want, unsigned timeout_ms)
{
    unsigned elapsed = 0u;

    while (elapsed < timeout_ms) {
        if (capture->count >= want) {
            return 1;
        }
        pump_all(a, b, c, 5u);
        elapsed += 10u;
    }
    return capture->count >= want;
}

static int send_with_retry(junq_transport *from, junq_transport *a,
                           junq_transport *b, junq_transport *c,
                           const junq_node_id *dst, const uint8_t *data,
                           size_t len, unsigned timeout_ms)
{
    unsigned elapsed = 0u;

    while (elapsed < timeout_ms) {
        junq_status status = junq_transport_send(from, dst, JUNQ_CHANNEL_CELL,
                                                 data, len);

        if (status == JUNQ_OK) {
            return 1;
        }
        if (status != JUNQ_ERR_NO_ROUTE && status != JUNQ_ERR_AGAIN) {
            return 0;
        }
        pump_all(a, b, c, 5u);
        elapsed += 10u;
    }
    return 0;
}

int main(void)
{
    jnet_identity_config identity_config = jnet_identity_config_default();
    jnet_identity id_a;
    jnet_identity id_b;
    jnet_identity id_c;
    junq_jnet_options options;
    junq_transport *a = NULL;
    junq_transport *b = NULL;
    junq_transport *c = NULL;
    junq_node_id a_id;
    junq_node_id b_id;
    junq_node_id c_id;
    junq_node_id ghost = make_id(0xEEu);
    jnet_capture cap_a;
    jnet_capture cap_c;
    uint16_t port_b = 0u;
    static const char message[] = "jnet A to C over B";
    static const char reply[] = "jnet reply";
    uint8_t big[JUNQ_MAX_DATAGRAM + 1u];
    junq_role_flags flags = JUNQ_ROLE_NONE;

    memset(&cap_a, 0, sizeof(cap_a));
    memset(&cap_c, 0, sizeof(cap_c));
    memset(big, 0x5a, sizeof(big));

    JUNQ_TEST_CHECK_EQ(jnet_net_init(), JNET_OK);
    JUNQ_TEST_CHECK_EQ(jnet_crypto_init(), JNET_OK);
    JUNQ_TEST_CHECK_EQ(jnet_identity_generate(&id_a, &identity_config),
                       JNET_OK);
    JUNQ_TEST_CHECK_EQ(jnet_identity_generate(&id_b, &identity_config),
                       JNET_OK);
    JUNQ_TEST_CHECK_EQ(jnet_identity_generate(&id_c, &identity_config),
                       JNET_OK);

    junq_jnet_options_init(&options);
    options.identity = &id_b;
    options.listen = 1;
    options.listen_port = 0u;
    options.roles = JUNQ_ROLE_RELAY;
    b = junq_transport_jnet_new(&options);
    JUNQ_TEST_CHECK(b != NULL);
    if (b == NULL) {
        goto cleanup;
    }
    port_b = junq_transport_jnet_bound_port(b);
    JUNQ_TEST_CHECK(port_b != 0u);
    JUNQ_TEST_CHECK(junq_node_id_is_zero(junq_transport_local_id(b)) == 0);

    {
        junq_jnet_peer peer;

        peer.host = "127.0.0.1";
        peer.port = port_b;

        junq_jnet_options_init(&options);
        options.identity = &id_a;
        options.peers = &peer;
        options.peer_count = 1u;
        options.roles = JUNQ_ROLE_CLIENT;
        a = junq_transport_jnet_new(&options);
        JUNQ_TEST_CHECK(a != NULL);

        junq_jnet_options_init(&options);
        options.identity = &id_c;
        options.peers = &peer;
        options.peer_count = 1u;
        options.roles = JUNQ_ROLE_RELAY;
        c = junq_transport_jnet_new(&options);
        JUNQ_TEST_CHECK(c != NULL);
    }

    if (a == NULL || c == NULL) {
        goto cleanup;
    }

    a_id = *junq_transport_local_id(a);
    b_id = *junq_transport_local_id(b);
    c_id = *junq_transport_local_id(c);

    cap_a.self = a;
    cap_c.self = c;
    cap_c.reenter_poll = 1;
    cap_c.forward = 1;
    cap_c.forward_to = c;
    cap_c.forward_id = a_id;

    JUNQ_TEST_CHECK_EQ(junq_transport_set_recv(a, jnet_capture_recv, &cap_a),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_transport_set_recv(c, jnet_capture_recv, &cap_c),
                       JUNQ_OK);

    JUNQ_TEST_CHECK(wait_for_maps(a, b, c, 3u, 10000u));
    JUNQ_TEST_CHECK(map_contains(a, &a_id, &flags));
    JUNQ_TEST_CHECK((flags & JUNQ_ROLE_CLIENT) != 0u);
    JUNQ_TEST_CHECK(map_contains(a, &b_id, NULL));
    JUNQ_TEST_CHECK(map_contains(a, &c_id, NULL));

    JUNQ_TEST_CHECK(send_with_retry(a, a, b, c, &c_id,
                                    (const uint8_t *)message,
                                    sizeof(message) - 1u, 10000u));
    JUNQ_TEST_CHECK(wait_for_count(a, b, c, &cap_c, 1u, 15000u));
    JUNQ_TEST_CHECK_EQ(cap_c.count, 1u);
    JUNQ_TEST_CHECK(junq_node_id_equal(&cap_c.src, &a_id));
    JUNQ_TEST_CHECK_EQ(cap_c.channel, JUNQ_CHANNEL_CELL);
    JUNQ_TEST_CHECK_EQ(cap_c.len, sizeof(message) - 1u);
    JUNQ_TEST_CHECK(memcmp(cap_c.data, message, sizeof(message) - 1u) == 0);
    JUNQ_TEST_CHECK_EQ(cap_c.reentry_done, 1);
    JUNQ_TEST_CHECK_EQ(cap_c.reentry_status, JUNQ_ERR_BUSY);
    JUNQ_TEST_CHECK_EQ(cap_c.forward_status, JUNQ_OK);

    JUNQ_TEST_CHECK(wait_for_count(a, b, c, &cap_a, 1u, 15000u));
    JUNQ_TEST_CHECK_EQ(cap_a.count, 1u);
    JUNQ_TEST_CHECK(junq_node_id_equal(&cap_a.src, &c_id));
    JUNQ_TEST_CHECK_EQ(cap_a.len, sizeof(reply) - 1u);
    JUNQ_TEST_CHECK(memcmp(cap_a.data, reply, sizeof(reply) - 1u) == 0);

    JUNQ_TEST_CHECK_EQ(junq_transport_send(a, &ghost, JUNQ_CHANNEL_CELL,
                                           (const uint8_t *)"x", 1u),
                       JUNQ_ERR_NO_ROUTE);
    JUNQ_TEST_CHECK_EQ(junq_transport_send(a, &c_id, JUNQ_CHANNEL_CELL, big,
                                           sizeof(big)),
                       JUNQ_ERR_LIMIT);
    JUNQ_TEST_CHECK_EQ(junq_transport_send(a, &c_id, 0u,
                                           (const uint8_t *)"x", 1u),
                       JUNQ_ERR_INVALID);

cleanup:
    junq_transport_destroy(c);
    junq_transport_destroy(b);
    junq_transport_destroy(a);
    JUNQ_TEST_CHECK(junq_transport_jnet_bound_port(NULL) == 0u);
    JUNQ_TEST_CHECK(junq_transport_jnet_new(NULL) == NULL);
    JUNQ_TEST_CHECK_EQ(junq_transport_poll(NULL, 0u, 1u), JUNQ_ERR_INVALID);
    jnet_identity_clear(&id_c);
    jnet_identity_clear(&id_b);
    jnet_identity_clear(&id_a);
    return junq_test_finish("test_jnet_transport");
}
