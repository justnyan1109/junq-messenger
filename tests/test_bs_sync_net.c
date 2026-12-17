#include "junq/bs_sync_net.h"

#include <string.h>

#include "junq/beacon.h"
#include "junq/crypto.h"
#include "junq/identity.h"
#include "test.h"

#define RECORD_SIZE 2048u
#define MAX_MSGS 64u
#define MAX_MSG_SIZE JUNQ_PROXY_MAX_PAYLOAD

typedef struct queue_msg {
    uint8_t data[MAX_MSG_SIZE];
    size_t len;
} queue_msg;

typedef struct link_queue {
    queue_msg msgs[MAX_MSGS];
    size_t head;
    size_t count;
    unsigned overflow;
} link_queue;

static junq_node_id make_id(uint8_t tag)
{
    junq_node_id id = {{0u}};

    id.bytes[0] = 0xC3u;
    id.bytes[31] = tag;
    return id;
}

static junq_status queue_send(void *ctx, const uint8_t *msg, size_t len,
                              uint64_t now_ms)
{
    link_queue *queue = (link_queue *)ctx;

    (void)now_ms;
    if (queue == NULL || msg == NULL || len == 0u ||
        len > MAX_MSG_SIZE || queue->count >= MAX_MSGS) {
        if (queue != NULL) {
            queue->overflow++;
        }
        return JUNQ_ERR_LIMIT;
    }
    memcpy(queue->msgs[(queue->head + queue->count) % MAX_MSGS].data, msg,
           len);
    queue->msgs[(queue->head + queue->count) % MAX_MSGS].len = len;
    queue->count++;
    return JUNQ_OK;
}

static int queue_pop(link_queue *queue, queue_msg *out)
{
    if (queue == NULL || out == NULL || queue->count == 0u) {
        return 0;
    }
    *out = queue->msgs[queue->head];
    queue->head = (queue->head + 1u) % MAX_MSGS;
    queue->count--;
    return 1;
}

static junq_status pump_link(link_queue *to_responder,
                             junq_bs_sync_responder *responder,
                             link_queue *to_client,
                             junq_bs_sync_client *client, uint64_t now_ms)
{
    unsigned rounds;
    junq_status status = JUNQ_OK;

    for (rounds = 0u; rounds < 1000u; rounds++) {
        queue_msg msg;
        int moved = 0;

        while (queue_pop(to_responder, &msg)) {
            junq_status s = junq_bs_sync_responder_on_message(
                responder, msg.data, msg.len, now_ms);

            if (s != JUNQ_OK) {
                return s;
            }
            moved = 1;
        }
        while (queue_pop(to_client, &msg)) {
            junq_status s = junq_bs_sync_client_on_message(
                client, msg.data, msg.len, now_ms);

            if (s != JUNQ_OK) {
                return s;
            }
            moved = 1;
        }
        if (!moved) {
            break;
        }
    }
    return status;
}

static void make_params(junq_storage_params *params, uint32_t rows)
{
    junq_storage_params_default(params);
    params->version = 1u;
    params->column_count = 4u;
    params->rows_per_column = rows;
    params->record_size = RECORD_SIZE;
    params->epoch_ms = 15000u;
    params->pow_params_id = JUNQ_POW_PARAMS_TEST;
    params->min_pow_difficulty = 1u;
    params->max_pow_difficulty = 8u;
    params->max_age_ms = 7200000u;
    params->future_skew_ms = 2000u;
    params->value_decay_ms = 10000u;
    params->value_scale = 1024u;
}

static junq_status seal_one(const junq_storage_params *params,
                            const uint8_t seed[JUNQ_HASH_SIZE],
                            uint8_t diff, uint8_t tag,
                            const junq_identity *recipient,
                            uint8_t record[RECORD_SIZE])
{
    size_t len = 0u;

    return junq_storage_record_seal(params, seed, 1000u, diff, 0u,
                                    recipient->kem_pk, &tag, 1u, record,
                                    RECORD_SIZE, &len);
}

static int column_diffs(const junq_storage *storage, uint8_t *out,
                        size_t max)
{
    size_t count = junq_storage_column_count(storage, 0u, 0u);
    size_t i;

    if (count > max) {
        count = max;
    }
    for (i = 0u; i < count; i++) {
        uint8_t record[RECORD_SIZE];
        size_t len = 0u;
        junq_storage_record_info info;

        if (junq_storage_record_get(storage, 0u, 0u, i, record,
                                    sizeof(record), &len) != JUNQ_OK ||
            junq_storage_record_inspect(record, len, &info) != JUNQ_OK) {
            return -1;
        }
        out[i] = info.pow_difficulty_bits;
    }
    return (int)count;
}

int main(void)
{
    junq_node_id id = make_id(1u);
    junq_identity recipient;
    junq_beacon_config bc;
    junq_beacon *beacon = NULL;
    junq_storage_params params_a;
    junq_storage_params params_b;
    junq_storage *local = NULL;
    junq_storage *remote = NULL;
    junq_storage *third = NULL;
    junq_bs_sync_client *client = NULL;
    junq_bs_sync_responder *responder = NULL;
    junq_bs_sync_client_config cc;
    junq_bs_sync_responder_config rc;
    link_queue to_responder;
    link_queue to_client;
    uint8_t seed[JUNQ_HASH_SIZE];
    uint8_t record[RECORD_SIZE];
    uint8_t diffs[8];
    int fallback = -1;
    int count;
    size_t i;
    static const uint64_t now = 15000u;

    memset(&recipient, 0, sizeof(recipient));
    memset(&to_responder, 0, sizeof(to_responder));
    memset(&to_client, 0, sizeof(to_client));
    memset(&cc, 0, sizeof(cc));
    memset(&rc, 0, sizeof(rc));
    JUNQ_TEST_CHECK_EQ(junq_crypto_init(), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_identity_generate(&recipient), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_beacon_config_default(&id, &bc), JUNQ_OK);
    bc.identity = &recipient;
    bc.epoch_ms = 15000u;
    bc.threshold = 1u;
    bc.max_participants = 1u;
    beacon = junq_beacon_new(&bc, NULL, NULL);
    JUNQ_TEST_CHECK(beacon != NULL);
    if (beacon == NULL) {
        goto cleanup;
    }
    JUNQ_TEST_CHECK_EQ(junq_beacon_tick(beacon, 0u), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_beacon_tick(beacon, 7500u), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_beacon_tick(beacon, 15000u), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_beacon_seed_for_epoch(beacon, 0u, seed,
                                                  &fallback),
                       JUNQ_OK);

    make_params(&params_a, 2u);
    make_params(&params_b, 4u);
    local = junq_storage_new(&params_a);
    remote = junq_storage_new(&params_b);
    third = junq_storage_new(&params_a);
    JUNQ_TEST_CHECK(local != NULL && remote != NULL && third != NULL);
    if (local == NULL || remote == NULL || third == NULL) {
        goto cleanup;
    }
    for (i = 1u; i <= 4u; i++) {
        JUNQ_TEST_CHECK_EQ(seal_one(&params_b, seed, (uint8_t)i,
                                    (uint8_t)i, &recipient, record),
                           JUNQ_OK);
        JUNQ_TEST_CHECK_EQ(junq_storage_put(remote, 0u, record,
                                            RECORD_SIZE, seed, now),
                           JUNQ_OK);
    }
    for (i = 5u; i <= 6u; i++) {
        JUNQ_TEST_CHECK_EQ(seal_one(&params_a, seed, (uint8_t)i,
                                    (uint8_t)i, &recipient, record),
                           JUNQ_OK);
        JUNQ_TEST_CHECK_EQ(junq_storage_put(local, 0u, record, RECORD_SIZE,
                                            seed, now),
                           JUNQ_OK);
    }

    /* Invalid configs. */
    JUNQ_TEST_CHECK(junq_bs_sync_responder_new(NULL) == NULL);
    JUNQ_TEST_CHECK(junq_bs_sync_client_new(NULL) == NULL);
    rc.storage = remote;
    rc.send = queue_send;
    rc.ctx = &to_client;
    rc.lease_hashes = JUNQ_BS_SYNC_MAX_LEASE_HASHES + 1u;
    JUNQ_TEST_CHECK(junq_bs_sync_responder_new(&rc) == NULL);
    rc.lease_hashes = 0u;
    responder = junq_bs_sync_responder_new(&rc);
    JUNQ_TEST_CHECK(responder != NULL);
    if (responder == NULL) {
        goto cleanup;
    }
    cc.storage = local;
    cc.beacon = beacon;
    cc.send = queue_send;
    cc.ctx = &to_responder;
    cc.lease_hashes = JUNQ_BS_SYNC_MAX_LEASE_HASHES + 1u;
    JUNQ_TEST_CHECK(junq_bs_sync_client_new(&cc) == NULL);
    cc.lease_hashes = 0u;
    client = junq_bs_sync_client_new(&cc);
    JUNQ_TEST_CHECK(client != NULL);
    if (client == NULL) {
        goto cleanup;
    }

    /* Wire codec errors. */
    {
        junq_bs_sync_msg msg;
        uint8_t buf[JUNQ_PROXY_MAX_PAYLOAD];
        size_t len = 0u;
        const uint8_t *p = NULL;
        size_t plen = 0u;
        uint8_t bad[4] = {0};

        memset(&msg, 0, sizeof(msg));
        msg.op = JUNQ_BS_SYNC_OP_DIGEST_REQ;
        JUNQ_TEST_CHECK_EQ(junq_bs_sync_msg_encode(&msg, NULL, 0u, buf,
                                                   sizeof(buf), &len),
                           JUNQ_OK);
        JUNQ_TEST_CHECK_EQ(junq_bs_sync_msg_decode(buf, len, &msg, &p,
                                                   &plen),
                           JUNQ_OK);
        JUNQ_TEST_CHECK_EQ(junq_bs_sync_msg_decode(bad, sizeof(bad), &msg,
                                                   &p, &plen),
                           JUNQ_ERR_INVALID);
        JUNQ_TEST_CHECK_EQ(junq_bs_sync_msg_encode(NULL, NULL, 0u, buf,
                                                   sizeof(buf), &len),
                           JUNQ_ERR_INVALID);
    }

    /* Pull remote(low 1..4) into local(high 5,6): all rejected. */
    JUNQ_TEST_CHECK_EQ(junq_bs_sync_client_start_column(client, 0u, 0u,
                                                        now),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(pump_link(&to_responder, responder, &to_client,
                                 client, now),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_bs_sync_client_state_get(client),
                       JUNQ_BS_SYNC_CLIENT_DONE);
    JUNQ_TEST_CHECK_EQ(junq_bs_sync_client_last_error(client), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_bs_sync_client_stats_get(client)->remote_records,
                       4u);
    JUNQ_TEST_CHECK_EQ(junq_bs_sync_client_stats_get(client)->missing, 4u);
    JUNQ_TEST_CHECK_EQ(junq_bs_sync_client_stats_get(client)->inserted, 0u);
    JUNQ_TEST_CHECK_EQ(junq_bs_sync_client_stats_get(client)->rejected, 4u);
    JUNQ_TEST_CHECK_EQ(to_responder.overflow, 0u);
    JUNQ_TEST_CHECK_EQ(to_client.overflow, 0u);
    count = column_diffs(local, diffs, sizeof(diffs));
    JUNQ_TEST_CHECK_EQ(count, 2);
    {
        int have5 = 0;
        int have6 = 0;

        for (i = 0u; i < (size_t)count; i++) {
            if (diffs[i] == 5u) {
                have5 = 1;
            }
            if (diffs[i] == 6u) {
                have6 = 1;
            }
        }
        JUNQ_TEST_CHECK(have5 && have6);
    }

    /* Reverse direction: remote pulls local(5,6) -> evicts 1,2. */
    {
        junq_bs_sync_responder *r2;
        junq_bs_sync_client *c2;
        junq_bs_sync_responder_config rc2;
        junq_bs_sync_client_config cc2;
        link_queue r2c;
        link_queue c2r;

        memset(&r2c, 0, sizeof(r2c));
        memset(&c2r, 0, sizeof(c2r));
        memset(&rc2, 0, sizeof(rc2));
        memset(&cc2, 0, sizeof(cc2));
        rc2.storage = local;
        rc2.send = queue_send;
        rc2.ctx = &r2c;
        r2 = junq_bs_sync_responder_new(&rc2);
        cc2.storage = remote;
        cc2.beacon = beacon;
        cc2.send = queue_send;
        cc2.ctx = &c2r;
        c2 = junq_bs_sync_client_new(&cc2);
        JUNQ_TEST_CHECK(r2 != NULL && c2 != NULL);
        if (r2 != NULL && c2 != NULL) {
            JUNQ_TEST_CHECK_EQ(junq_bs_sync_client_start_column(c2, 0u, 0u,
                                                                now),
                               JUNQ_OK);
            JUNQ_TEST_CHECK_EQ(pump_link(&c2r, r2, &r2c, c2, now),
                               JUNQ_OK);
            JUNQ_TEST_CHECK_EQ(junq_bs_sync_client_state_get(c2),
                               JUNQ_BS_SYNC_CLIENT_DONE);
            JUNQ_TEST_CHECK_EQ(
                junq_bs_sync_client_stats_get(c2)->inserted, 2u);
            JUNQ_TEST_CHECK_EQ(junq_storage_column_count(remote, 0u, 0u),
                               4u);
            count = column_diffs(remote, diffs, sizeof(diffs));
            JUNQ_TEST_CHECK_EQ(count, 4);
            {
                int mask = 0;

                for (i = 0u; i < (size_t)count; i++) {
                    if (diffs[i] >= 3u && diffs[i] <= 6u) {
                        mask |= 1 << diffs[i];
                    }
                }
                JUNQ_TEST_CHECK_EQ(
                    mask, (1 << 3) | (1 << 4) | (1 << 5) | (1 << 6));
            }
        }
        junq_bs_sync_client_free(c2);
        junq_bs_sync_responder_free(r2);
    }

    /* Lease limit: lease_hashes=1 pulls at most one missing record per call. */
    {
        junq_bs_sync_responder *r3;
        junq_bs_sync_client *c3;
        junq_bs_sync_responder_config rc3;
        junq_bs_sync_client_config cc3;
        link_queue r3c;
        link_queue c3r;

        memset(&r3c, 0, sizeof(r3c));
        memset(&c3r, 0, sizeof(c3r));
        memset(&rc3, 0, sizeof(rc3));
        memset(&cc3, 0, sizeof(cc3));
        rc3.storage = remote;
        rc3.send = queue_send;
        rc3.ctx = &r3c;
        rc3.lease_hashes = 1u;
        r3 = junq_bs_sync_responder_new(&rc3);
        cc3.storage = third;
        cc3.beacon = beacon;
        cc3.send = queue_send;
        cc3.ctx = &c3r;
        cc3.lease_hashes = 1u;
        c3 = junq_bs_sync_client_new(&cc3);
        JUNQ_TEST_CHECK(r3 != NULL && c3 != NULL);
        if (r3 != NULL && c3 != NULL) {
            JUNQ_TEST_CHECK_EQ(junq_bs_sync_client_start_column(c3, 0u, 0u,
                                                                now),
                               JUNQ_OK);
            JUNQ_TEST_CHECK_EQ(pump_link(&c3r, r3, &r3c, c3, now),
                               JUNQ_OK);
            JUNQ_TEST_CHECK_EQ(junq_bs_sync_client_state_get(c3),
                               JUNQ_BS_SYNC_CLIENT_DONE);
            JUNQ_TEST_CHECK_EQ(
                junq_bs_sync_client_stats_get(c3)->missing, 1u);
            JUNQ_TEST_CHECK_EQ(
                junq_bs_sync_client_stats_get(c3)->inserted, 1u);
            JUNQ_TEST_CHECK_EQ(junq_storage_column_count(third, 0u, 0u),
                               1u);
        }
        junq_bs_sync_client_free(c3);
        junq_bs_sync_responder_free(r3);
    }

    /* Responder ERROR for missing generation surfaces to client state. */
    JUNQ_TEST_CHECK_EQ(junq_bs_sync_client_start_column(client, 99u, 0u,
                                                        now),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(pump_link(&to_responder, responder, &to_client,
                                 client, now),
                       JUNQ_ERR_NOT_FOUND);
    JUNQ_TEST_CHECK_EQ(junq_bs_sync_client_state_get(client),
                       JUNQ_BS_SYNC_CLIENT_FAILED);
    JUNQ_TEST_CHECK_EQ(junq_bs_sync_client_last_error(client),
                       JUNQ_ERR_NOT_FOUND);
    JUNQ_TEST_CHECK_EQ(junq_bs_sync_client_start_column(client, 0u, 99u,
                                                        now),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(pump_link(&to_responder, responder, &to_client,
                                 client, now),
                       JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_bs_sync_client_last_error(client),
                       JUNQ_ERR_INVALID);

    JUNQ_TEST_CHECK_EQ(junq_bs_sync_client_start_column(NULL, 0u, 0u, now),
                       JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_bs_sync_responder_on_message(NULL, NULL, 0u,
                                                         now),
                       JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK(junq_bs_sync_client_stats_get(NULL) == NULL);

cleanup:
    junq_bs_sync_client_free(client);
    junq_bs_sync_responder_free(responder);
    junq_storage_free(third);
    junq_storage_free(local);
    junq_storage_free(remote);
    junq_beacon_free(beacon);
    junq_identity_clear(&recipient);
    return junq_test_finish("test_bs_sync_net");
}
