#include "junq/bs_params_net.h"

#include <string.h>

#include "test.h"

typedef struct param_queue {
    uint8_t msgs[8][JUNQ_BS_PARAMS_WIRE_SIZE];
    size_t lens[8];
    unsigned head;
    unsigned count;
} param_queue;

static junq_status queue_send(void *ctx, const uint8_t *msg, size_t len,
                              uint64_t now_ms)
{
    param_queue *q = (param_queue *)ctx;

    (void)now_ms;
    if (q == NULL || msg == NULL || len != JUNQ_BS_PARAMS_WIRE_SIZE ||
        q->count >= 8u) {
        return JUNQ_ERR_LIMIT;
    }
    memcpy(q->msgs[(q->head + q->count) % 8u], msg, len);
    q->lens[(q->head + q->count) % 8u] = len;
    q->count++;
    return JUNQ_OK;
}

static void make_params(junq_storage_params *p, uint32_t version,
                        uint32_t columns)
{
    junq_storage_params_default(p);
    p->version = version;
    p->column_count = columns;
    p->rows_per_column = 4u;
    p->record_size = 2048u;
    p->epoch_ms = 15000u;
    p->pow_params_id = JUNQ_POW_PARAMS_TEST;
    p->min_pow_difficulty = 1u;
    p->max_pow_difficulty = 8u;
    p->max_age_ms = 600000u;
    p->future_skew_ms = 2000u;
    p->value_decay_ms = 10000u;
    p->value_scale = 1024u;
}

int main(void)
{
    junq_storage_params p1;
    junq_storage_params p2;
    junq_storage_params p3;
    junq_storage_params bad;
    junq_storage_params decoded;
    junq_storage *sa = NULL;
    junq_storage *sb = NULL;
    junq_bs_params_replica ra;
    junq_bs_params_replica rb;
    junq_bs_params_replica_config ca;
    junq_bs_params_replica_config cb;
    param_queue queue;
    uint8_t wire[JUNQ_BS_PARAMS_WIRE_SIZE];
    const junq_bs_params_stats *stats;
    unsigned i;

    memset(&ra, 0, sizeof(ra));
    memset(&rb, 0, sizeof(rb));
    memset(&ca, 0, sizeof(ca));
    memset(&cb, 0, sizeof(cb));
    memset(&queue, 0, sizeof(queue));
    make_params(&p1, 1u, 4u);
    make_params(&p2, 2u, 8u);
    make_params(&p3, 3u, 16u);
    JUNQ_TEST_CHECK_EQ(junq_storage_params_validate(&p1), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_bs_params_encode(NULL, wire),
                       JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_bs_params_encode(&p2, wire), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_bs_params_decode(wire, &decoded), JUNQ_OK);
    JUNQ_TEST_CHECK(junq_bs_params_equal(&p2, &decoded));
    JUNQ_TEST_CHECK(!junq_bs_params_equal(&p1, &decoded));
    JUNQ_TEST_CHECK(!junq_bs_params_equal(NULL, &decoded));
    wire[0] = 'X';
    JUNQ_TEST_CHECK_EQ(junq_bs_params_decode(wire, &decoded),
                       JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_bs_params_encode(&p2, wire), JUNQ_OK);
    wire[27] = 1u;
    JUNQ_TEST_CHECK_EQ(junq_bs_params_decode(wire, &decoded),
                       JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_bs_params_encode(&p2, wire), JUNQ_OK);
    bad = p2;
    bad.column_count = 0u;
    JUNQ_TEST_CHECK_EQ(junq_bs_params_encode(&bad, wire),
                       JUNQ_ERR_INVALID);

    sa = junq_storage_new(&p1);
    sb = junq_storage_new(&p1);
    JUNQ_TEST_CHECK(sa != NULL && sb != NULL);
    if (sa == NULL || sb == NULL) {
        goto cleanup;
    }
    ca.storage = sa;
    ca.send = queue_send;
    ca.ctx = &queue;
    cb.storage = sb;
    cb.send = NULL;
    cb.ctx = NULL;
    JUNQ_TEST_CHECK_EQ(junq_bs_params_replica_init(NULL, &ca),
                       JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_bs_params_replica_init(&ra, NULL),
                       JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_bs_params_replica_init(&ra, &ca), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_bs_params_replica_init(&rb, &cb), JUNQ_OK);
    JUNQ_TEST_CHECK(junq_bs_params_replica_current(&ra) != NULL);
    JUNQ_TEST_CHECK_EQ(junq_bs_params_replica_current(&ra)->version, 1u);
    JUNQ_TEST_CHECK(junq_bs_params_replica_current(NULL) == NULL);
    JUNQ_TEST_CHECK(junq_bs_params_replica_stats(NULL) == NULL);

    /* Publish v2: local generation added, message broadcast, remote applies. */
    JUNQ_TEST_CHECK_EQ(junq_bs_params_replica_publish(&ra, &p2, 100u),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(queue.count, 1u);
    JUNQ_TEST_CHECK_EQ(ra.stats.published, 1u);
    JUNQ_TEST_CHECK_EQ(junq_bs_params_replica_current(&ra)->version, 2u);
    JUNQ_TEST_CHECK_EQ(junq_bs_params_replica_on_message(
                           &rb, queue.msgs[0], queue.lens[0], 101u),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(rb.stats.received, 1u);
    JUNQ_TEST_CHECK_EQ(rb.stats.applied, 1u);
    JUNQ_TEST_CHECK_EQ(junq_bs_params_replica_current(&rb)->version, 2u);
    {
        junq_storage_params got;

        JUNQ_TEST_CHECK_EQ(junq_storage_generation_params(sa, 1u, &got),
                           JUNQ_OK);
        JUNQ_TEST_CHECK_EQ(got.column_count, 4u);
        JUNQ_TEST_CHECK_EQ(junq_storage_generation_params(sa, 2u, &got),
                           JUNQ_OK);
        JUNQ_TEST_CHECK_EQ(got.column_count, 8u);
        JUNQ_TEST_CHECK_EQ(junq_storage_generation_params(sb, 1u, &got),
                           JUNQ_OK);
        JUNQ_TEST_CHECK_EQ(got.column_count, 4u);
        JUNQ_TEST_CHECK_EQ(junq_storage_generation_params(sb, 2u, &got),
                           JUNQ_OK);
        JUNQ_TEST_CHECK_EQ(got.column_count, 8u);
    }

    /* Duplicate v2 is stale no-op; v1 publish is rejected locally. */
    JUNQ_TEST_CHECK_EQ(junq_bs_params_replica_on_message(
                           &rb, queue.msgs[0], queue.lens[0], 102u),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(rb.stats.stale, 1u);
    JUNQ_TEST_CHECK_EQ(junq_bs_params_replica_publish(&ra, &p1, 103u),
                       JUNQ_ERR_STATE);
    JUNQ_TEST_CHECK_EQ(ra.stats.stale, 1u);
    /* Conflicting same-version params rejected. */
    bad = p2;
    bad.column_count = 16u;
    JUNQ_TEST_CHECK_EQ(junq_bs_params_replica_publish(&ra, &bad, 104u),
                       JUNQ_ERR_STATE);
    JUNQ_TEST_CHECK_EQ(ra.stats.rejected, 1u);

    /* Equal v2 params can be rebroadcast; remote treats as stale. */
    JUNQ_TEST_CHECK_EQ(junq_bs_params_replica_publish(&ra, &p2, 105u),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(queue.count, 2u);
    JUNQ_TEST_CHECK_EQ(junq_bs_params_replica_on_message(
                           &rb, queue.msgs[1], queue.lens[1], 106u),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(rb.stats.stale, 2u);

    /* Publish v3 -> applied; older version message rejected on remote? stale. */
    JUNQ_TEST_CHECK_EQ(junq_bs_params_replica_publish(&ra, &p3, 110u),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(queue.count, 3u);
    JUNQ_TEST_CHECK_EQ(junq_bs_params_replica_on_message(
                           &rb, queue.msgs[2], queue.lens[2], 111u),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(rb.stats.applied, 2u);
    JUNQ_TEST_CHECK_EQ(junq_bs_params_replica_current(&rb)->version, 3u);
    JUNQ_TEST_CHECK_EQ(junq_bs_params_replica_on_message(
                           &rb, queue.msgs[0], queue.lens[0], 112u),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(rb.stats.stale, 3u);

    /* Invalid published params / malformed messages are rejected. */
    bad = p3;
    bad.version = 4u;
    bad.min_pow_difficulty = 9u;
    JUNQ_TEST_CHECK_EQ(junq_bs_params_replica_publish(&ra, &bad, 120u),
                       JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_bs_params_replica_on_message(
                           &rb, queue.msgs[0], 10u, 121u),
                       JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(rb.stats.rejected, 1u);
    for (i = 0u; i < JUNQ_BS_PARAMS_WIRE_SIZE; i++) {
        wire[i] = 0u;
    }
    JUNQ_TEST_CHECK_EQ(junq_bs_params_replica_on_message(
                           &rb, wire, sizeof(wire), 122u),
                       JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(rb.stats.rejected, 2u);
    JUNQ_TEST_CHECK_EQ(junq_bs_params_replica_publish(NULL, &p3, 123u),
                       JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_bs_params_replica_on_message(
                           NULL, wire, sizeof(wire), 123u),
                       JUNQ_ERR_INVALID);

cleanup:
    junq_storage_free(sa);
    junq_storage_free(sb);
    stats = junq_bs_params_replica_stats(&ra);
    (void)stats;
    return junq_test_finish("test_bs_params_net");
}
