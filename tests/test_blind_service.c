#include "junq/beacon.h"
#include "junq/blind.h"
#include "junq/identity.h"
#include "junq/proxy.h"
#include "junq/storage.h"

#include <string.h>

#include "junq/crypto.h"
#include "test.h"

#define RECORD_SIZE 4096u

typedef struct bs_send_ctx {
    uint8_t payload[16][JUNQ_PROXY_MAX_PAYLOAD];
    size_t payload_len[16];
    unsigned count;
    unsigned bad;
} bs_send_ctx;

static junq_status bs_send(void *ctx, const junq_proxy_session_info *session,
                           const uint8_t *frame_bytes, size_t len,
                           uint64_t now_ms)
{
    bs_send_ctx *send = (bs_send_ctx *)ctx;
    junq_proxy_frame frame;
    size_t consumed = 0u;

    (void)now_ms;
    if (send == NULL || session == NULL || frame_bytes == NULL ||
        send->count >= 16u ||
        junq_proxy_frame_decode(frame_bytes, len, &frame, &consumed) !=
            JUNQ_OK ||
        frame.type != (uint8_t)JUNQ_PROXY_FRAME_DATA ||
        frame.stream_id != session->stream_id ||
        frame.payload_len > JUNQ_PROXY_MAX_PAYLOAD) {
        if (send != NULL) {
            send->bad++;
        }
        return JUNQ_ERR_INVALID;
    }
    memcpy(send->payload[send->count], frame.payload, frame.payload_len);
    send->payload_len[send->count] = frame.payload_len;
    send->count++;
    return JUNQ_OK;
}

static junq_node_id make_id(uint8_t tag)
{
    junq_node_id id = {{0u}};

    id.bytes[0] = 0xF1u;
    id.bytes[31] = tag;
    return id;
}

static junq_status dispatch_blind(junq_proxy_registry *registry,
                                  const junq_proxy_session_info *session,
                                  uint8_t op, uint32_t request_id,
                                  uint32_t column, uint32_t generation,
                                  uint32_t total_len, uint16_t chunk_index,
                                  uint16_t chunk_count, int32_t result,
                                  const uint8_t *payload, size_t payload_len,
                                  uint64_t seq, uint64_t now_ms)
{
    junq_blind_msg msg;
    uint8_t msg_buf[JUNQ_PROXY_MAX_PAYLOAD];
    size_t msg_len = 0u;
    junq_proxy_frame frame;
    junq_status status;

    memset(&msg, 0, sizeof(msg));
    msg.op = op;
    msg.request_id = request_id;
    msg.column = column;
    msg.generation_version = generation;
    msg.total_len = total_len;
    msg.chunk_index = chunk_index;
    msg.chunk_count = chunk_count;
    msg.result = result;
    status = junq_blind_msg_encode(&msg, payload, payload_len, msg_buf,
                                   sizeof(msg_buf), &msg_len);
    if (status != JUNQ_OK) {
        return status;
    }
    memset(&frame, 0, sizeof(frame));
    frame.type = JUNQ_PROXY_FRAME_DATA;
    frame.stream_id = session->stream_id;
    frame.seq = seq;
    frame.payload = msg_buf;
    frame.payload_len = msg_len;
    return junq_proxy_registry_dispatch(registry, session, &frame, now_ms);
}

static int decode_reply(const bs_send_ctx *send, unsigned index,
                        junq_blind_msg *out_msg, const uint8_t **out_payload,
                        size_t *out_payload_len)
{
    if (index >= send->count) {
        return 0;
    }
    return junq_blind_msg_decode(send->payload[index],
                                 send->payload_len[index], out_msg,
                                 out_payload, out_payload_len) == JUNQ_OK;
}

int main(void)
{
    const uint64_t base_ms = 0u;
    const uint64_t created_at_ms = 1000u;
    const uint64_t now_ms = 15000u;
    junq_node_id id = make_id(1u);
    junq_identity recipient;
    junq_identity wrong;
    junq_beacon_config beacon_config;
    junq_beacon *beacon = NULL;
    junq_storage_params params;
    junq_storage *storage = NULL;
    junq_blind_service_config service_config;
    junq_blind_service *service = NULL;
    junq_proxy_registry registry;
    junq_proxy_target target;
    junq_proxy_session_info session;
    bs_send_ctx send;
    uint8_t seed_hour[JUNQ_HASH_SIZE];
    uint8_t record[RECORD_SIZE];
    uint8_t record2[RECORD_SIZE];
    uint8_t out_buf[JUNQ_BLIND_MAX_CHUNK * 4u];
    uint8_t opened[256];
    uint8_t salt[] = "contact-salt-1";
    uint8_t first_service[RECORD_SIZE];
    uint8_t first_content[RECORD_SIZE];
    size_t record_len = 0u;
    size_t opened_len = 0u;
    size_t salt_out_len = 0u;
    size_t salt_out[32];
    size_t out_total = 0u;
    uint32_t service_col = 0u;
    uint32_t content_col = 0u;
    uint32_t expected_col = 0u;
    uint32_t col = 2u;
    uint32_t seq = 1u;
    int fallback = -1;
    unsigned i;
    junq_blind_msg reply;
    const uint8_t *reply_payload = NULL;
    size_t reply_payload_len = 0u;
    static const uint8_t payload[] = "blind-service-payload";
    static const uint8_t first_message[] = "first-contact-message";

    memset(&recipient, 0, sizeof(recipient));
    memset(&wrong, 0, sizeof(wrong));
    memset(&send, 0, sizeof(send));
    memset(&registry, 0, sizeof(registry));
    memset(&target, 0, sizeof(target));
    memset(&session, 0, sizeof(session));
    JUNQ_TEST_CHECK_EQ(junq_crypto_init(), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_identity_generate(&recipient), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_identity_generate(&wrong), JUNQ_OK);

    JUNQ_TEST_CHECK_EQ(junq_beacon_config_default(&id, &beacon_config),
                       JUNQ_OK);
    beacon_config.identity = &recipient;
    beacon_config.epoch_ms = 15000u;
    beacon_config.threshold = 1u;
    beacon_config.max_participants = 1u;
    beacon = junq_beacon_new(&beacon_config, NULL, NULL);
    JUNQ_TEST_CHECK(beacon != NULL);
    if (beacon == NULL) {
        goto cleanup;
    }
    JUNQ_TEST_CHECK_EQ(junq_beacon_tick(beacon, base_ms), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_beacon_tick(beacon, 7500u), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_beacon_tick(beacon, 15000u), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_beacon_seed_for_epoch(beacon, 0u, seed_hour,
                                                  &fallback),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(fallback, 0);

    junq_storage_params_default(&params);
    params.version = 1u;
    params.column_count = 8u;
    params.rows_per_column = 2u;
    params.record_size = RECORD_SIZE;
    params.epoch_ms = 15000u;
    params.pow_params_id = JUNQ_POW_PARAMS_TEST;
    params.min_pow_difficulty = 1u;
    params.max_pow_difficulty = 8u;
    params.max_age_ms = 600000u;
    params.future_skew_ms = 2000u;
    params.value_decay_ms = 10000u;
    params.value_scale = 1024u;
    JUNQ_TEST_CHECK_EQ(junq_storage_params_validate(&params), JUNQ_OK);
    storage = junq_storage_new(&params);
    JUNQ_TEST_CHECK(storage != NULL);
    if (storage == NULL) {
        goto cleanup;
    }
    JUNQ_TEST_CHECK_EQ(junq_storage_record_seal(
                           &params, seed_hour, created_at_ms, 1u, 0u,
                           recipient.kem_pk, payload, sizeof(payload) - 1u,
                           record, sizeof(record), &record_len),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(record_len, RECORD_SIZE);

    memset(&service_config, 0, sizeof(service_config));
    service_config.storage = storage;
    service_config.beacon = beacon;
    service_config.send = bs_send;
    service_config.ctx = &send;
    JUNQ_TEST_CHECK(junq_blind_service_new(NULL) == NULL);
    service_config.send = NULL;
    JUNQ_TEST_CHECK(junq_blind_service_new(&service_config) == NULL);
    service_config.send = bs_send;
    service = junq_blind_service_new(&service_config);
    JUNQ_TEST_CHECK(service != NULL);
    if (service == NULL) {
        goto cleanup;
    }

    target.type = (uint8_t)JUNQ_PROXY_TARGET_BS_LOCAL;
    memset(target.federation_id, 0x21, sizeof(target.federation_id));
    memset(target.target_id, 0x22, sizeof(target.target_id));
    JUNQ_TEST_CHECK_EQ(junq_proxy_registry_add(
                           &registry, &target,
                           junq_blind_service_on_frame, service),
                       JUNQ_OK);
    session.stream_id = 44u;
    session.target = target;

    /* PUT split into 2 app chunks (4096 = 4064 + 32). */
    JUNQ_TEST_CHECK_EQ(dispatch_blind(
                           &registry, &session, JUNQ_BLIND_OP_PUT, 10u, col,
                           0u, RECORD_SIZE, 0u, 2u, 0, record,
                           JUNQ_BLIND_MAX_CHUNK, seq++, now_ms),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(send.count, 0u);
    JUNQ_TEST_CHECK_EQ(dispatch_blind(
                           &registry, &session, JUNQ_BLIND_OP_PUT, 10u, col,
                           0u, RECORD_SIZE, 1u, 2u, 0,
                           record + JUNQ_BLIND_MAX_CHUNK,
                           RECORD_SIZE - JUNQ_BLIND_MAX_CHUNK, seq++, now_ms),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(send.bad, 0u);
    JUNQ_TEST_CHECK_EQ(send.count, 1u);
    JUNQ_TEST_CHECK(decode_reply(&send, 0u, &reply, &reply_payload,
                                 &reply_payload_len));
    JUNQ_TEST_CHECK_EQ(reply.op, JUNQ_BLIND_OP_PUT_ACK);
    JUNQ_TEST_CHECK_EQ(reply.request_id, 10u);
    JUNQ_TEST_CHECK_EQ(reply.result, JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_storage_column_count(storage, 0u, col), 1u);

    /* GET column returns 2 COLUMN_DATA chunks reassembling the record. */
    send.count = 0u;
    JUNQ_TEST_CHECK_EQ(dispatch_blind(
                           &registry, &session, JUNQ_BLIND_OP_GET_COLUMN,
                           11u, col, 0u, 0u, 0u, 0u, 0, NULL, 0u, seq++,
                           now_ms),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(send.bad, 0u);
    JUNQ_TEST_CHECK_EQ(send.count, 2u);
    out_total = 0u;
    for (i = 0u; i < send.count; i++) {
        JUNQ_TEST_CHECK(decode_reply(&send, i, &reply, &reply_payload,
                                     &reply_payload_len));
        JUNQ_TEST_CHECK_EQ(reply.op, JUNQ_BLIND_OP_COLUMN_DATA);
        JUNQ_TEST_CHECK_EQ(reply.request_id, 11u);
        JUNQ_TEST_CHECK_EQ(reply.column, col);
        JUNQ_TEST_CHECK_EQ(reply.total_len, RECORD_SIZE);
        JUNQ_TEST_CHECK_EQ(reply.chunk_index, i);
        JUNQ_TEST_CHECK_EQ(reply.chunk_count, 2u);
        JUNQ_TEST_CHECK_EQ(reply.flags,
                           (i == 0u) ? JUNQ_BLIND_FLAG_MORE : 0u);
        memcpy(out_buf + out_total, reply_payload, reply_payload_len);
        out_total += reply_payload_len;
    }
    JUNQ_TEST_CHECK_EQ(out_total, RECORD_SIZE);
    JUNQ_TEST_CHECK(memcmp(out_buf, record, RECORD_SIZE) == 0);

    /* Empty column returns one zero-length chunk. */
    send.count = 0u;
    JUNQ_TEST_CHECK_EQ(dispatch_blind(
                           &registry, &session, JUNQ_BLIND_OP_GET_COLUMN,
                           12u, 0u, 0u, 0u, 0u, 0u, 0, NULL, 0u, seq++,
                           now_ms),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(send.count, 1u);
    JUNQ_TEST_CHECK(decode_reply(&send, 0u, &reply, &reply_payload,
                                 &reply_payload_len));
    JUNQ_TEST_CHECK_EQ(reply.op, JUNQ_BLIND_OP_COLUMN_DATA);
    JUNQ_TEST_CHECK_EQ(reply.total_len, 0u);
    JUNQ_TEST_CHECK_EQ(reply.chunk_count, 1u);
    JUNQ_TEST_CHECK_EQ(reply_payload_len, 0u);

    /* Error responses for bad generation/column and bad requests. */
    send.count = 0u;
    JUNQ_TEST_CHECK_EQ(dispatch_blind(
                           &registry, &session, JUNQ_BLIND_OP_GET_COLUMN,
                           13u, col, 99u, 0u, 0u, 0u, 0, NULL, 0u, seq++,
                           now_ms),
                       JUNQ_OK);
    JUNQ_TEST_CHECK(decode_reply(&send, 0u, &reply, &reply_payload,
                                 &reply_payload_len));
    JUNQ_TEST_CHECK_EQ(reply.op, JUNQ_BLIND_OP_ERROR);
    JUNQ_TEST_CHECK_EQ(reply.result, JUNQ_ERR_NOT_FOUND);
    send.count = 0u;
    JUNQ_TEST_CHECK_EQ(dispatch_blind(
                           &registry, &session, JUNQ_BLIND_OP_GET_COLUMN,
                           14u, 99u, 0u, 0u, 0u, 0u, 0, NULL, 0u, seq++,
                           now_ms),
                       JUNQ_OK);
    JUNQ_TEST_CHECK(decode_reply(&send, 0u, &reply, &reply_payload,
                                 &reply_payload_len));
    JUNQ_TEST_CHECK_EQ(reply.op, JUNQ_BLIND_OP_ERROR);
    JUNQ_TEST_CHECK_EQ(reply.result, JUNQ_ERR_INVALID);
    send.count = 0u;
    JUNQ_TEST_CHECK_EQ(dispatch_blind(
                           &registry, &session, JUNQ_BLIND_OP_PUT, 15u, col,
                           0u, 0u, 0u, 0u, 0, NULL, 0u, seq++, now_ms),
                       JUNQ_OK);
    JUNQ_TEST_CHECK(decode_reply(&send, 0u, &reply, &reply_payload,
                                 &reply_payload_len));
    JUNQ_TEST_CHECK_EQ(reply.op, JUNQ_BLIND_OP_PUT_ACK);
    JUNQ_TEST_CHECK_EQ(reply.result, JUNQ_ERR_INVALID);

    /* PUT with a record from an unknown seed epoch is rejected by PoW. */
    JUNQ_TEST_CHECK_EQ(junq_storage_record_seal(
                           &params, seed_hour, created_at_ms + 3600000u,
                           1u, 0u, recipient.kem_pk, payload,
                           sizeof(payload) - 1u, record2, sizeof(record2),
                           &record_len),
                       JUNQ_OK);
    send.count = 0u;
    JUNQ_TEST_CHECK_EQ(dispatch_blind(
                           &registry, &session, JUNQ_BLIND_OP_PUT, 16u, col,
                           0u, RECORD_SIZE, 0u, 2u, 0, record2,
                           JUNQ_BLIND_MAX_CHUNK, seq++, now_ms),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(dispatch_blind(
                           &registry, &session, JUNQ_BLIND_OP_PUT, 16u, col,
                           0u, RECORD_SIZE, 1u, 2u, 0,
                           record2 + JUNQ_BLIND_MAX_CHUNK,
                           RECORD_SIZE - JUNQ_BLIND_MAX_CHUNK, seq++, now_ms),
                       JUNQ_OK);
    JUNQ_TEST_CHECK(decode_reply(&send, 0u, &reply, &reply_payload,
                                 &reply_payload_len));
    JUNQ_TEST_CHECK_EQ(reply.op, JUNQ_BLIND_OP_PUT_ACK);
    JUNQ_TEST_CHECK(reply.result != JUNQ_OK);

    /* First-contact flow: service salt record in unsalted column +
     * content record in salted column. Pick a salt whose column differs
     * from the unsalted recipient column so the record-count assertions
     * below are deterministic even when the KDF hashes collide. */
    {
        uint32_t pk_col = 0u;
        int distinct = 0;

        JUNQ_TEST_CHECK_EQ(junq_storage_column_for_pk(
                               &params, seed_hour, recipient.kem_pk, &pk_col),
                           JUNQ_OK);
        for (i = 0u; i < 36u; i++) {
            uint32_t salt_col = 0u;

            salt[sizeof(salt) - 2u] = (uint8_t)(
                (i < 10u) ? ('0' + i) : ('a' + (i - 10u)));
            JUNQ_TEST_CHECK_EQ(junq_storage_column_for_salt(
                                   &params, seed_hour, salt, sizeof(salt) - 1u,
                                   &salt_col),
                               JUNQ_OK);
            if (salt_col != pk_col) {
                distinct = 1;
                break;
            }
        }
        JUNQ_TEST_CHECK(distinct);
    }
    JUNQ_TEST_CHECK_EQ(junq_blind_first_contact_seal(
                           &params, seed_hour, created_at_ms, 1u,
                           recipient.kem_pk, salt, sizeof(salt) - 1u,
                           first_message, sizeof(first_message) - 1u,
                           &service_col, first_service, sizeof(first_service),
                           &content_col, first_content,
                           sizeof(first_content)),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_storage_column_for_pk(
                           &params, seed_hour, recipient.kem_pk,
                           &expected_col),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(service_col, expected_col);
    JUNQ_TEST_CHECK_EQ(junq_storage_column_for_salt(
                           &params, seed_hour, salt, sizeof(salt) - 1u,
                           &expected_col),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(content_col, expected_col);
    JUNQ_TEST_CHECK_EQ(junq_storage_record_open(
                           &recipient, first_service, RECORD_SIZE, opened,
                           sizeof(opened), &opened_len, NULL),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_blind_first_contact_decode(
                           opened, opened_len, (uint8_t *)salt_out,
                           sizeof(salt_out), &salt_out_len),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(salt_out_len, sizeof(salt) - 1u);
    JUNQ_TEST_CHECK(memcmp(salt_out, salt, sizeof(salt) - 1u) == 0);
    JUNQ_TEST_CHECK_EQ(junq_storage_record_open(
                           &recipient, first_content, RECORD_SIZE, opened,
                           sizeof(opened), &opened_len, NULL),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(opened_len, sizeof(first_message) - 1u);
    JUNQ_TEST_CHECK(memcmp(opened, first_message,
                           sizeof(first_message) - 1u) == 0);
    JUNQ_TEST_CHECK_EQ(junq_storage_record_open(
                           &wrong, first_content, RECORD_SIZE, opened,
                           sizeof(opened), &opened_len, NULL),
                       JUNQ_ERR_CRYPTO);
    {
        size_t before_service =
            junq_storage_column_count(storage, 0u, service_col);
        size_t before_content;

        JUNQ_TEST_CHECK_EQ(junq_storage_put(
                               storage, service_col, first_service,
                               RECORD_SIZE, seed_hour, now_ms),
                           JUNQ_OK);
        JUNQ_TEST_CHECK_EQ(junq_storage_column_count(storage, 0u,
                                                     service_col),
                           before_service + 1u);
        before_content =
            junq_storage_column_count(storage, 0u, content_col);
        JUNQ_TEST_CHECK_EQ(junq_storage_put(
                               storage, content_col, first_content,
                               RECORD_SIZE, seed_hour, now_ms),
                           JUNQ_OK);
        JUNQ_TEST_CHECK_EQ(junq_storage_column_count(storage, 0u,
                                                     content_col),
                           before_content + 1u);
    }

    /* Frame/message validation edge cases. */
    {
        junq_proxy_frame frame;
        junq_blind_msg msg;
        const uint8_t *p = NULL;
        size_t plen = 0u;
        uint8_t bad[8] = {0};

        memset(&frame, 0, sizeof(frame));
        frame.type = JUNQ_PROXY_FRAME_COVER;
        JUNQ_TEST_CHECK_EQ(junq_blind_service_on_frame(
                               service, &session, &frame, now_ms),
                           JUNQ_OK);
        frame.type = JUNQ_PROXY_FRAME_DATA;
        frame.payload = bad;
        frame.payload_len = sizeof(bad);
        JUNQ_TEST_CHECK_EQ(junq_blind_service_on_frame(
                               service, &session, &frame, now_ms),
                           JUNQ_ERR_INVALID);
        JUNQ_TEST_CHECK_EQ(junq_blind_msg_decode(bad, sizeof(bad), &msg, &p,
                                                 &plen),
                           JUNQ_ERR_INVALID);
        JUNQ_TEST_CHECK_EQ(junq_blind_service_on_frame(
                               NULL, &session, &frame, now_ms),
                           JUNQ_ERR_INVALID);
        JUNQ_TEST_CHECK_EQ(junq_blind_first_contact_decode(
                               bad, sizeof(bad), (uint8_t *)salt_out,
                               sizeof(salt_out), &salt_out_len),
                           JUNQ_ERR_INVALID);
    }

cleanup:
    junq_blind_service_free(service);
    junq_storage_free(storage);
    junq_beacon_free(beacon);
    junq_identity_clear(&recipient);
    junq_identity_clear(&wrong);
    return junq_test_finish("test_blind_service");
}
