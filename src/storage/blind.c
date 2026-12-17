#include "junq/blind.h"

#include <stdlib.h>
#include <string.h>

typedef struct junq_blind_pending_put {
    int used;
    uint32_t request_id;
    uint32_t stream_id;
    uint32_t column;
    uint32_t total_len;
    uint16_t chunk_count;
    uint16_t received;
    uint32_t bitmap;
    uint8_t record[JUNQ_STORAGE_RECORD_MAX_SIZE];
} junq_blind_pending_put;

struct junq_blind_service {
    junq_storage *storage;
    junq_beacon *beacon;
    junq_blind_send_fn send;
    void *ctx;
    junq_blind_pending_put pending[JUNQ_BLIND_MAX_PENDING_PUTS];
};

static void junq_blind_wr16(uint8_t *out, uint16_t value)
{
    out[0] = (uint8_t)(value >> 8);
    out[1] = (uint8_t)value;
}

static uint16_t junq_blind_rd16(const uint8_t *in)
{
    return (uint16_t)(((uint16_t)in[0] << 8) | (uint16_t)in[1]);
}

static void junq_blind_wr32(uint8_t *out, uint32_t value)
{
    out[0] = (uint8_t)(value >> 24);
    out[1] = (uint8_t)(value >> 16);
    out[2] = (uint8_t)(value >> 8);
    out[3] = (uint8_t)value;
}

static uint32_t junq_blind_rd32(const uint8_t *in)
{
    return ((uint32_t)in[0] << 24) | ((uint32_t)in[1] << 16) |
           ((uint32_t)in[2] << 8) | (uint32_t)in[3];
}

junq_status junq_blind_msg_encode(const junq_blind_msg *msg,
                                  const uint8_t *payload, size_t payload_len,
                                  uint8_t *out, size_t cap, size_t *out_len)
{
    size_t total;

    if (msg == NULL || out == NULL || out_len == NULL ||
        (payload == NULL && payload_len != 0u) ||
        payload_len > JUNQ_BLIND_MAX_CHUNK ||
        msg->op < (uint8_t)JUNQ_BLIND_OP_PUT ||
        msg->op > (uint8_t)JUNQ_BLIND_OP_ERROR) {
        return JUNQ_ERR_INVALID;
    }
    total = JUNQ_BLIND_MSG_HEADER_SIZE + payload_len;
    if (cap < total) {
        return JUNQ_ERR_LIMIT;
    }
    memset(out, 0, JUNQ_BLIND_MSG_HEADER_SIZE);
    out[0] = 'J';
    out[1] = 'B';
    out[2] = 'S';
    out[3] = '1';
    out[4] = msg->op;
    out[5] = msg->flags;
    junq_blind_wr32(out + 8u, msg->request_id);
    junq_blind_wr32(out + 12u, msg->column);
    junq_blind_wr32(out + 16u, msg->generation_version);
    junq_blind_wr32(out + 20u, msg->total_len);
    junq_blind_wr16(out + 24u, msg->chunk_index);
    junq_blind_wr16(out + 26u, msg->chunk_count);
    junq_blind_wr32(out + 28u, (uint32_t)msg->result);
    if (payload_len != 0u) {
        memcpy(out + JUNQ_BLIND_MSG_HEADER_SIZE, payload, payload_len);
    }
    *out_len = total;
    return JUNQ_OK;
}

junq_status junq_blind_msg_decode(const uint8_t *data, size_t len,
                                  junq_blind_msg *out_msg,
                                  const uint8_t **out_payload,
                                  size_t *out_payload_len)
{
    if (data == NULL || out_msg == NULL || out_payload == NULL ||
        out_payload_len == NULL || len < JUNQ_BLIND_MSG_HEADER_SIZE ||
        data[0] != 'J' || data[1] != 'B' || data[2] != 'S' ||
        data[3] != '1' || data[6] != 0u || data[7] != 0u ||
        data[4] < (uint8_t)JUNQ_BLIND_OP_PUT ||
        data[4] > (uint8_t)JUNQ_BLIND_OP_ERROR) {
        return JUNQ_ERR_INVALID;
    }
    if (len - JUNQ_BLIND_MSG_HEADER_SIZE > JUNQ_BLIND_MAX_CHUNK) {
        return JUNQ_ERR_LIMIT;
    }
    memset(out_msg, 0, sizeof(*out_msg));
    out_msg->op = data[4];
    out_msg->flags = data[5];
    out_msg->request_id = junq_blind_rd32(data + 8u);
    out_msg->column = junq_blind_rd32(data + 12u);
    out_msg->generation_version = junq_blind_rd32(data + 16u);
    out_msg->total_len = junq_blind_rd32(data + 20u);
    out_msg->chunk_index = junq_blind_rd16(data + 24u);
    out_msg->chunk_count = junq_blind_rd16(data + 26u);
    out_msg->result = (int32_t)junq_blind_rd32(data + 28u);
    *out_payload = data + JUNQ_BLIND_MSG_HEADER_SIZE;
    *out_payload_len = len - JUNQ_BLIND_MSG_HEADER_SIZE;
    return JUNQ_OK;
}

junq_status junq_blind_first_contact_encode(
    const uint8_t *salt, size_t salt_len, uint8_t *out, size_t cap,
    size_t *out_len)
{
    size_t total;

    if (salt == NULL || out == NULL || out_len == NULL ||
        salt_len == 0u || salt_len > JUNQ_STORAGE_SALT_MAX) {
        return JUNQ_ERR_INVALID;
    }
    total = JUNQ_BLIND_FIRST_CONTACT_HEADER_SIZE + salt_len;
    if (cap < total) {
        return JUNQ_ERR_LIMIT;
    }
    memset(out, 0, JUNQ_BLIND_FIRST_CONTACT_HEADER_SIZE);
    out[0] = (uint8_t)JUNQ_BLIND_FIRST_CONTACT_MAGIC0;
    out[1] = (uint8_t)JUNQ_BLIND_FIRST_CONTACT_MAGIC1;
    out[2] = (uint8_t)JUNQ_BLIND_FIRST_CONTACT_MAGIC2;
    out[3] = (uint8_t)JUNQ_BLIND_FIRST_CONTACT_MAGIC3;
    junq_blind_wr16(out + 4u, (uint16_t)salt_len);
    memcpy(out + JUNQ_BLIND_FIRST_CONTACT_HEADER_SIZE, salt, salt_len);
    *out_len = total;
    return JUNQ_OK;
}

junq_status junq_blind_first_contact_decode(
    const uint8_t *data, size_t len, uint8_t *out_salt, size_t cap,
    size_t *out_len)
{
    uint16_t salt_len;

    if (data == NULL || out_salt == NULL || out_len == NULL ||
        len < JUNQ_BLIND_FIRST_CONTACT_HEADER_SIZE ||
        data[0] != (uint8_t)JUNQ_BLIND_FIRST_CONTACT_MAGIC0 ||
        data[1] != (uint8_t)JUNQ_BLIND_FIRST_CONTACT_MAGIC1 ||
        data[2] != (uint8_t)JUNQ_BLIND_FIRST_CONTACT_MAGIC2 ||
        data[3] != (uint8_t)JUNQ_BLIND_FIRST_CONTACT_MAGIC3 ||
        data[6] != 0u || data[7] != 0u) {
        return JUNQ_ERR_INVALID;
    }
    salt_len = junq_blind_rd16(data + 4u);
    if (salt_len == 0u || salt_len > JUNQ_STORAGE_SALT_MAX ||
        len != JUNQ_BLIND_FIRST_CONTACT_HEADER_SIZE + salt_len) {
        return JUNQ_ERR_INVALID;
    }
    if (salt_len > cap) {
        return JUNQ_ERR_LIMIT;
    }
    memcpy(out_salt, data + JUNQ_BLIND_FIRST_CONTACT_HEADER_SIZE, salt_len);
    *out_len = salt_len;
    return JUNQ_OK;
}

junq_status junq_blind_first_contact_seal(
    const junq_storage_params *params,
    const uint8_t seed_hour[JUNQ_HASH_SIZE], uint64_t created_at_ms,
    uint8_t pow_difficulty_bits,
    const uint8_t recipient_kem_pk[JUNQ_HYBRID_KEM_PUBLIC_SIZE],
    const uint8_t *salt, size_t salt_len, const uint8_t *message,
    size_t message_len, uint32_t *out_service_column,
    uint8_t *out_service_record, size_t service_cap,
    uint32_t *out_content_column, uint8_t *out_content_record,
    size_t content_cap)
{
    uint8_t service_payload[JUNQ_BLIND_FIRST_CONTACT_HEADER_SIZE +
                            JUNQ_STORAGE_SALT_MAX];
    size_t service_payload_len = 0u;
    size_t service_len = 0u;
    size_t content_len = 0u;
    uint32_t service_col = 0u;
    uint32_t content_col = 0u;
    junq_status status;

    if (params == NULL || seed_hour == NULL || recipient_kem_pk == NULL ||
        salt == NULL || message == NULL || out_service_column == NULL ||
        out_service_record == NULL || out_content_column == NULL ||
        out_content_record == NULL) {
        return JUNQ_ERR_INVALID;
    }
    status = junq_blind_first_contact_encode(
        salt, salt_len, service_payload, sizeof(service_payload),
        &service_payload_len);
    if (status != JUNQ_OK) {
        return status;
    }
    status = junq_storage_column_for_pk(params, seed_hour, recipient_kem_pk,
                                        &service_col);
    if (status != JUNQ_OK) {
        return status;
    }
    status = junq_storage_column_for_salt(params, seed_hour, salt, salt_len,
                                          &content_col);
    if (status != JUNQ_OK) {
        return status;
    }
    status = junq_storage_record_seal(
        params, seed_hour, created_at_ms, pow_difficulty_bits,
        JUNQ_STORAGE_RECORD_FLAG_UNSALTED, recipient_kem_pk, service_payload,
        service_payload_len, out_service_record, service_cap, &service_len);
    if (status != JUNQ_OK) {
        return status;
    }
    status = junq_storage_record_seal(
        params, seed_hour, created_at_ms, pow_difficulty_bits, 0u,
        recipient_kem_pk, message, message_len, out_content_record,
        content_cap, &content_len);
    if (status != JUNQ_OK) {
        return status;
    }
    if (service_len != params->record_size ||
        content_len != params->record_size) {
        return JUNQ_ERR_STATE;
    }
    *out_service_column = service_col;
    *out_content_column = content_col;
    return JUNQ_OK;
}

junq_blind_service *junq_blind_service_new(
    const junq_blind_service_config *config)
{
    junq_blind_service *service;

    if (config == NULL || config->storage == NULL || config->beacon == NULL ||
        config->send == NULL) {
        return NULL;
    }
    service = (junq_blind_service *)calloc(1u, sizeof(*service));
    if (service == NULL) {
        return NULL;
    }
    service->storage = config->storage;
    service->beacon = config->beacon;
    service->send = config->send;
    service->ctx = config->ctx;
    return service;
}

void junq_blind_service_free(junq_blind_service *service)
{
    if (service != NULL) {
        junq_secure_zero(service, sizeof(*service));
        free(service);
    }
}

static junq_status junq_blind_send_proxy_msg(
    junq_blind_service *service, const junq_proxy_session_info *session,
    uint64_t request_seq, const junq_blind_msg *msg, const uint8_t *payload,
    size_t payload_len, uint64_t now_ms)
{
    uint8_t frame_buf[JUNQ_PROXY_FRAME_MAX];
    uint8_t msg_buf[JUNQ_PROXY_MAX_PAYLOAD];
    junq_proxy_frame frame;
    size_t msg_len = 0u;
    size_t frame_len = 0u;
    junq_status status;

    status = junq_blind_msg_encode(msg, payload, payload_len, msg_buf,
                                   sizeof(msg_buf), &msg_len);
    if (status != JUNQ_OK) {
        return status;
    }
    memset(&frame, 0, sizeof(frame));
    frame.type = JUNQ_PROXY_FRAME_DATA;
    frame.flags = (msg->flags & JUNQ_BLIND_FLAG_MORE)
                      ? JUNQ_PROXY_FRAME_FLAG_MORE
                      : 0u;
    frame.stream_id = session->stream_id;
    frame.seq = request_seq;
    frame.payload = msg_buf;
    frame.payload_len = msg_len;
    status = junq_proxy_frame_encode_padded(&frame, frame_buf,
                                            sizeof(frame_buf), &frame_len);
    if (status != JUNQ_OK) {
        return status;
    }
    return service->send(service->ctx, session, frame_buf, frame_len,
                         now_ms);
}

static junq_status junq_blind_send_result(
    junq_blind_service *service, const junq_proxy_session_info *session,
    uint64_t request_seq, uint32_t request_id, uint8_t op, int32_t result,
    uint64_t now_ms)
{
    junq_blind_msg msg;

    memset(&msg, 0, sizeof(msg));
    msg.op = op;
    msg.request_id = request_id;
    msg.result = result;
    return junq_blind_send_proxy_msg(service, session, request_seq, &msg,
                                     NULL, 0u, now_ms);
}

static junq_blind_pending_put *junq_blind_pending_find(
    junq_blind_service *service, const junq_proxy_session_info *session,
    uint32_t request_id, uint32_t column)
{
    size_t i;
    junq_blind_pending_put *free_slot = NULL;

    for (i = 0u; i < JUNQ_BLIND_MAX_PENDING_PUTS; i++) {
        junq_blind_pending_put *slot = &service->pending[i];

        if (slot->used && slot->request_id == request_id &&
            slot->stream_id == session->stream_id) {
            return (slot->column == column) ? slot : NULL;
        }
        if (!slot->used && free_slot == NULL) {
            free_slot = slot;
        }
    }
    if (free_slot == NULL) {
        return NULL;
    }
    memset(free_slot, 0, sizeof(*free_slot));
    free_slot->used = 1;
    free_slot->request_id = request_id;
    free_slot->stream_id = session->stream_id;
    free_slot->column = column;
    return free_slot;
}

static junq_status junq_blind_handle_put(
    junq_blind_service *service, const junq_proxy_session_info *session,
    const junq_proxy_frame *frame, const junq_blind_msg *msg,
    const uint8_t *payload, size_t payload_len, uint64_t now_ms)
{
    junq_blind_pending_put *pending;
    uint32_t expected_chunks;
    uint32_t offset;
    uint32_t expected_len;
    junq_storage_record_info info;
    uint8_t seed_hour[JUNQ_HASH_SIZE];
    int fallback = 0;
    junq_status status;

    if (msg->total_len == 0u ||
        msg->total_len > JUNQ_STORAGE_RECORD_MAX_SIZE ||
        msg->chunk_count == 0u || msg->chunk_index >= msg->chunk_count) {
        return junq_blind_send_result(service, session, frame->seq,
                                      msg->request_id,
                                      JUNQ_BLIND_OP_PUT_ACK,
                                      JUNQ_ERR_INVALID, now_ms);
    }
    expected_chunks =
        (msg->total_len + JUNQ_BLIND_MAX_CHUNK - 1u) /
        JUNQ_BLIND_MAX_CHUNK;
    if ((uint32_t)msg->chunk_count != expected_chunks) {
        return junq_blind_send_result(service, session, frame->seq,
                                      msg->request_id,
                                      JUNQ_BLIND_OP_PUT_ACK,
                                      JUNQ_ERR_INVALID, now_ms);
    }
    offset = (uint32_t)msg->chunk_index * JUNQ_BLIND_MAX_CHUNK;
    expected_len = msg->total_len - offset;
    if (expected_len > JUNQ_BLIND_MAX_CHUNK) {
        expected_len = JUNQ_BLIND_MAX_CHUNK;
    }
    if (payload_len != expected_len) {
        return junq_blind_send_result(service, session, frame->seq,
                                      msg->request_id,
                                      JUNQ_BLIND_OP_PUT_ACK,
                                      JUNQ_ERR_INVALID, now_ms);
    }
    pending = junq_blind_pending_find(service, session, msg->request_id,
                                      msg->column);
    if (pending == NULL) {
        return junq_blind_send_result(service, session, frame->seq,
                                      msg->request_id,
                                      JUNQ_BLIND_OP_PUT_ACK,
                                      JUNQ_ERR_LIMIT, now_ms);
    }
    if (pending->chunk_count != 0u &&
        (pending->chunk_count != msg->chunk_count ||
         pending->total_len != msg->total_len)) {
        memset(pending, 0, sizeof(*pending));
        return junq_blind_send_result(service, session, frame->seq,
                                      msg->request_id,
                                      JUNQ_BLIND_OP_PUT_ACK,
                                      JUNQ_ERR_INVALID, now_ms);
    }
    pending->chunk_count = msg->chunk_count;
    pending->total_len = msg->total_len;
    if ((pending->bitmap & (1u << msg->chunk_index)) == 0u) {
        memcpy(pending->record + offset, payload, payload_len);
        pending->bitmap |= 1u << msg->chunk_index;
        pending->received++;
    }
    if (pending->received < pending->chunk_count) {
        return JUNQ_OK;
    }
    status = junq_storage_record_inspect(pending->record,
                                         pending->total_len, &info);
    if (status == JUNQ_OK) {
        status = junq_beacon_seed_for_epoch(service->beacon,
                                            info.pow_seed_epoch, seed_hour,
                                            &fallback);
        if (status != JUNQ_OK || fallback != 0) {
            status = JUNQ_ERR_POW;
        }
    }
    if (status == JUNQ_OK) {
        status = junq_storage_put(service->storage, pending->column,
                                  pending->record, pending->total_len,
                                  seed_hour, now_ms);
    }
    memset(pending, 0, sizeof(*pending));
    return junq_blind_send_result(service, session, frame->seq,
                                  msg->request_id, JUNQ_BLIND_OP_PUT_ACK,
                                  status, now_ms);
}

static junq_status junq_blind_handle_get(
    junq_blind_service *service, const junq_proxy_session_info *session,
    const junq_proxy_frame *frame, const junq_blind_msg *msg, uint64_t now_ms)
{
    junq_storage_params params;
    junq_status status;
    uint8_t *data = NULL;
    size_t count = 0u;
    size_t record_size = 0u;
    size_t total_len = 0u;
    size_t chunk_size;
    size_t chunk_count;
    size_t i;

    status = junq_storage_generation_params(service->storage,
                                            msg->generation_version,
                                            &params);
    if (status != JUNQ_OK) {
        return junq_blind_send_result(service, session, frame->seq,
                                      msg->request_id, JUNQ_BLIND_OP_ERROR,
                                      status, now_ms);
    }
    if (msg->column >= params.column_count) {
        return junq_blind_send_result(service, session, frame->seq,
                                      msg->request_id, JUNQ_BLIND_OP_ERROR,
                                      JUNQ_ERR_INVALID, now_ms);
    }
    count = junq_storage_column_count(service->storage,
                                      msg->generation_version, msg->column);
    if (count != 0u) {
        if (count > params.rows_per_column ||
            count > SIZE_MAX / params.record_size) {
            return junq_blind_send_result(
                service, session, frame->seq, msg->request_id,
                JUNQ_BLIND_OP_ERROR, JUNQ_ERR_LIMIT, now_ms);
        }
        data = (uint8_t *)calloc(count, params.record_size);
        if (data == NULL) {
            return junq_blind_send_result(
                service, session, frame->seq, msg->request_id,
                JUNQ_BLIND_OP_ERROR, JUNQ_ERR_NOMEM, now_ms);
        }
    }
    status = junq_storage_get_column(service->storage,
                                     msg->generation_version, msg->column,
                                     data, count * params.record_size,
                                     &count, &record_size);
    if (status != JUNQ_OK) {
        free(data);
        return junq_blind_send_result(service, session, frame->seq,
                                      msg->request_id, JUNQ_BLIND_OP_ERROR,
                                      status, now_ms);
    }
    total_len = count * record_size;
    chunk_size = JUNQ_BLIND_MAX_CHUNK;
    chunk_count = (total_len == 0u)
                      ? 1u
                      : (total_len + chunk_size - 1u) / chunk_size;
    for (i = 0u; i < chunk_count; i++) {
        junq_blind_msg reply;
        size_t offset = i * chunk_size;
        size_t len = (total_len == 0u) ? 0u : total_len - offset;
        size_t part;

        if (len > chunk_size) {
            len = chunk_size;
        }
        memset(&reply, 0, sizeof(reply));
        reply.op = JUNQ_BLIND_OP_COLUMN_DATA;
        reply.flags = (i + 1u < chunk_count) ? JUNQ_BLIND_FLAG_MORE : 0u;
        reply.request_id = msg->request_id;
        reply.column = msg->column;
        reply.generation_version = msg->generation_version;
        reply.total_len = (uint32_t)total_len;
        reply.chunk_index = (uint16_t)i;
        reply.chunk_count = (uint16_t)chunk_count;
        part = (total_len == 0u) ? 0u : len;
        status = junq_blind_send_proxy_msg(
            service, session, frame->seq + 1u + i, &reply,
            (part == 0u) ? NULL : data + offset, part, now_ms);
        if (status != JUNQ_OK) {
            free(data);
            return status;
        }
    }
    free(data);
    return JUNQ_OK;
}

junq_status junq_blind_service_on_frame(
    void *ctx, const junq_proxy_session_info *session,
    const junq_proxy_frame *frame, uint64_t now_ms)
{
    junq_blind_service *service = (junq_blind_service *)ctx;
    junq_blind_msg msg;
    const uint8_t *payload = NULL;
    size_t payload_len = 0u;
    junq_status status;

    if (service == NULL || session == NULL || frame == NULL) {
        return JUNQ_ERR_INVALID;
    }
    if (frame->type == (uint8_t)JUNQ_PROXY_FRAME_COVER) {
        return JUNQ_OK;
    }
    if (frame->type != (uint8_t)JUNQ_PROXY_FRAME_DATA ||
        frame->payload == NULL) {
        return JUNQ_ERR_INVALID;
    }
    status = junq_blind_msg_decode(frame->payload, frame->payload_len, &msg,
                                   &payload, &payload_len);
    if (status != JUNQ_OK) {
        return status;
    }
    switch (msg.op) {
    case JUNQ_BLIND_OP_PUT:
        return junq_blind_handle_put(service, session, frame, &msg, payload,
                                     payload_len, now_ms);
    case JUNQ_BLIND_OP_GET_COLUMN:
        if (payload_len != 0u) {
            return junq_blind_send_result(
                service, session, frame->seq, msg.request_id,
                JUNQ_BLIND_OP_ERROR, JUNQ_ERR_INVALID, now_ms);
        }
        return junq_blind_handle_get(service, session, frame, &msg, now_ms);
    default:
        return JUNQ_ERR_INVALID;
    }
}
