#include "junq/bs_sync_net.h"

#include <stdlib.h>
#include <string.h>

#define JUNQ_BS_SYNC_MSG_MAGIC0 'J'
#define JUNQ_BS_SYNC_MSG_MAGIC1 'S'
#define JUNQ_BS_SYNC_MSG_MAGIC2 'Y'
#define JUNQ_BS_SYNC_MSG_MAGIC3 '1'
#define JUNQ_BS_SYNC_MAX_CHUNKS 256u
#define JUNQ_BS_SYNC_MAX_REASM_BYTES (4u * 1024u * 1024u)

struct junq_bs_sync_responder {
    const junq_storage *storage;
    junq_bs_sync_send_fn send;
    void *ctx;
    uint32_t lease_hashes;
};

struct junq_bs_sync_client {
    junq_storage *storage;
    const junq_beacon *beacon;
    junq_bs_sync_send_fn send;
    void *ctx;
    uint32_t lease_hashes;
    uint32_t next_request_id;
    uint32_t request_id;
    uint32_t generation_version;
    uint32_t column;
    uint16_t expected_digest_chunks;
    uint16_t seen_digest_chunks;
    uint16_t expected_record_chunks;
    uint16_t seen_record_chunks;
    junq_bs_sync_client_state state;
    junq_status last_error;
    junq_bs_sync_stats stats;
    uint8_t *digest_buf;
    size_t digest_len;
    size_t digest_cap;
    uint8_t *record_buf;
    size_t record_len;
    size_t record_cap;
    size_t expected_record_len;
    uint8_t digest_seen[JUNQ_BS_SYNC_MAX_CHUNKS];
    uint16_t digest_seen_count;
    uint8_t *digest_reasm;
    uint32_t digest_total_len;
    uint8_t record_seen[JUNQ_BS_SYNC_MAX_CHUNKS];
    uint16_t record_seen_count;
    uint8_t *record_reasm;
    uint32_t record_total_len;
};

static void junq_bs_sync_net_wr16(uint8_t *out, uint16_t value)
{
    out[0] = (uint8_t)(value >> 8);
    out[1] = (uint8_t)value;
}

static uint16_t junq_bs_sync_net_rd16(const uint8_t *in)
{
    return (uint16_t)(((uint16_t)in[0] << 8) | (uint16_t)in[1]);
}

static void junq_bs_sync_net_wr32(uint8_t *out, uint32_t value)
{
    out[0] = (uint8_t)(value >> 24);
    out[1] = (uint8_t)(value >> 16);
    out[2] = (uint8_t)(value >> 8);
    out[3] = (uint8_t)value;
}

static uint32_t junq_bs_sync_net_rd32(const uint8_t *in)
{
    return ((uint32_t)in[0] << 24) | ((uint32_t)in[1] << 16) |
           ((uint32_t)in[2] << 8) | (uint32_t)in[3];
}

junq_status junq_bs_sync_msg_encode(const junq_bs_sync_msg *msg,
                                    const uint8_t *payload, size_t payload_len,
                                    uint8_t *out, size_t cap, size_t *out_len)
{
    size_t total;

    if (msg == NULL || out == NULL || out_len == NULL ||
        (payload == NULL && payload_len != 0u) ||
        payload_len > JUNQ_BS_SYNC_MAX_CHUNK ||
        msg->op < (uint8_t)JUNQ_BS_SYNC_OP_DIGEST_REQ ||
        msg->op > (uint8_t)JUNQ_BS_SYNC_OP_ERROR) {
        return JUNQ_ERR_INVALID;
    }
    total = JUNQ_BS_SYNC_MSG_HEADER_SIZE + payload_len;
    if (cap < total) {
        return JUNQ_ERR_LIMIT;
    }
    memset(out, 0, JUNQ_BS_SYNC_MSG_HEADER_SIZE);
    out[0] = (uint8_t)JUNQ_BS_SYNC_MSG_MAGIC0;
    out[1] = (uint8_t)JUNQ_BS_SYNC_MSG_MAGIC1;
    out[2] = (uint8_t)JUNQ_BS_SYNC_MSG_MAGIC2;
    out[3] = (uint8_t)JUNQ_BS_SYNC_MSG_MAGIC3;
    out[4] = msg->op;
    out[5] = msg->flags;
    junq_bs_sync_net_wr32(out + 8u, msg->request_id);
    junq_bs_sync_net_wr32(out + 12u, msg->generation_version);
    junq_bs_sync_net_wr32(out + 16u, msg->column);
    junq_bs_sync_net_wr32(out + 20u, msg->total_len);
    junq_bs_sync_net_wr16(out + 24u, msg->chunk_index);
    junq_bs_sync_net_wr16(out + 26u, msg->chunk_count);
    junq_bs_sync_net_wr32(out + 28u, (uint32_t)msg->result);
    if (payload_len != 0u) {
        memcpy(out + JUNQ_BS_SYNC_MSG_HEADER_SIZE, payload, payload_len);
    }
    *out_len = total;
    return JUNQ_OK;
}

junq_status junq_bs_sync_msg_decode(const uint8_t *data, size_t len,
                                    junq_bs_sync_msg *out_msg,
                                    const uint8_t **out_payload,
                                    size_t *out_payload_len)
{
    if (data == NULL || out_msg == NULL || out_payload == NULL ||
        out_payload_len == NULL || len < JUNQ_BS_SYNC_MSG_HEADER_SIZE ||
        data[0] != (uint8_t)JUNQ_BS_SYNC_MSG_MAGIC0 ||
        data[1] != (uint8_t)JUNQ_BS_SYNC_MSG_MAGIC1 ||
        data[2] != (uint8_t)JUNQ_BS_SYNC_MSG_MAGIC2 ||
        data[3] != (uint8_t)JUNQ_BS_SYNC_MSG_MAGIC3 ||
        data[6] != 0u || data[7] != 0u ||
        data[4] < (uint8_t)JUNQ_BS_SYNC_OP_DIGEST_REQ ||
        data[4] > (uint8_t)JUNQ_BS_SYNC_OP_ERROR) {
        return JUNQ_ERR_INVALID;
    }
    if (len - JUNQ_BS_SYNC_MSG_HEADER_SIZE > JUNQ_BS_SYNC_MAX_CHUNK) {
        return JUNQ_ERR_LIMIT;
    }
    memset(out_msg, 0, sizeof(*out_msg));
    out_msg->op = data[4];
    out_msg->flags = data[5];
    out_msg->request_id = junq_bs_sync_net_rd32(data + 8u);
    out_msg->generation_version = junq_bs_sync_net_rd32(data + 12u);
    out_msg->column = junq_bs_sync_net_rd32(data + 16u);
    out_msg->total_len = junq_bs_sync_net_rd32(data + 20u);
    out_msg->chunk_index = junq_bs_sync_net_rd16(data + 24u);
    out_msg->chunk_count = junq_bs_sync_net_rd16(data + 26u);
    out_msg->result = (int32_t)junq_bs_sync_net_rd32(data + 28u);
    *out_payload = data + JUNQ_BS_SYNC_MSG_HEADER_SIZE;
    *out_payload_len = len - JUNQ_BS_SYNC_MSG_HEADER_SIZE;
    return JUNQ_OK;
}

junq_bs_sync_responder *junq_bs_sync_responder_new(
    const junq_bs_sync_responder_config *config)
{
    junq_bs_sync_responder *responder;
    uint32_t lease;

    if (config == NULL || config->storage == NULL || config->send == NULL) {
        return NULL;
    }
    lease = (config->lease_hashes == 0u)
                ? JUNQ_BS_SYNC_DEFAULT_LEASE_HASHES
                : config->lease_hashes;
    if (lease > JUNQ_BS_SYNC_MAX_LEASE_HASHES) {
        return NULL;
    }
    responder = (junq_bs_sync_responder *)calloc(1u, sizeof(*responder));
    if (responder == NULL) {
        return NULL;
    }
    responder->storage = config->storage;
    responder->send = config->send;
    responder->ctx = config->ctx;
    responder->lease_hashes = lease;
    return responder;
}

void junq_bs_sync_responder_free(junq_bs_sync_responder *responder)
{
    if (responder != NULL) {
        free(responder);
    }
}

static junq_status junq_bs_sync_send_error(
    junq_bs_sync_responder *responder, const junq_bs_sync_msg *req,
    int32_t result, uint64_t now_ms)
{
    junq_bs_sync_msg msg;
    uint8_t buf[JUNQ_BS_SYNC_MSG_HEADER_SIZE];
    size_t len = 0u;
    junq_status status;

    memset(&msg, 0, sizeof(msg));
    msg.op = JUNQ_BS_SYNC_OP_ERROR;
    msg.request_id = req->request_id;
    msg.generation_version = req->generation_version;
    msg.column = req->column;
    msg.result = result;
    status = junq_bs_sync_msg_encode(&msg, NULL, 0u, buf, sizeof(buf), &len);
    if (status != JUNQ_OK) {
        return status;
    }
    return responder->send(responder->ctx, buf, len, now_ms);
}

static junq_status junq_bs_sync_send_chunks(
    junq_bs_sync_responder *responder, const junq_bs_sync_msg *req,
    uint8_t op, const uint8_t *data, size_t data_len, uint64_t now_ms)
{
    uint8_t payload[JUNQ_BS_SYNC_MAX_CHUNK];
    uint8_t msg_buf[JUNQ_PROXY_MAX_PAYLOAD];
    size_t chunk_count = (data_len == 0u)
                             ? 1u
                             : (data_len + JUNQ_BS_SYNC_MAX_CHUNK - 1u) /
                                   JUNQ_BS_SYNC_MAX_CHUNK;
    size_t i;

    for (i = 0u; i < chunk_count; i++) {
        size_t offset = i * JUNQ_BS_SYNC_MAX_CHUNK;
        size_t part = (data_len == 0u) ? 0u : data_len - offset;
        junq_bs_sync_msg msg;
        size_t msg_len = 0u;
        junq_status status;

        if (part > JUNQ_BS_SYNC_MAX_CHUNK) {
            part = JUNQ_BS_SYNC_MAX_CHUNK;
        }
        if (part != 0u) {
            memcpy(payload, data + offset, part);
        }
        memset(&msg, 0, sizeof(msg));
        msg.op = op;
        msg.flags = (i + 1u < chunk_count) ? JUNQ_BS_SYNC_FLAG_MORE : 0u;
        msg.request_id = req->request_id;
        msg.generation_version = req->generation_version;
        msg.column = req->column;
        msg.total_len = (uint32_t)data_len;
        msg.chunk_index = (uint16_t)i;
        msg.chunk_count = (uint16_t)chunk_count;
        status = junq_bs_sync_msg_encode(&msg, (part == 0u) ? NULL : payload,
                                         part, msg_buf, sizeof(msg_buf),
                                         &msg_len);
        if (status != JUNQ_OK) {
            return status;
        }
        status = responder->send(responder->ctx, msg_buf, msg_len, now_ms);
        if (status != JUNQ_OK) {
            return status;
        }
    }
    return JUNQ_OK;
}

static int junq_bs_sync_hash_in_column(const junq_storage *storage,
                                       uint32_t generation_version,
                                       uint32_t column, size_t count,
                                       uint32_t record_size,
                                       const uint8_t target[JUNQ_HASH_SIZE])
{
    uint8_t *record;
    size_t i;
    int found = 0;

    record = (uint8_t *)malloc(record_size);
    if (record == NULL) {
        return 0;
    }
    for (i = 0u; i < count; i++) {
        size_t len = 0u;
        uint8_t hash[JUNQ_HASH_SIZE];

        if (junq_storage_record_get(storage, generation_version, column, i,
                                    record, record_size, &len) != JUNQ_OK) {
            break;
        }
        if (junq_storage_record_hash(record, len, hash) == JUNQ_OK &&
            memcmp(hash, target, JUNQ_HASH_SIZE) == 0) {
            found = 1;
            break;
        }
    }
    junq_secure_zero(record, record_size);
    free(record);
    return found;
}

static junq_status junq_bs_sync_responder_on_digest(
    junq_bs_sync_responder *responder, const junq_bs_sync_msg *msg,
    size_t payload_len, uint64_t now_ms)
{
    junq_storage_params params;
    uint8_t *hashes = NULL;
    size_t count;
    size_t i;
    size_t record_size;
    junq_status status;

    if (payload_len != 0u) {
        return junq_bs_sync_send_error(responder, msg, JUNQ_ERR_INVALID,
                                       now_ms);
    }
    status = junq_storage_generation_params(responder->storage,
                                            msg->generation_version,
                                            &params);
    if (status != JUNQ_OK) {
        return junq_bs_sync_send_error(responder, msg, status, now_ms);
    }
    if (msg->column >= params.column_count) {
        return junq_bs_sync_send_error(responder, msg, JUNQ_ERR_INVALID,
                                       now_ms);
    }
    count = junq_storage_column_count(responder->storage,
                                      msg->generation_version, msg->column);
    record_size = params.record_size;
    if (count > SIZE_MAX / JUNQ_HASH_SIZE) {
        return junq_bs_sync_send_error(responder, msg, JUNQ_ERR_LIMIT,
                                       now_ms);
    }
    if (count != 0u) {
        hashes = (uint8_t *)calloc(count, JUNQ_HASH_SIZE);
        if (hashes == NULL) {
            return junq_bs_sync_send_error(responder, msg, JUNQ_ERR_NOMEM,
                                           now_ms);
        }
        for (i = 0u; i < count; i++) {
            uint8_t *record = (uint8_t *)malloc(record_size);
            size_t len = 0u;

            if (record == NULL ||
                junq_storage_record_get(responder->storage,
                                        msg->generation_version, msg->column,
                                        i, record, record_size, &len) !=
                    JUNQ_OK ||
                junq_storage_record_hash(record, len,
                                         hashes + i * JUNQ_HASH_SIZE) !=
                    JUNQ_OK) {
                free(record);
                free(hashes);
                return junq_bs_sync_send_error(responder, msg,
                                               JUNQ_ERR_STATE, now_ms);
            }
            free(record);
        }
    }
    status = junq_bs_sync_send_chunks(responder, msg,
                                      JUNQ_BS_SYNC_OP_DIGEST_RESP, hashes,
                                      count * JUNQ_HASH_SIZE, now_ms);
    free(hashes);
    return status;
}

static junq_status junq_bs_sync_responder_on_records(
    junq_bs_sync_responder *responder, const junq_bs_sync_msg *msg,
    const uint8_t *payload, size_t payload_len, uint64_t now_ms)
{
    junq_storage_params params;
    uint8_t *records = NULL;
    size_t hash_count;
    size_t total_records = 0u;
    size_t remote_count;
    size_t i;
    size_t j;
    junq_status status;

    if (payload_len == 0u || payload_len % JUNQ_HASH_SIZE != 0u ||
        payload_len / JUNQ_HASH_SIZE > responder->lease_hashes ||
        msg->chunk_count != 1u || msg->chunk_index != 0u ||
        msg->total_len != payload_len) {
        return junq_bs_sync_send_error(responder, msg, JUNQ_ERR_INVALID,
                                       now_ms);
    }
    status = junq_storage_generation_params(responder->storage,
                                            msg->generation_version,
                                            &params);
    if (status != JUNQ_OK) {
        return junq_bs_sync_send_error(responder, msg, status, now_ms);
    }
    if (msg->column >= params.column_count) {
        return junq_bs_sync_send_error(responder, msg, JUNQ_ERR_INVALID,
                                       now_ms);
    }
    hash_count = payload_len / JUNQ_HASH_SIZE;
    remote_count = junq_storage_column_count(responder->storage,
                                             msg->generation_version,
                                             msg->column);
    if (hash_count > SIZE_MAX / params.record_size) {
        return junq_bs_sync_send_error(responder, msg, JUNQ_ERR_LIMIT,
                                       now_ms);
    }
    records = (uint8_t *)calloc(hash_count, params.record_size);
    if (records == NULL) {
        return junq_bs_sync_send_error(responder, msg, JUNQ_ERR_NOMEM,
                                       now_ms);
    }
    for (i = 0u; i < hash_count; i++) {
        const uint8_t *want = payload + i * JUNQ_HASH_SIZE;

        for (j = 0u; j < remote_count; j++) {
            uint8_t *record = (uint8_t *)malloc(params.record_size);
            uint8_t hash[JUNQ_HASH_SIZE];
            size_t len = 0u;

            if (record == NULL) {
                free(records);
                return junq_bs_sync_send_error(responder, msg,
                                               JUNQ_ERR_NOMEM, now_ms);
            }
            if (junq_storage_record_get(responder->storage,
                                        msg->generation_version, msg->column,
                                        j, record, params.record_size,
                                        &len) != JUNQ_OK ||
                junq_storage_record_hash(record, len, hash) != JUNQ_OK) {
                free(record);
                break;
            }
            if (memcmp(hash, want, JUNQ_HASH_SIZE) == 0) {
                memcpy(records + total_records * params.record_size, record,
                       params.record_size);
                total_records++;
                free(record);
                break;
            }
            free(record);
        }
    }
    status = junq_bs_sync_send_chunks(
        responder, msg, JUNQ_BS_SYNC_OP_RECORD_DATA, records,
        total_records * params.record_size, now_ms);
    free(records);
    return status;
}

junq_status junq_bs_sync_responder_on_message(void *ctx, const uint8_t *msg,
                                              size_t len, uint64_t now_ms)
{
    junq_bs_sync_responder *responder = (junq_bs_sync_responder *)ctx;
    junq_bs_sync_msg parsed;
    const uint8_t *payload = NULL;
    size_t payload_len = 0u;
    junq_status status;

    if (responder == NULL || msg == NULL) {
        return JUNQ_ERR_INVALID;
    }
    status = junq_bs_sync_msg_decode(msg, len, &parsed, &payload,
                                     &payload_len);
    if (status != JUNQ_OK) {
        return status;
    }
    switch (parsed.op) {
    case JUNQ_BS_SYNC_OP_DIGEST_REQ:
        return junq_bs_sync_responder_on_digest(responder, &parsed,
                                                payload_len, now_ms);
    case JUNQ_BS_SYNC_OP_RECORD_REQ:
        return junq_bs_sync_responder_on_records(responder, &parsed, payload,
                                                 payload_len, now_ms);
    default:
        return JUNQ_ERR_INVALID;
    }
}

junq_bs_sync_client *junq_bs_sync_client_new(
    const junq_bs_sync_client_config *config)
{
    junq_bs_sync_client *client;
    uint32_t lease;

    if (config == NULL || config->storage == NULL || config->beacon == NULL ||
        config->send == NULL) {
        return NULL;
    }
    lease = (config->lease_hashes == 0u)
                ? JUNQ_BS_SYNC_DEFAULT_LEASE_HASHES
                : config->lease_hashes;
    if (lease > JUNQ_BS_SYNC_MAX_LEASE_HASHES) {
        return NULL;
    }
    client = (junq_bs_sync_client *)calloc(1u, sizeof(*client));
    if (client == NULL) {
        return NULL;
    }
    client->storage = config->storage;
    client->beacon = config->beacon;
    client->send = config->send;
    client->ctx = config->ctx;
    client->lease_hashes = lease;
    client->state = JUNQ_BS_SYNC_CLIENT_IDLE;
    client->last_error = JUNQ_OK;
    return client;
}

void junq_bs_sync_client_free(junq_bs_sync_client *client)
{
    if (client != NULL) {
        if (client->digest_buf != NULL) {
            junq_secure_zero(client->digest_buf, client->digest_cap);
            free(client->digest_buf);
        }
        if (client->record_buf != NULL) {
            junq_secure_zero(client->record_buf, client->record_cap);
            free(client->record_buf);
        }
        if (client->digest_reasm != NULL) {
            junq_secure_zero(client->digest_reasm, client->digest_total_len);
            free(client->digest_reasm);
        }
        if (client->record_reasm != NULL) {
            junq_secure_zero(client->record_reasm, client->record_total_len);
            free(client->record_reasm);
        }
        free(client);
    }
}

junq_status junq_bs_sync_client_start_column(junq_bs_sync_client *client,
                                             uint32_t generation_version,
                                             uint32_t column,
                                             uint64_t now_ms)
{
    junq_bs_sync_msg msg;
    uint8_t buf[JUNQ_BS_SYNC_MSG_HEADER_SIZE];
    size_t len = 0u;
    junq_status status;

    if (client == NULL) {
        return JUNQ_ERR_INVALID;
    }
    memset(&msg, 0, sizeof(msg));
    msg.op = JUNQ_BS_SYNC_OP_DIGEST_REQ;
    client->next_request_id++;
    if (client->next_request_id == 0u) {
        client->next_request_id++;
    }
    client->request_id = client->next_request_id;
    client->generation_version = generation_version;
    client->column = column;
    client->expected_digest_chunks = 0u;
    client->seen_digest_chunks = 0u;
    client->expected_record_chunks = 0u;
    client->seen_record_chunks = 0u;
    client->expected_record_len = 0u;
    client->digest_len = 0u;
    client->record_len = 0u;
    memset(client->digest_seen, 0, sizeof(client->digest_seen));
    client->digest_seen_count = 0u;
    if (client->digest_reasm != NULL) {
        junq_secure_zero(client->digest_reasm, client->digest_total_len);
        free(client->digest_reasm);
        client->digest_reasm = NULL;
    }
    client->digest_total_len = 0u;
    memset(client->record_seen, 0, sizeof(client->record_seen));
    client->record_seen_count = 0u;
    if (client->record_reasm != NULL) {
        junq_secure_zero(client->record_reasm, client->record_total_len);
        free(client->record_reasm);
        client->record_reasm = NULL;
    }
    client->record_total_len = 0u;
    client->last_error = JUNQ_OK;
    client->state = JUNQ_BS_SYNC_CLIENT_WAIT_DIGEST;
    msg.request_id = client->request_id;
    msg.generation_version = generation_version;
    msg.column = column;
    msg.chunk_count = 1u;
    status = junq_bs_sync_msg_encode(&msg, NULL, 0u, buf, sizeof(buf), &len);
    if (status != JUNQ_OK) {
        client->state = JUNQ_BS_SYNC_CLIENT_FAILED;
        client->last_error = status;
        return status;
    }
    status = client->send(client->ctx, buf, len, now_ms);
    if (status != JUNQ_OK) {
        client->state = JUNQ_BS_SYNC_CLIENT_FAILED;
        client->last_error = status;
    }
    return status;
}

static junq_status junq_bs_sync_client_send_request(
    junq_bs_sync_client *client, const uint8_t *payload, size_t payload_len,
    uint64_t now_ms)
{
    junq_bs_sync_msg msg;
    uint8_t buf[JUNQ_PROXY_MAX_PAYLOAD];
    size_t len = 0u;
    junq_status status;

    memset(&msg, 0, sizeof(msg));
    msg.op = JUNQ_BS_SYNC_OP_RECORD_REQ;
    msg.request_id = client->request_id;
    msg.generation_version = client->generation_version;
    msg.column = client->column;
    msg.total_len = (uint32_t)payload_len;
    msg.chunk_index = 0u;
    msg.chunk_count = 1u;
    status = junq_bs_sync_msg_encode(&msg, payload, payload_len, buf,
                                     sizeof(buf), &len);
    if (status != JUNQ_OK) {
        return status;
    }
    return client->send(client->ctx, buf, len, now_ms);
}

static junq_status junq_bs_sync_client_request_missing(
    junq_bs_sync_client *client, uint64_t now_ms)
{
    junq_storage_params params;
    uint8_t *missing;
    size_t hash_count;
    size_t missing_count = 0u;
    size_t i;
    junq_status status;

    status = junq_storage_generation_params(client->storage,
                                            client->generation_version,
                                            &params);
    if (status != JUNQ_OK) {
        return status;
    }
    if (client->digest_len % JUNQ_HASH_SIZE != 0u) {
        return JUNQ_ERR_INVALID;
    }
    hash_count = client->digest_len / JUNQ_HASH_SIZE;
    client->stats.remote_records += hash_count;
    missing = (uint8_t *)calloc(hash_count, JUNQ_HASH_SIZE);
    if (hash_count != 0u && missing == NULL) {
        return JUNQ_ERR_NOMEM;
    }
    for (i = 0u; i < hash_count; i++) {
        const uint8_t *hash = client->digest_buf + i * JUNQ_HASH_SIZE;
        size_t local_count;
        size_t remote_count;

        local_count = junq_storage_column_count(
            client->storage, client->generation_version, client->column);
        remote_count = local_count;
        (void)remote_count;
        if (missing_count >= client->lease_hashes) {
            continue;
        }
        if (!junq_bs_sync_hash_in_column(
                client->storage, client->generation_version, client->column,
                local_count, params.record_size, hash)) {
            memcpy(missing + missing_count * JUNQ_HASH_SIZE, hash,
                   JUNQ_HASH_SIZE);
            missing_count++;
        } else {
            client->stats.duplicates++;
        }
    }
    if (missing_count == 0u) {
        free(missing);
        client->state = JUNQ_BS_SYNC_CLIENT_DONE;
        return JUNQ_OK;
    }
    client->stats.missing += missing_count;
    client->expected_record_chunks = 0u;
    client->seen_record_chunks = 0u;
    client->record_len = 0u;
    client->state = JUNQ_BS_SYNC_CLIENT_WAIT_RECORDS;
    status = junq_bs_sync_client_send_request(
        client, missing, missing_count * JUNQ_HASH_SIZE, now_ms);
    free(missing);
    if (status != JUNQ_OK) {
        client->state = JUNQ_BS_SYNC_CLIENT_FAILED;
        client->last_error = status;
    }
    return status;
}

static junq_status junq_bs_sync_client_process_records(
    junq_bs_sync_client *client, uint64_t now_ms)
{
    junq_storage_params params;
    size_t offset = 0u;
    junq_status status;

    status = junq_storage_generation_params(client->storage,
                                            client->generation_version,
                                            &params);
    if (status != JUNQ_OK) {
        return status;
    }
    if (client->record_len != client->expected_record_len ||
        client->record_len % params.record_size != 0u) {
        return JUNQ_ERR_INVALID;
    }
    while (offset < client->record_len) {
        const uint8_t *record = client->record_buf + offset;
        junq_storage_record_info info;
        uint8_t seed_hour[JUNQ_HASH_SIZE];
        int fallback = 0;

        status = junq_storage_record_inspect(record, params.record_size,
                                             &info);
        if (status == JUNQ_OK) {
            status = junq_beacon_seed_for_epoch(
                client->beacon, info.pow_seed_epoch, seed_hour, &fallback);
            if (status != JUNQ_OK || fallback != 0) {
                status = JUNQ_ERR_POW;
            }
        }
        if (status == JUNQ_OK) {
            status = junq_storage_put(client->storage, client->column,
                                      record, params.record_size, seed_hour,
                                      now_ms);
        }
        if (status == JUNQ_OK) {
            client->stats.inserted++;
        } else {
            client->stats.rejected++;
        }
        offset += params.record_size;
    }
    return JUNQ_OK;
}

junq_status junq_bs_sync_client_on_message(junq_bs_sync_client *client,
                                           const uint8_t *msg, size_t len,
                                           uint64_t now_ms)
{
    junq_bs_sync_msg parsed;
    const uint8_t *payload = NULL;
    size_t payload_len = 0u;
    junq_status status;

    if (client == NULL || msg == NULL) {
        return JUNQ_ERR_INVALID;
    }
    status = junq_bs_sync_msg_decode(msg, len, &parsed, &payload,
                                     &payload_len);
    if (status != JUNQ_OK) {
        return status;
    }
    if (parsed.request_id != client->request_id) {
        return JUNQ_ERR_NOT_FOUND;
    }
    if (parsed.op == (uint8_t)JUNQ_BS_SYNC_OP_ERROR) {
        client->state = JUNQ_BS_SYNC_CLIENT_FAILED;
        client->last_error = (junq_status)parsed.result;
        if (client->last_error == JUNQ_OK) {
            client->last_error = JUNQ_ERR_STATE;
        }
        return client->last_error;
    }
    if (parsed.generation_version != client->generation_version ||
        parsed.column != client->column) {
        client->state = JUNQ_BS_SYNC_CLIENT_FAILED;
        client->last_error = JUNQ_ERR_INVALID;
        return JUNQ_ERR_INVALID;
    }
    if (client->state == JUNQ_BS_SYNC_CLIENT_WAIT_DIGEST &&
        parsed.op == (uint8_t)JUNQ_BS_SYNC_OP_DIGEST_RESP) {
        size_t offset;
        size_t expected_len;

        if (parsed.chunk_count == 0u ||
            parsed.chunk_count > JUNQ_BS_SYNC_MAX_CHUNKS ||
            parsed.chunk_index >= parsed.chunk_count ||
            (client->expected_digest_chunks != 0u &&
             client->expected_digest_chunks != parsed.chunk_count)) {
            client->state = JUNQ_BS_SYNC_CLIENT_FAILED;
            client->last_error = JUNQ_ERR_INVALID;
            return JUNQ_ERR_INVALID;
        }
        if (client->expected_digest_chunks == 0u) {
            client->expected_digest_chunks = parsed.chunk_count;
            client->digest_total_len = parsed.total_len;
            if (parsed.total_len > JUNQ_BS_SYNC_MAX_REASM_BYTES) {
                client->state = JUNQ_BS_SYNC_CLIENT_FAILED;
                client->last_error = JUNQ_ERR_LIMIT;
                return JUNQ_ERR_LIMIT;
            }
            if (parsed.total_len != 0u) {
                client->digest_reasm =
                    (uint8_t *)calloc(1u, parsed.total_len);
                if (client->digest_reasm == NULL) {
                    client->state = JUNQ_BS_SYNC_CLIENT_FAILED;
                    client->last_error = JUNQ_ERR_NOMEM;
                    return JUNQ_ERR_NOMEM;
                }
            }
        } else if (parsed.total_len != client->digest_total_len) {
            client->state = JUNQ_BS_SYNC_CLIENT_FAILED;
            client->last_error = JUNQ_ERR_INVALID;
            return JUNQ_ERR_INVALID;
        }
        offset = (size_t)parsed.chunk_index * JUNQ_BS_SYNC_MAX_CHUNK;
        expected_len = (offset >= client->digest_total_len)
                           ? 0u
                           : client->digest_total_len - offset;
        if (expected_len > JUNQ_BS_SYNC_MAX_CHUNK) {
            expected_len = JUNQ_BS_SYNC_MAX_CHUNK;
        }
        if (payload_len != expected_len) {
            client->state = JUNQ_BS_SYNC_CLIENT_FAILED;
            client->last_error = JUNQ_ERR_INVALID;
            return JUNQ_ERR_INVALID;
        }
        if (!client->digest_seen[parsed.chunk_index]) {
            if (payload_len != 0u) {
                memcpy(client->digest_reasm + offset, payload, payload_len);
            }
            client->digest_seen[parsed.chunk_index] = 1u;
            client->digest_seen_count++;
        }
        if (client->digest_seen_count != client->expected_digest_chunks) {
            return JUNQ_OK;
        }
        if (client->digest_buf != NULL) {
            junq_secure_zero(client->digest_buf, client->digest_cap);
            free(client->digest_buf);
        }
        client->digest_buf = client->digest_reasm;
        client->digest_len = client->digest_total_len;
        client->digest_cap = client->digest_total_len;
        client->digest_reasm = NULL;
        memset(client->digest_seen, 0, sizeof(client->digest_seen));
        client->digest_seen_count = 0u;
        status = junq_bs_sync_client_request_missing(client, now_ms);
        if (status != JUNQ_OK) {
            client->state = JUNQ_BS_SYNC_CLIENT_FAILED;
            client->last_error = status;
        }
        return status;
    }
    if (client->state == JUNQ_BS_SYNC_CLIENT_WAIT_RECORDS &&
        parsed.op == (uint8_t)JUNQ_BS_SYNC_OP_RECORD_DATA) {
        size_t offset;
        size_t expected_len;

        if (parsed.chunk_count == 0u ||
            parsed.chunk_count > JUNQ_BS_SYNC_MAX_CHUNKS ||
            parsed.chunk_index >= parsed.chunk_count ||
            (client->expected_record_chunks != 0u &&
             client->expected_record_chunks != parsed.chunk_count)) {
            client->state = JUNQ_BS_SYNC_CLIENT_FAILED;
            client->last_error = JUNQ_ERR_INVALID;
            return JUNQ_ERR_INVALID;
        }
        if (client->expected_record_chunks == 0u) {
            client->expected_record_chunks = parsed.chunk_count;
            client->expected_record_len = parsed.total_len;
            if (parsed.total_len > JUNQ_BS_SYNC_MAX_REASM_BYTES) {
                client->state = JUNQ_BS_SYNC_CLIENT_FAILED;
                client->last_error = JUNQ_ERR_LIMIT;
                return JUNQ_ERR_LIMIT;
            }
            if (parsed.total_len != 0u) {
                client->record_reasm =
                    (uint8_t *)calloc(1u, parsed.total_len);
                if (client->record_reasm == NULL) {
                    client->state = JUNQ_BS_SYNC_CLIENT_FAILED;
                    client->last_error = JUNQ_ERR_NOMEM;
                    return JUNQ_ERR_NOMEM;
                }
            }
        } else if (parsed.total_len != client->expected_record_len) {
            client->state = JUNQ_BS_SYNC_CLIENT_FAILED;
            client->last_error = JUNQ_ERR_INVALID;
            return JUNQ_ERR_INVALID;
        }
        offset = (size_t)parsed.chunk_index * JUNQ_BS_SYNC_MAX_CHUNK;
        expected_len = (offset >= client->expected_record_len)
                           ? 0u
                           : client->expected_record_len - offset;
        if (expected_len > JUNQ_BS_SYNC_MAX_CHUNK) {
            expected_len = JUNQ_BS_SYNC_MAX_CHUNK;
        }
        if (payload_len != expected_len) {
            client->state = JUNQ_BS_SYNC_CLIENT_FAILED;
            client->last_error = JUNQ_ERR_INVALID;
            return JUNQ_ERR_INVALID;
        }
        if (!client->record_seen[parsed.chunk_index]) {
            if (payload_len != 0u) {
                memcpy(client->record_reasm + offset, payload, payload_len);
            }
            client->record_seen[parsed.chunk_index] = 1u;
            client->record_seen_count++;
        }
        if (client->record_seen_count != client->expected_record_chunks) {
            return JUNQ_OK;
        }
        if (client->record_buf != NULL) {
            junq_secure_zero(client->record_buf, client->record_cap);
            free(client->record_buf);
        }
        client->record_buf = client->record_reasm;
        client->record_len = client->expected_record_len;
        client->record_cap = client->expected_record_len;
        client->record_reasm = NULL;
        memset(client->record_seen, 0, sizeof(client->record_seen));
        client->record_seen_count = 0u;
        status = junq_bs_sync_client_process_records(client, now_ms);
        if (status != JUNQ_OK) {
            client->state = JUNQ_BS_SYNC_CLIENT_FAILED;
            client->last_error = status;
            return status;
        }
        client->state = JUNQ_BS_SYNC_CLIENT_DONE;
        return JUNQ_OK;
    }
    return JUNQ_ERR_INVALID;
}

junq_bs_sync_client_state junq_bs_sync_client_state_get(
    const junq_bs_sync_client *client)
{
    return (client != NULL) ? client->state : JUNQ_BS_SYNC_CLIENT_FAILED;
}

junq_status junq_bs_sync_client_last_error(
    const junq_bs_sync_client *client)
{
    return (client != NULL) ? client->last_error : JUNQ_ERR_INVALID;
}

const junq_bs_sync_stats *junq_bs_sync_client_stats_get(
    const junq_bs_sync_client *client)
{
    return (client != NULL) ? &client->stats : NULL;
}
