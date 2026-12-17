#include "junq/seed_history.h"

#include <stdlib.h>
#include <string.h>

static void junq_seed_history_wr32(uint8_t *out, uint32_t value)
{
    out[0] = (uint8_t)(value >> 24);
    out[1] = (uint8_t)(value >> 16);
    out[2] = (uint8_t)(value >> 8);
    out[3] = (uint8_t)value;
}

static uint32_t junq_seed_history_rd32(const uint8_t *in)
{
    return ((uint32_t)in[0] << 24) | ((uint32_t)in[1] << 16) |
           ((uint32_t)in[2] << 8) | (uint32_t)in[3];
}

static void junq_seed_history_wr64(uint8_t *out, uint64_t value)
{
    out[0] = (uint8_t)(value >> 56);
    out[1] = (uint8_t)(value >> 48);
    out[2] = (uint8_t)(value >> 40);
    out[3] = (uint8_t)(value >> 32);
    out[4] = (uint8_t)(value >> 24);
    out[5] = (uint8_t)(value >> 16);
    out[6] = (uint8_t)(value >> 8);
    out[7] = (uint8_t)value;
}

static uint64_t junq_seed_history_rd64(const uint8_t *in)
{
    return ((uint64_t)in[0] << 56) | ((uint64_t)in[1] << 48) |
           ((uint64_t)in[2] << 40) | ((uint64_t)in[3] << 32) |
           ((uint64_t)in[4] << 24) | ((uint64_t)in[5] << 16) |
           ((uint64_t)in[6] << 8) | (uint64_t)in[7];
}

junq_status junq_seed_history_request_encode(
    const junq_seed_history_request *request,
    uint8_t out[JUNQ_SEED_HISTORY_REQ_SIZE])
{
    if (request == NULL || out == NULL ||
        (request->flags & ~JUNQ_SEED_HISTORY_REQ_FLAG_DELTA) != 0u) {
        return JUNQ_ERR_INVALID;
    }
    memset(out, 0, JUNQ_SEED_HISTORY_REQ_SIZE);
    out[0] = 'J';
    out[1] = 'H';
    out[2] = 'S';
    out[3] = '1';
    out[4] = request->flags;
    junq_seed_history_wr64(out + 8u, request->from_epoch);
    return JUNQ_OK;
}

junq_status junq_seed_history_request_decode(
    const uint8_t data[JUNQ_SEED_HISTORY_REQ_SIZE],
    junq_seed_history_request *out)
{
    if (data == NULL || out == NULL || data[0] != 'J' || data[1] != 'H' ||
        data[2] != 'S' || data[3] != '1' || data[5] != 0u ||
        data[6] != 0u || data[7] != 0u ||
        (data[4] & ~JUNQ_SEED_HISTORY_REQ_FLAG_DELTA) != 0u) {
        return JUNQ_ERR_INVALID;
    }
    memset(out, 0, sizeof(*out));
    out->flags = data[4];
    out->from_epoch = junq_seed_history_rd64(data + 8u);
    return JUNQ_OK;
}

junq_status junq_seed_history_response_encode(
    const junq_seedchain_entry *entries, size_t entry_count,
    const junq_seedchain_checkpoint *checkpoint, uint8_t *out, size_t cap,
    size_t *out_len)
{
    size_t checkpoint_len;
    size_t total;
    size_t pos = 0u;
    size_t i;
    junq_status status;

    if (checkpoint == NULL || out == NULL || out_len == NULL ||
        (entries == NULL && entry_count != 0u) ||
        entry_count > UINT32_MAX ||
        checkpoint->signer_count > JUNQ_SEEDCHAIN_MAX_SIGNERS) {
        return JUNQ_ERR_INVALID;
    }
    checkpoint_len = JUNQ_SEEDCHAIN_CP_HEADER_SIZE +
                     (size_t)checkpoint->signer_count *
                         JUNQ_SEEDCHAIN_SIGNER_WIRE_SIZE;
    if (entry_count > (SIZE_MAX - JUNQ_SEED_HISTORY_RESP_HEADER_SIZE) /
                          JUNQ_SEED_HISTORY_ENTRY_WIRE_SIZE) {
        return JUNQ_ERR_LIMIT;
    }
    total = JUNQ_SEED_HISTORY_RESP_HEADER_SIZE +
            entry_count * JUNQ_SEED_HISTORY_ENTRY_WIRE_SIZE + checkpoint_len;
    if (cap < total) {
        return JUNQ_ERR_LIMIT;
    }
    memset(out, 0, JUNQ_SEED_HISTORY_RESP_HEADER_SIZE);
    out[0] = 'J';
    out[1] = 'H';
    out[2] = 'R';
    out[3] = '1';
    out[4] = JUNQ_SEED_HISTORY_RESP_FLAG_CHECKPOINT;
    junq_seed_history_wr32(out + 8u, (uint32_t)entry_count);
    junq_seed_history_wr32(out + 12u, (uint32_t)checkpoint_len);
    pos = JUNQ_SEED_HISTORY_RESP_HEADER_SIZE;
    for (i = 0u; i < entry_count; i++) {
        junq_seed_history_wr64(out + pos, entries[i].epoch);
        pos += 8u;
        memcpy(out + pos, entries[i].seed, JUNQ_HASH_SIZE);
        pos += JUNQ_HASH_SIZE;
        memcpy(out + pos, entries[i].prev_hash, JUNQ_HASH_SIZE);
        pos += JUNQ_HASH_SIZE;
        memcpy(out + pos, entries[i].hash, JUNQ_HASH_SIZE);
        pos += JUNQ_HASH_SIZE;
    }
    status = junq_seedchain_checkpoint_encode(
        checkpoint, out + pos, total - pos, &checkpoint_len);
    if (status != JUNQ_OK) {
        return status;
    }
    *out_len = total;
    return JUNQ_OK;
}

junq_status junq_seed_history_response_decode(
    const uint8_t *data, size_t len, junq_seedchain_entry *out_entries,
    size_t entry_cap, size_t *out_count,
    junq_seedchain_checkpoint *out_checkpoint)
{
    uint32_t entry_count;
    uint32_t checkpoint_len;
    uint64_t expected;
    size_t pos;
    size_t i;

    if (data == NULL || out_count == NULL || out_checkpoint == NULL ||
        len < JUNQ_SEED_HISTORY_RESP_HEADER_SIZE || data[0] != 'J' ||
        data[1] != 'H' || data[2] != 'R' || data[3] != '1' ||
        data[4] != JUNQ_SEED_HISTORY_RESP_FLAG_CHECKPOINT ||
        data[5] != 0u || data[6] != 0u || data[7] != 0u) {
        return JUNQ_ERR_INVALID;
    }
    entry_count = junq_seed_history_rd32(data + 8u);
    checkpoint_len = junq_seed_history_rd32(data + 12u);
    if (checkpoint_len < JUNQ_SEEDCHAIN_CP_HEADER_SIZE) {
        return JUNQ_ERR_INVALID;
    }
    expected = (uint64_t)JUNQ_SEED_HISTORY_RESP_HEADER_SIZE +
               (uint64_t)entry_count *
                   JUNQ_SEED_HISTORY_ENTRY_WIRE_SIZE +
               (uint64_t)checkpoint_len;
    if ((uint64_t)len != expected) {
        return JUNQ_ERR_INVALID;
    }
    if ((size_t)entry_count > entry_cap ||
        (entry_count != 0u && out_entries == NULL)) {
        return JUNQ_ERR_LIMIT;
    }
    pos = JUNQ_SEED_HISTORY_RESP_HEADER_SIZE;
    for (i = 0u; i < (size_t)entry_count; i++) {
        memset(&out_entries[i], 0, sizeof(out_entries[i]));
        out_entries[i].epoch = junq_seed_history_rd64(data + pos);
        pos += 8u;
        memcpy(out_entries[i].seed, data + pos, JUNQ_HASH_SIZE);
        pos += JUNQ_HASH_SIZE;
        memcpy(out_entries[i].prev_hash, data + pos, JUNQ_HASH_SIZE);
        pos += JUNQ_HASH_SIZE;
        memcpy(out_entries[i].hash, data + pos, JUNQ_HASH_SIZE);
        pos += JUNQ_HASH_SIZE;
    }
    if (junq_seedchain_checkpoint_decode(data + pos, checkpoint_len,
                                         out_checkpoint) != JUNQ_OK) {
        return JUNQ_ERR_INVALID;
    }
    *out_count = entry_count;
    return JUNQ_OK;
}

junq_status junq_seed_history_init(junq_seed_history *service,
                                   const junq_seed_history_config *config)
{
    if (service == NULL || config == NULL || config->beacon == NULL ||
        config->identity == NULL || config->node_id == NULL ||
        junq_node_id_is_zero(config->node_id) ||
        !junq_identity_is_complete(config->identity) ||
        config->send == NULL) {
        return JUNQ_ERR_INVALID;
    }
    memset(service, 0, sizeof(*service));
    service->beacon = config->beacon;
    service->identity = config->identity;
    service->node_id = *config->node_id;
    service->send = config->send;
    service->ctx = config->ctx;
    return JUNQ_OK;
}

static junq_status junq_seed_history_send_response(
    const junq_seed_history *service, const junq_proxy_session_info *session,
    uint64_t request_seq, const uint8_t *response, size_t response_len,
    uint64_t now_ms)
{
    uint8_t frame_buf[JUNQ_PROXY_FRAME_MAX];
    size_t offset = 0u;
    uint32_t chunk_index = 0u;

    while (offset < response_len) {
        junq_proxy_frame frame;
        size_t chunk = response_len - offset;
        size_t frame_len = 0u;
        junq_status status;

        if (chunk > JUNQ_PROXY_MAX_PAYLOAD) {
            chunk = JUNQ_PROXY_MAX_PAYLOAD;
        }
        memset(&frame, 0, sizeof(frame));
        frame.type = JUNQ_PROXY_FRAME_DATA;
        frame.flags = (offset + chunk < response_len)
                          ? JUNQ_PROXY_FRAME_FLAG_MORE
                          : 0u;
        frame.stream_id = session->stream_id;
        frame.seq = request_seq + 1u + chunk_index;
        frame.payload = response + offset;
        frame.payload_len = chunk;
        status = junq_proxy_frame_encode_padded(
            &frame, frame_buf, sizeof(frame_buf), &frame_len);
        if (status != JUNQ_OK) {
            return status;
        }
        status = service->send(service->ctx, session, frame_buf, frame_len,
                               now_ms);
        if (status != JUNQ_OK) {
            return status;
        }
        offset += chunk;
        chunk_index++;
    }
    return JUNQ_OK;
}

junq_status junq_seed_history_on_frame(
    void *ctx, const junq_proxy_session_info *session,
    const junq_proxy_frame *frame, uint64_t now_ms)
{
    const junq_seed_history *service = (const junq_seed_history *)ctx;
    junq_seed_history_request request;
    junq_seedchain_checkpoint checkpoint;
    junq_seedchain_entry *entries = NULL;
    junq_seedchain_entry head;
    uint8_t *response = NULL;
    size_t history_count;
    size_t count = 0u;
    size_t i;
    size_t response_len = 0u;
    size_t checkpoint_len;
    size_t cap;
    junq_status status;

    if (service == NULL || session == NULL || frame == NULL ||
        service->beacon == NULL || service->identity == NULL ||
        service->send == NULL) {
        return JUNQ_ERR_INVALID;
    }
    if (frame->type == (uint8_t)JUNQ_PROXY_FRAME_COVER) {
        return JUNQ_OK;
    }
    if (frame->type != (uint8_t)JUNQ_PROXY_FRAME_DATA ||
        frame->payload == NULL ||
        frame->payload_len != JUNQ_SEED_HISTORY_REQ_SIZE) {
        return JUNQ_ERR_INVALID;
    }
    if (junq_seed_history_request_decode(frame->payload, &request) !=
        JUNQ_OK) {
        return JUNQ_ERR_INVALID;
    }
    history_count = junq_beacon_history_count(service->beacon);
    if (history_count == 0u) {
        return JUNQ_ERR_NOT_FOUND;
    }
    if (junq_beacon_chain_head(service->beacon, &head) != JUNQ_OK) {
        return JUNQ_ERR_NOT_FOUND;
    }
    for (i = 0u; i < history_count; i++) {
        junq_seedchain_entry entry;

        if (junq_beacon_history_entry(service->beacon, i, &entry) !=
            JUNQ_OK) {
            return JUNQ_ERR_STATE;
        }
        if (entry.epoch > request.from_epoch) {
            count++;
        }
    }
    if (count != 0u) {
        entries = (junq_seedchain_entry *)calloc(count, sizeof(*entries));
        if (entries == NULL) {
            return JUNQ_ERR_NOMEM;
        }
    }
    count = 0u;
    for (i = 0u; i < history_count; i++) {
        junq_seedchain_entry entry;

        if (junq_beacon_history_entry(service->beacon, i, &entry) !=
            JUNQ_OK) {
            free(entries);
            return JUNQ_ERR_STATE;
        }
        if (entry.epoch > request.from_epoch) {
            entries[count++] = entry;
        }
    }
    if (junq_seedchain_checkpoint_init(&checkpoint, head.epoch,
                                       head.hash) != JUNQ_OK) {
        free(entries);
        return JUNQ_ERR_STATE;
    }
    status = junq_seedchain_checkpoint_add_signer(
        &checkpoint, &service->node_id, service->identity);
    if (status != JUNQ_OK) {
        free(entries);
        return status;
    }
    checkpoint_len = JUNQ_SEEDCHAIN_CP_HEADER_SIZE +
                     (size_t)checkpoint.signer_count *
                         JUNQ_SEEDCHAIN_SIGNER_WIRE_SIZE;
    if (count > (SIZE_MAX - JUNQ_SEED_HISTORY_RESP_HEADER_SIZE -
                 checkpoint_len) /
                    JUNQ_SEED_HISTORY_ENTRY_WIRE_SIZE) {
        free(entries);
        return JUNQ_ERR_LIMIT;
    }
    cap = JUNQ_SEED_HISTORY_RESP_HEADER_SIZE +
          count * JUNQ_SEED_HISTORY_ENTRY_WIRE_SIZE + checkpoint_len;
    response = (uint8_t *)calloc(1u, cap);
    if (response == NULL) {
        free(entries);
        return JUNQ_ERR_NOMEM;
    }
    status = junq_seed_history_response_encode(
        entries, count, &checkpoint, response, cap, &response_len);
    free(entries);
    if (status != JUNQ_OK) {
        free(response);
        return status;
    }
    status = junq_seed_history_send_response(
        service, session, frame->seq, response, response_len, now_ms);
    free(response);
    return status;
}
