#include "junq/proxy.h"

#include <string.h>

#include "junq/crypto.h"

#define JUNQ_PROXY_OFF_MAGIC 0u
#define JUNQ_PROXY_OFF_VERSION 4u
#define JUNQ_PROXY_OFF_TYPE 5u
#define JUNQ_PROXY_OFF_FLAGS 6u
#define JUNQ_PROXY_OFF_RESERVED0 7u
#define JUNQ_PROXY_OFF_STREAM 8u
#define JUNQ_PROXY_OFF_SEQ 12u
#define JUNQ_PROXY_OFF_ACK 20u
#define JUNQ_PROXY_OFF_WINDOW 28u
#define JUNQ_PROXY_OFF_PAYLOAD_LEN 32u
#define JUNQ_PROXY_OFF_RESERVED1 34u

static void junq_proxy_wr16(uint8_t *out, uint16_t value)
{
    out[0] = (uint8_t)(value >> 8);
    out[1] = (uint8_t)value;
}

static uint16_t junq_proxy_rd16(const uint8_t *in)
{
    return (uint16_t)(((uint16_t)in[0] << 8) | (uint16_t)in[1]);
}

static void junq_proxy_wr32(uint8_t *out, uint32_t value)
{
    out[0] = (uint8_t)(value >> 24);
    out[1] = (uint8_t)(value >> 16);
    out[2] = (uint8_t)(value >> 8);
    out[3] = (uint8_t)value;
}

static uint32_t junq_proxy_rd32(const uint8_t *in)
{
    return ((uint32_t)in[0] << 24) | ((uint32_t)in[1] << 16) |
           ((uint32_t)in[2] << 8) | (uint32_t)in[3];
}

static void junq_proxy_wr64(uint8_t *out, uint64_t value)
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

static uint64_t junq_proxy_rd64(const uint8_t *in)
{
    return ((uint64_t)in[0] << 56) | ((uint64_t)in[1] << 48) |
           ((uint64_t)in[2] << 40) | ((uint64_t)in[3] << 32) |
           ((uint64_t)in[4] << 24) | ((uint64_t)in[5] << 16) |
           ((uint64_t)in[6] << 8) | (uint64_t)in[7];
}

static int junq_proxy_type_valid(uint8_t type)
{
    return type >= (uint8_t)JUNQ_PROXY_FRAME_OPEN &&
           type <= (uint8_t)JUNQ_PROXY_FRAME_COVER;
}

static int junq_proxy_target_type_valid(uint8_t type)
{
    return (type >= (uint8_t)JUNQ_PROXY_TARGET_CLIENT &&
            type <= (uint8_t)JUNQ_PROXY_TARGET_DIRECTORY) ||
           type == (uint8_t)JUNQ_PROXY_TARGET_CUSTOM;
}

static void junq_proxy_header_write(uint8_t *out,
                                    const junq_proxy_frame *frame)
{
    memset(out, 0, JUNQ_PROXY_HEADER_SIZE);
    out[JUNQ_PROXY_OFF_MAGIC] = (uint8_t)JUNQ_PROXY_MAGIC0;
    out[JUNQ_PROXY_OFF_MAGIC + 1u] = (uint8_t)JUNQ_PROXY_MAGIC1;
    out[JUNQ_PROXY_OFF_MAGIC + 2u] = (uint8_t)JUNQ_PROXY_MAGIC2;
    out[JUNQ_PROXY_OFF_MAGIC + 3u] = (uint8_t)JUNQ_PROXY_MAGIC3;
    out[JUNQ_PROXY_OFF_VERSION] = JUNQ_PROXY_VERSION;
    out[JUNQ_PROXY_OFF_TYPE] = frame->type;
    out[JUNQ_PROXY_OFF_FLAGS] = frame->flags;
    junq_proxy_wr32(out + JUNQ_PROXY_OFF_STREAM, frame->stream_id);
    junq_proxy_wr64(out + JUNQ_PROXY_OFF_SEQ, frame->seq);
    junq_proxy_wr64(out + JUNQ_PROXY_OFF_ACK, frame->ack);
    junq_proxy_wr32(out + JUNQ_PROXY_OFF_WINDOW, frame->window);
    junq_proxy_wr16(out + JUNQ_PROXY_OFF_PAYLOAD_LEN,
                    (uint16_t)frame->payload_len);
}

junq_status junq_proxy_frame_encode(const junq_proxy_frame *frame,
                                    uint8_t *out, size_t cap,
                                    size_t *out_len)
{
    size_t total;

    if (frame == NULL || out == NULL || out_len == NULL ||
        !junq_proxy_type_valid(frame->type) ||
        frame->payload_len > JUNQ_PROXY_MAX_PAYLOAD ||
        (frame->payload_len != 0u && frame->payload == NULL) ||
        frame->payload_len > 0xFFFFu) {
        return JUNQ_ERR_INVALID;
    }
    total = JUNQ_PROXY_HEADER_SIZE + frame->payload_len;
    if (cap < total) {
        return JUNQ_ERR_LIMIT;
    }
    junq_proxy_header_write(out, frame);
    if (frame->payload_len != 0u) {
        memcpy(out + JUNQ_PROXY_HEADER_SIZE, frame->payload,
               frame->payload_len);
    }
    *out_len = total;
    return JUNQ_OK;
}

junq_status junq_proxy_frame_encode_padded(const junq_proxy_frame *frame,
                                           uint8_t *out, size_t total_size,
                                           size_t *out_len)
{
    size_t base;
    junq_status status;

    if (frame == NULL || out == NULL || out_len == NULL ||
        !junq_proxy_type_valid(frame->type) ||
        frame->payload_len > JUNQ_PROXY_MAX_PAYLOAD ||
        (frame->payload_len != 0u && frame->payload == NULL)) {
        return JUNQ_ERR_INVALID;
    }
    base = JUNQ_PROXY_HEADER_SIZE + frame->payload_len;
    if (total_size < base || total_size > JUNQ_PROXY_FRAME_MAX) {
        return JUNQ_ERR_LIMIT;
    }
    status = junq_proxy_frame_encode(frame, out, total_size, out_len);
    if (status != JUNQ_OK) {
        return status;
    }
    if (total_size > base) {
        status = junq_random(out + base, total_size - base);
        if (status != JUNQ_OK) {
            return status;
        }
    }
    *out_len = total_size;
    return JUNQ_OK;
}

junq_status junq_proxy_frame_decode(const uint8_t *data, size_t len,
                                    junq_proxy_frame *out,
                                    size_t *out_consumed)
{
    uint16_t payload_len;
    size_t total;

    if (data == NULL || out == NULL || len < JUNQ_PROXY_HEADER_SIZE) {
        return JUNQ_ERR_INVALID;
    }
    if (data[JUNQ_PROXY_OFF_MAGIC] != (uint8_t)JUNQ_PROXY_MAGIC0 ||
        data[JUNQ_PROXY_OFF_MAGIC + 1u] != (uint8_t)JUNQ_PROXY_MAGIC1 ||
        data[JUNQ_PROXY_OFF_MAGIC + 2u] != (uint8_t)JUNQ_PROXY_MAGIC2 ||
        data[JUNQ_PROXY_OFF_MAGIC + 3u] != (uint8_t)JUNQ_PROXY_MAGIC3 ||
        data[JUNQ_PROXY_OFF_VERSION] != JUNQ_PROXY_VERSION ||
        data[JUNQ_PROXY_OFF_RESERVED0] != 0u ||
        data[JUNQ_PROXY_OFF_RESERVED1] != 0u ||
        data[JUNQ_PROXY_OFF_RESERVED1 + 1u] != 0u) {
        return JUNQ_ERR_INVALID;
    }
    if (!junq_proxy_type_valid(data[JUNQ_PROXY_OFF_TYPE])) {
        return JUNQ_ERR_INVALID;
    }
    payload_len = junq_proxy_rd16(data + JUNQ_PROXY_OFF_PAYLOAD_LEN);
    if (payload_len > JUNQ_PROXY_MAX_PAYLOAD) {
        return JUNQ_ERR_LIMIT;
    }
    total = JUNQ_PROXY_HEADER_SIZE + (size_t)payload_len;
    if (len < total) {
        return JUNQ_ERR_INVALID;
    }
    memset(out, 0, sizeof(*out));
    out->type = data[JUNQ_PROXY_OFF_TYPE];
    out->flags = data[JUNQ_PROXY_OFF_FLAGS];
    out->stream_id = junq_proxy_rd32(data + JUNQ_PROXY_OFF_STREAM);
    out->seq = junq_proxy_rd64(data + JUNQ_PROXY_OFF_SEQ);
    out->ack = junq_proxy_rd64(data + JUNQ_PROXY_OFF_ACK);
    out->window = junq_proxy_rd32(data + JUNQ_PROXY_OFF_WINDOW);
    out->payload_len = payload_len;
    out->payload = (payload_len != 0u) ? data + JUNQ_PROXY_HEADER_SIZE : NULL;
    if (out_consumed != NULL) {
        *out_consumed = total;
    }
    return JUNQ_OK;
}

junq_status junq_proxy_cover_encode(uint8_t *out, size_t total_size,
                                    size_t *out_len)
{
    junq_proxy_frame frame;
    uint8_t random_bytes[12];
    junq_status status;

    if (out == NULL || out_len == NULL ||
        total_size < JUNQ_PROXY_HEADER_SIZE ||
        total_size > JUNQ_PROXY_FRAME_MAX) {
        return JUNQ_ERR_INVALID;
    }
    status = junq_random(random_bytes, sizeof(random_bytes));
    if (status != JUNQ_OK) {
        return status;
    }
    memset(&frame, 0, sizeof(frame));
    frame.type = JUNQ_PROXY_FRAME_COVER;
    frame.stream_id = junq_proxy_rd32(random_bytes);
    frame.seq = ((uint64_t)junq_proxy_rd32(random_bytes + 4u) << 32) |
                junq_proxy_rd32(random_bytes + 8u);
    frame.window = junq_proxy_rd32(random_bytes + 1u);
    frame.payload_len = total_size - JUNQ_PROXY_HEADER_SIZE;
    if (frame.payload_len != 0u) {
        uint8_t random_payload[JUNQ_PROXY_MAX_PAYLOAD];

        status = junq_random(random_payload, frame.payload_len);
        if (status != JUNQ_OK) {
            return status;
        }
        frame.payload = random_payload;
        status = junq_proxy_frame_encode_padded(&frame, out, total_size,
                                                out_len);
        memset(random_payload, 0, sizeof(random_payload));
        return status;
    }
    return junq_proxy_frame_encode_padded(&frame, out, total_size, out_len);
}

junq_status junq_proxy_target_encode(const junq_proxy_target *target,
                                     uint8_t *out, size_t cap,
                                     size_t *out_len)
{
    size_t total;

    if (target == NULL || out == NULL || out_len == NULL ||
        !junq_proxy_target_type_valid(target->type) ||
        target->capability_len > JUNQ_PROXY_CAPABILITY_MAX) {
        return JUNQ_ERR_INVALID;
    }
    total = 4u + JUNQ_PROXY_FEDERATION_ID_SIZE +
            JUNQ_PROXY_TARGET_ID_SIZE + (size_t)target->capability_len;
    if (cap < total) {
        return JUNQ_ERR_LIMIT;
    }
    memset(out, 0, 4u);
    out[0] = target->type;
    junq_proxy_wr16(out + 2u, target->capability_len);
    memcpy(out + 4u, target->federation_id,
           JUNQ_PROXY_FEDERATION_ID_SIZE);
    memcpy(out + 4u + JUNQ_PROXY_FEDERATION_ID_SIZE, target->target_id,
           JUNQ_PROXY_TARGET_ID_SIZE);
    if (target->capability_len != 0u) {
        memcpy(out + 4u + JUNQ_PROXY_FEDERATION_ID_SIZE +
                   JUNQ_PROXY_TARGET_ID_SIZE,
               target->capability, target->capability_len);
    }
    *out_len = total;
    return JUNQ_OK;
}

junq_status junq_proxy_target_decode(const uint8_t *data, size_t len,
                                     junq_proxy_target *out)
{
    uint16_t cap_len = 0u;
    size_t base = 4u + JUNQ_PROXY_FEDERATION_ID_SIZE +
                  JUNQ_PROXY_TARGET_ID_SIZE;

    if (data == NULL || out == NULL || len < base) {
        return JUNQ_ERR_INVALID;
    }
    if (!junq_proxy_target_type_valid(data[0]) || data[1] != 0u) {
        return JUNQ_ERR_INVALID;
    }
    cap_len = junq_proxy_rd16(data + 2u);
    if (cap_len > JUNQ_PROXY_CAPABILITY_MAX ||
        len != base + (size_t)cap_len) {
        return JUNQ_ERR_INVALID;
    }
    memset(out, 0, sizeof(*out));
    out->type = data[0];
    memcpy(out->federation_id, data + 4u, JUNQ_PROXY_FEDERATION_ID_SIZE);
    memcpy(out->target_id, data + 4u + JUNQ_PROXY_FEDERATION_ID_SIZE,
           JUNQ_PROXY_TARGET_ID_SIZE);
    out->capability_len = cap_len;
    if (cap_len != 0u) {
        memcpy(out->capability, data + base, cap_len);
    }
    return JUNQ_OK;
}

junq_status junq_proxy_open_session(const junq_proxy_frame *frame,
                                    junq_proxy_session_info *out)
{
    if (frame == NULL || out == NULL ||
        frame->type != (uint8_t)JUNQ_PROXY_FRAME_OPEN ||
        frame->payload == NULL || frame->payload_len == 0u) {
        return JUNQ_ERR_INVALID;
    }
    memset(out, 0, sizeof(*out));
    out->stream_id = frame->stream_id;
    return junq_proxy_target_decode(frame->payload, frame->payload_len,
                                    &out->target);
}

void junq_proxy_registry_init(junq_proxy_registry *registry)
{
    if (registry != NULL) {
        memset(registry, 0, sizeof(*registry));
    }
}

static int junq_proxy_target_equal(const junq_proxy_target *a,
                                   const junq_proxy_target *b)
{
    return a->type == b->type &&
           memcmp(a->federation_id, b->federation_id,
                  JUNQ_PROXY_FEDERATION_ID_SIZE) == 0 &&
           memcmp(a->target_id, b->target_id,
                  JUNQ_PROXY_TARGET_ID_SIZE) == 0;
}

junq_status junq_proxy_registry_add(junq_proxy_registry *registry,
                                    const junq_proxy_target *target,
                                    junq_proxy_origin_fn handler, void *ctx)
{
    size_t i;
    size_t free_slot = JUNQ_PROXY_MAX_ORIGINS;

    if (registry == NULL || target == NULL || handler == NULL ||
        !junq_proxy_target_type_valid(target->type) ||
        target->capability_len > JUNQ_PROXY_CAPABILITY_MAX) {
        return JUNQ_ERR_INVALID;
    }
    for (i = 0u; i < JUNQ_PROXY_MAX_ORIGINS; i++) {
        if (registry->origins[i].used) {
            if (junq_proxy_target_equal(&registry->origins[i].target,
                                        target)) {
                return JUNQ_ERR_STATE;
            }
        } else if (free_slot == JUNQ_PROXY_MAX_ORIGINS) {
            free_slot = i;
        }
    }
    if (free_slot == JUNQ_PROXY_MAX_ORIGINS) {
        return JUNQ_ERR_LIMIT;
    }
    registry->origins[free_slot].used = 1;
    registry->origins[free_slot].target = *target;
    registry->origins[free_slot].handler = handler;
    registry->origins[free_slot].ctx = ctx;
    return JUNQ_OK;
}

junq_status junq_proxy_registry_remove(junq_proxy_registry *registry,
                                       const junq_proxy_target *target)
{
    size_t i;

    if (registry == NULL || target == NULL) {
        return JUNQ_ERR_INVALID;
    }
    for (i = 0u; i < JUNQ_PROXY_MAX_ORIGINS; i++) {
        if (registry->origins[i].used &&
            junq_proxy_target_equal(&registry->origins[i].target, target)) {
            memset(&registry->origins[i], 0,
                   sizeof(registry->origins[i]));
            return JUNQ_OK;
        }
    }
    return JUNQ_ERR_NOT_FOUND;
}

junq_status junq_proxy_registry_dispatch(junq_proxy_registry *registry,
                                         const junq_proxy_session_info *session,
                                         const junq_proxy_frame *frame,
                                         uint64_t now_ms)
{
    size_t i;

    if (registry == NULL || session == NULL || frame == NULL ||
        !junq_proxy_type_valid(frame->type)) {
        return JUNQ_ERR_INVALID;
    }
    if (frame->type == (uint8_t)JUNQ_PROXY_FRAME_COVER) {
        return JUNQ_OK;
    }
    for (i = 0u; i < JUNQ_PROXY_MAX_ORIGINS; i++) {
        if (registry->origins[i].used &&
            junq_proxy_target_equal(&registry->origins[i].target,
                                    &session->target)) {
            return registry->origins[i].handler(
                registry->origins[i].ctx, session, frame, now_ms);
        }
    }
    return JUNQ_ERR_NOT_FOUND;
}

static uint64_t junq_proxy_cover_jitter(uint64_t jitter_ms)
{
    uint8_t bytes[8];
    uint64_t value = 0u;
    size_t i;

    if (jitter_ms == 0u) {
        return 0u;
    }
    if (junq_random(bytes, sizeof(bytes)) != JUNQ_OK) {
        return 0u;
    }
    for (i = 0u; i < sizeof(bytes); i++) {
        value = (value << 8) | bytes[i];
    }
    if (jitter_ms == UINT64_MAX) {
        return value;
    }
    return value % (jitter_ms + 1u);
}

junq_status junq_proxy_cover_init(junq_proxy_cover *cover,
                                  const junq_proxy_cover_config *config)
{
    if (cover == NULL || config == NULL || config->send == NULL ||
        config->frame_size < JUNQ_PROXY_HEADER_SIZE ||
        config->frame_size > JUNQ_PROXY_FRAME_MAX ||
        config->interval_ms == 0u) {
        return JUNQ_ERR_INVALID;
    }
    memset(cover, 0, sizeof(*cover));
    cover->send = config->send;
    cover->ctx = config->ctx;
    cover->frame_size = config->frame_size;
    cover->interval_ms = config->interval_ms;
    cover->jitter_ms = config->jitter_ms;
    return JUNQ_OK;
}

junq_status junq_proxy_cover_tick(junq_proxy_cover *cover, uint64_t now_ms)
{
    uint8_t frame[JUNQ_PROXY_FRAME_MAX];
    size_t frame_len = 0u;
    junq_status status;

    if (cover == NULL || cover->send == NULL ||
        cover->frame_size < JUNQ_PROXY_HEADER_SIZE ||
        cover->frame_size > JUNQ_PROXY_FRAME_MAX ||
        cover->interval_ms == 0u) {
        return JUNQ_ERR_INVALID;
    }
    if (cover->next_due_ms == 0u) {
        cover->next_due_ms = now_ms + cover->interval_ms;
        return JUNQ_OK;
    }
    if (now_ms < cover->next_due_ms) {
        return JUNQ_OK;
    }
    status = junq_proxy_cover_encode(frame, cover->frame_size, &frame_len);
    if (status == JUNQ_OK) {
        status = cover->send(cover->ctx, frame, frame_len, now_ms);
    }
    if (status == JUNQ_OK) {
        cover->sent++;
    }
    cover->next_due_ms =
        now_ms + cover->interval_ms +
        junq_proxy_cover_jitter(cover->jitter_ms);
    return status;
}

uint64_t junq_proxy_cover_sent(const junq_proxy_cover *cover)
{
    return (cover != NULL) ? cover->sent : 0u;
}
