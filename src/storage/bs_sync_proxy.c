#include "junq/bs_sync_proxy.h"

#include <stdlib.h>
#include <string.h>

static junq_status junq_bs_sync_proxy_send_message(
    void *ctx, const uint8_t *msg, size_t len, uint64_t now_ms)
{
    junq_bs_sync_proxy *proxy = (junq_bs_sync_proxy *)ctx;
    uint8_t frame_buf[JUNQ_PROXY_FRAME_MAX];
    size_t frame_len = 0u;
    junq_proxy_frame frame;
    junq_status status;

    if (proxy == NULL || msg == NULL || len == 0u ||
        len > JUNQ_PROXY_MAX_PAYLOAD || proxy->send == NULL ||
        proxy->current_session == NULL || !proxy->in_dispatch) {
        return JUNQ_ERR_STATE;
    }
    memset(&frame, 0, sizeof(frame));
    frame.type = (uint8_t)JUNQ_PROXY_FRAME_DATA;
    if (len > 5u && (msg[5] & JUNQ_BS_SYNC_FLAG_MORE) != 0u) {
        frame.flags = JUNQ_PROXY_FRAME_FLAG_MORE;
    }
    frame.stream_id = proxy->current_session->stream_id;
    frame.seq = 1u;
    frame.payload = msg;
    frame.payload_len = len;
    status = junq_proxy_frame_encode_padded(&frame, frame_buf,
                                            sizeof(frame_buf), &frame_len);
    if (status != JUNQ_OK) {
        return status;
    }
    return proxy->send(proxy->ctx, proxy->current_session, frame_buf,
                       frame_len, now_ms);
}

junq_bs_sync_proxy *junq_bs_sync_proxy_new(
    const junq_bs_sync_proxy_config *config)
{
    junq_bs_sync_proxy *proxy;
    junq_bs_sync_responder_config responder_config;

    if (config == NULL || config->storage == NULL || config->send == NULL) {
        return NULL;
    }
    proxy = (junq_bs_sync_proxy *)calloc(1u, sizeof(*proxy));
    if (proxy == NULL) {
        return NULL;
    }
    proxy->send = config->send;
    proxy->ctx = config->ctx;
    memset(&responder_config, 0, sizeof(responder_config));
    responder_config.storage = config->storage;
    responder_config.send = junq_bs_sync_proxy_send_message;
    responder_config.ctx = proxy;
    responder_config.lease_hashes = config->lease_hashes;
    proxy->responder = junq_bs_sync_responder_new(&responder_config);
    if (proxy->responder == NULL) {
        free(proxy);
        return NULL;
    }
    return proxy;
}

void junq_bs_sync_proxy_free(junq_bs_sync_proxy *proxy)
{
    if (proxy != NULL) {
        junq_bs_sync_responder_free(proxy->responder);
        memset(proxy, 0, sizeof(*proxy));
        free(proxy);
    }
}

junq_status junq_bs_sync_proxy_on_frame(
    void *ctx, const junq_proxy_session_info *session,
    const junq_proxy_frame *frame, uint64_t now_ms)
{
    junq_bs_sync_proxy *proxy = (junq_bs_sync_proxy *)ctx;
    junq_status status;

    if (proxy == NULL || session == NULL || frame == NULL) {
        return JUNQ_ERR_INVALID;
    }
    if (frame->type == (uint8_t)JUNQ_PROXY_FRAME_COVER) {
        return JUNQ_OK;
    }
    if (frame->type != (uint8_t)JUNQ_PROXY_FRAME_DATA ||
        frame->payload == NULL ||
        frame->payload_len < JUNQ_BS_SYNC_MSG_HEADER_SIZE) {
        return JUNQ_ERR_INVALID;
    }
    proxy->current_session = session;
    proxy->current_now_ms = now_ms;
    proxy->in_dispatch = 1;
    status = junq_bs_sync_responder_on_message(proxy->responder,
                                               frame->payload,
                                               frame->payload_len, now_ms);
    proxy->in_dispatch = 0;
    proxy->current_session = NULL;
    return status;
}
