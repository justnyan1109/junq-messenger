#include "junq/cover.h"

#include <stdlib.h>
#include <string.h>

struct junq_cover {
    junq_client *client;
    junq_onion_route route;
    uint64_t interval_ms;
    uint64_t jitter_ms;
    uint64_t next_due_ms;
    uint64_t sent;
};

junq_cover *junq_cover_new(const junq_cover_config *config)
{
    junq_cover *cover;

    if (config == NULL || config->client == NULL ||
        config->route.hop_count == 0u ||
        config->route.hop_count > JUNQ_ONION_MAX_HOPS ||
        config->interval_ms == 0u) {
        return NULL;
    }
    cover = (junq_cover *)calloc(1u, sizeof(*cover));
    if (cover == NULL) {
        return NULL;
    }
    cover->client = config->client;
    cover->route = config->route;
    cover->interval_ms = config->interval_ms;
    cover->jitter_ms = config->jitter_ms;
    return cover;
}

void junq_cover_free(junq_cover *cover)
{
    free(cover);
}

uint64_t junq_cover_sent(const junq_cover *cover)
{
    return (cover != NULL) ? cover->sent : 0u;
}

static uint64_t junq_cover_jitter(const junq_cover *cover)
{
    uint8_t bytes[8];
    uint64_t value = 0u;
    size_t i;

    if (cover->jitter_ms == 0u) {
        return 0u;
    }
    if (junq_random(bytes, sizeof(bytes)) != JUNQ_OK) {
        return 0u;
    }
    for (i = 0u; i < sizeof(bytes); i++) {
        value = (value << 8) | bytes[i];
    }
    return value % (cover->jitter_ms + 1u);
}

junq_status junq_cover_tick(junq_cover *cover, uint64_t now_ms)
{
    uint8_t route_id[JUNQ_ROUTE_ID_SIZE];
    junq_status status;

    if (cover == NULL) {
        return JUNQ_ERR_INVALID;
    }
    if (cover->next_due_ms == 0u) {
        cover->next_due_ms = now_ms + cover->interval_ms;
        return JUNQ_OK;
    }
    if (now_ms < cover->next_due_ms) {
        return JUNQ_OK;
    }
    status = junq_client_send_cover(cover->client, &cover->route, now_ms,
                                    route_id);
    if (status == JUNQ_OK) {
        cover->sent++;
    }
    cover->next_due_ms = now_ms + cover->interval_ms +
                         junq_cover_jitter(cover);
    return status;
}
