#ifndef JUNQ_COVER_H
#define JUNQ_COVER_H

#include <stddef.h>
#include <stdint.h>

#include "junq/client.h"
#include "junq/onion.h"
#include "junq/status.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct junq_cover_config {
    junq_client *client;      /* borrowed */
    junq_onion_route route;   /* copied */
    uint64_t interval_ms;     /* required, > 0 */
    uint64_t jitter_ms;       /* optional, 0..jitter */
} junq_cover_config;

typedef struct junq_cover junq_cover;

junq_cover *junq_cover_new(const junq_cover_config *config);
void junq_cover_free(junq_cover *cover);

/*
 * Sends at most one cover cell when now_ms reaches the next scheduled time,
 * then schedules the next interval + random jitter. Call from the same loop
 * as transport polling.
 */
junq_status junq_cover_tick(junq_cover *cover, uint64_t now_ms);

uint64_t junq_cover_sent(const junq_cover *cover);

#ifdef __cplusplus
}
#endif

#endif /* JUNQ_COVER_H */
