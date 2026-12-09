#ifndef JUNQ_REPLAY_H
#define JUNQ_REPLAY_H

#include <stddef.h>
#include <stdint.h>

#include "junq/status.h"

#ifdef __cplusplus
extern "C" {
#endif

#define JUNQ_REPLAY_WINDOW_SIZE 1024u
#define JUNQ_REPLAY_ID_SIZE 16u
#define JUNQ_REPLAY_DEFAULT_TTL_MS 60000u

typedef struct junq_replay_entry {
    uint8_t id[JUNQ_REPLAY_ID_SIZE];
    uint64_t seen_ms;
    int used;
} junq_replay_entry;

typedef struct junq_replay_window {
    junq_replay_entry entries[JUNQ_REPLAY_WINDOW_SIZE];
    size_t next;
    uint64_t ttl_ms;
} junq_replay_window;

void junq_replay_init(junq_replay_window *window, uint64_t ttl_ms);

/*
 * Returns JUNQ_OK and records the id on first sight. Returns
 * JUNQ_ERR_REPLAY for an id seen within ttl_ms. An expired id is accepted
 * and its timestamp is refreshed. NULL/id NULL returns JUNQ_ERR_INVALID.
 */
junq_status junq_replay_check(junq_replay_window *window,
                              const uint8_t id[JUNQ_REPLAY_ID_SIZE],
                              uint64_t now_ms);

#ifdef __cplusplus
}
#endif

#endif /* JUNQ_REPLAY_H */
