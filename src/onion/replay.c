#include "junq/replay.h"

#include <string.h>

void junq_replay_init(junq_replay_window *window, uint64_t ttl_ms)
{
    if (window == NULL) {
        return;
    }
    memset(window, 0, sizeof(*window));
    window->ttl_ms = (ttl_ms == 0u) ? JUNQ_REPLAY_DEFAULT_TTL_MS : ttl_ms;
}

junq_status junq_replay_check(junq_replay_window *window,
                              const uint8_t id[JUNQ_REPLAY_ID_SIZE],
                              uint64_t now_ms)
{
    size_t i;
    size_t slot;

    if (window == NULL || id == NULL) {
        return JUNQ_ERR_INVALID;
    }
    if (window->ttl_ms == 0u) {
        window->ttl_ms = JUNQ_REPLAY_DEFAULT_TTL_MS;
    }

    for (i = 0u; i < JUNQ_REPLAY_WINDOW_SIZE; i++) {
        junq_replay_entry *entry = &window->entries[i];

        if (!entry->used || memcmp(entry->id, id, JUNQ_REPLAY_ID_SIZE) != 0) {
            continue;
        }
        if (now_ms >= entry->seen_ms &&
            now_ms - entry->seen_ms < window->ttl_ms) {
            return JUNQ_ERR_REPLAY;
        }
        entry->seen_ms = now_ms;
        return JUNQ_OK;
    }

    slot = window->next;
    window->entries[slot].used = 1;
    memcpy(window->entries[slot].id, id, JUNQ_REPLAY_ID_SIZE);
    window->entries[slot].seen_ms = now_ms;
    window->next = (window->next + 1u) % JUNQ_REPLAY_WINDOW_SIZE;
    return JUNQ_OK;
}
