#ifndef JUNQ_MAP_H
#define JUNQ_MAP_H

#include <stddef.h>
#include <stdint.h>

#include "junq/node_id.h"
#include "junq/roles.h"

#ifdef __cplusplus
extern "C" {
#endif

#define JUNQ_MAX_COORDS 32u

/*
 * One snapshot entry. All ids are transport-level node ids. coords_len is
 * at most JUNQ_MAX_COORDS; unused coords are zero. flags carries
 * junq_role_flags. Strings, if added later, are borrowed and must not be
 * freed by the caller.
 */
typedef struct junq_map_entry {
    junq_node_id node_id;
    uint8_t ipv6[16];
    uint64_t coords[JUNQ_MAX_COORDS];
    size_t coords_len;
    junq_node_id parent;
    junq_node_id root;
    uint32_t latency_ms;
    junq_role_flags flags;
    uint64_t last_seen_ms;
} junq_map_entry;

#ifdef __cplusplus
}
#endif

#endif /* JUNQ_MAP_H */
