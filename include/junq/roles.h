#ifndef JUNQ_ROLES_H
#define JUNQ_ROLES_H

#include <stdint.h>

#include "junq/status.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Node roles are capability flags, not address types. A service node may
 * combine relay/storage/beacon/federation. A client must never carry a
 * service role, even if a config file says so.
 */
typedef uint32_t junq_role_flags;

enum {
    JUNQ_ROLE_NONE = 0u,
    JUNQ_ROLE_CLIENT = 1u << 0,
    JUNQ_ROLE_RELAY = 1u << 1,
    JUNQ_ROLE_STORAGE = 1u << 2,
    JUNQ_ROLE_BEACON = 1u << 3,
    JUNQ_ROLE_FEDERATION = 1u << 4
};

#define JUNQ_ROLE_SERVICE_MASK \
    (JUNQ_ROLE_RELAY | JUNQ_ROLE_STORAGE | JUNQ_ROLE_BEACON | \
     JUNQ_ROLE_FEDERATION)

#define JUNQ_ROLE_ALL_MASK \
    (JUNQ_ROLE_CLIENT | JUNQ_ROLE_SERVICE_MASK)

/*
 * Client config: CLIENT must be set, no service bits and no unknown bits.
 * Returns JUNQ_ERR_ROLE on violation.
 */
junq_status junq_roles_validate_client(junq_role_flags roles);

/*
 * Service node config: at least one service bit, no CLIENT bit, no unknown
 * bits. Returns JUNQ_ERR_ROLE on violation.
 */
junq_status junq_roles_validate_service(junq_role_flags roles);

/*
 * Checks that roles contains every bit in required and no unknown bits.
 * required == 0 always passes for a valid mask.
 */
junq_status junq_roles_check(junq_role_flags roles, junq_role_flags required);

/* Returns a static comma-separated description, or "none". */
const char *junq_roles_describe(junq_role_flags roles);

#ifdef __cplusplus
}
#endif

#endif /* JUNQ_ROLES_H */
