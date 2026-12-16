#include "junq/roles.h"

static int junq_roles_have_unknown_bits(junq_role_flags roles)
{
    return (roles & ~((junq_role_flags)JUNQ_ROLE_ALL_MASK)) != 0u;
}

junq_status junq_roles_validate_client(junq_role_flags roles)
{
    if (junq_roles_have_unknown_bits(roles)) {
        return JUNQ_ERR_ROLE;
    }
    if ((roles & JUNQ_ROLE_CLIENT) == 0u) {
        return JUNQ_ERR_ROLE;
    }
    if ((roles & JUNQ_ROLE_SERVICE_MASK) != 0u) {
        return JUNQ_ERR_ROLE;
    }
    return JUNQ_OK;
}

junq_status junq_roles_validate_service(junq_role_flags roles)
{
    if (junq_roles_have_unknown_bits(roles)) {
        return JUNQ_ERR_ROLE;
    }
    if ((roles & JUNQ_ROLE_CLIENT) != 0u) {
        return JUNQ_ERR_ROLE;
    }
    if ((roles & JUNQ_ROLE_SERVICE_MASK) == 0u) {
        return JUNQ_ERR_ROLE;
    }
    return JUNQ_OK;
}

junq_status junq_roles_check(junq_role_flags roles, junq_role_flags required)
{
    if (junq_roles_have_unknown_bits(roles) ||
        (required & ~((junq_role_flags)JUNQ_ROLE_ALL_MASK)) != 0u) {
        return JUNQ_ERR_ROLE;
    }
    if ((roles & required) != required) {
        return JUNQ_ERR_ROLE;
    }
    return JUNQ_OK;
}

const char *junq_roles_describe(junq_role_flags roles)
{
    if (roles == JUNQ_ROLE_NONE) {
        return "none";
    }
    if (roles == JUNQ_ROLE_CLIENT) {
        return "client";
    }
    if (roles == JUNQ_ROLE_RELAY) {
        return "relay";
    }
    if (roles == JUNQ_ROLE_STORAGE) {
        return "storage";
    }
    if (roles == JUNQ_ROLE_BEACON) {
        return "beacon";
    }
    if (roles == JUNQ_ROLE_FEDERATION) {
        return "federation";
    }
    if (roles == (JUNQ_ROLE_RELAY | JUNQ_ROLE_STORAGE)) {
        return "relay,storage";
    }
    if (roles == (JUNQ_ROLE_RELAY | JUNQ_ROLE_STORAGE | JUNQ_ROLE_BEACON)) {
        return "relay,storage,beacon";
    }
    if (roles == JUNQ_ROLE_SERVICE_MASK) {
        return "relay,storage,beacon,federation";
    }
    return "mixed";
}
