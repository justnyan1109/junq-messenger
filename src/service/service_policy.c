#include "junq/service_policy.h"

#include <stdio.h>
#include <string.h>

void junq_service_policy_store_init(junq_service_policy_store *store)
{
    if (store != NULL) {
        memset(store, 0, sizeof(*store));
    }
}

static int junq_service_role_from_name(const char *text, size_t len,
                                       junq_role_flags *out)
{
    if (len == 5u && memcmp(text, "relay", 5u) == 0) {
        *out = JUNQ_ROLE_RELAY;
        return 1;
    }
    if (len == 7u && memcmp(text, "storage", 7u) == 0) {
        *out = JUNQ_ROLE_STORAGE;
        return 1;
    }
    if (len == 6u && memcmp(text, "beacon", 6u) == 0) {
        *out = JUNQ_ROLE_BEACON;
        return 1;
    }
    if (len == 10u && memcmp(text, "federation", 10u) == 0) {
        *out = JUNQ_ROLE_FEDERATION;
        return 1;
    }
    return 0;
}

static junq_status junq_service_parse_peer(
    junq_service_peer_policy *peer, const char *value)
{
    char hex[JUNQ_NODE_ID_TEXT_SIZE];
    const char *colon;
    const char *roles;
    size_t hex_len;
    junq_role_flags flags = JUNQ_ROLE_NONE;

    if (peer == NULL || value == NULL) {
        return JUNQ_ERR_INVALID;
    }
    colon = strchr(value, ':');
    if (colon == NULL) {
        return JUNQ_ERR_CONFIG;
    }
    hex_len = (size_t)(colon - value);
    if (hex_len != JUNQ_NODE_ID_HEX_SIZE) {
        return JUNQ_ERR_CONFIG;
    }
    memcpy(hex, value, hex_len);
    hex[hex_len] = '\0';
    if (junq_node_id_from_hex(&peer->node_id, hex) != JUNQ_OK ||
        junq_node_id_is_zero(&peer->node_id)) {
        return JUNQ_ERR_CONFIG;
    }
    roles = colon + 1;
    while (*roles != '\0') {
        const char *comma = strchr(roles, ',');
        size_t len = (comma != NULL) ? (size_t)(comma - roles)
                                     : strlen(roles);
        junq_role_flags bit;

        if (len == 0u ||
            !junq_service_role_from_name(roles, len, &bit)) {
            return JUNQ_ERR_CONFIG;
        }
        flags |= bit;
        if (comma == NULL) {
            break;
        }
        roles = comma + 1;
    }
    if (flags == JUNQ_ROLE_NONE) {
        return JUNQ_ERR_CONFIG;
    }
    peer->required_roles = flags;
    return JUNQ_OK;
}

junq_status junq_service_policy_load(junq_service_policy_store *store,
                                     const junq_config *config)
{
    junq_service_policy_store parsed;
    size_t i;
    int value = 0;
    uint32_t u32 = 0u;
    uint64_t u64 = 0u;

    if (store == NULL || config == NULL) {
        return JUNQ_ERR_INVALID;
    }
    junq_service_policy_store_init(&parsed);
    parsed.trust_min_score = 1u;
    parsed.trust_initial_score = 1u;
    parsed.trust_penalty = 3u;
    parsed.trust_pin_ttl_ms = 600000u;

    if (junq_config_get_bool(config, "trust.require_peer_policy", &value) ==
        JUNQ_OK) {
        parsed.require_peer_policy = value ? 1 : 0;
    }
    if (junq_config_get_bool(config, "trust.allow_transitive", &value) ==
        JUNQ_OK) {
        parsed.allow_transitive_descriptors = value ? 1 : 0;
    }
    if (junq_config_get_bool(config, "trust.tofu", &value) == JUNQ_OK) {
        parsed.tofu_trust = value ? 1 : 0;
    }
    if (junq_config_get_bool(config, "trust.tofu_transitive", &value) ==
        JUNQ_OK) {
        parsed.tofu_transitive = value ? 1 : 0;
    }
    if (junq_config_get_u32(config, "trust.min_score", &u32) == JUNQ_OK) {
        parsed.trust_min_score = u32;
    }
    if (junq_config_get_u32(config, "trust.initial_score", &u32) ==
        JUNQ_OK) {
        parsed.trust_initial_score = u32;
    }
    if (junq_config_get_u32(config, "trust.penalty", &u32) == JUNQ_OK) {
        parsed.trust_penalty = u32;
    }
    if (junq_config_get_u64(config, "trust.pin_ttl_ms", &u64) == JUNQ_OK) {
        parsed.trust_pin_ttl_ms = u64;
    }
    if (parsed.trust_min_score > JUNQ_SERVICE_TRUST_MAX_SCORE ||
        parsed.trust_initial_score > JUNQ_SERVICE_TRUST_MAX_SCORE ||
        parsed.trust_penalty > JUNQ_SERVICE_TRUST_MAX_SCORE ||
        (parsed.tofu_trust &&
         parsed.trust_initial_score < parsed.trust_min_score)) {
        return JUNQ_ERR_CONFIG;
    }

    for (i = 0u; i < JUNQ_SERVICE_POLICY_MAX_PEERS; i++) {
        char key[32];
        const char *peer_value;
        junq_status status;

        (void)snprintf(key, sizeof(key), "trust.peer.%u", (unsigned)i);
        peer_value = junq_config_get(config, key);
        if (peer_value == NULL) {
            continue;
        }
        status = junq_service_parse_peer(&parsed.peers[parsed.peer_count],
                                         peer_value);
        if (status != JUNQ_OK) {
            return status;
        }
        parsed.peer_count++;
    }
    if (parsed.require_peer_policy && parsed.peer_count == 0u) {
        return JUNQ_ERR_CONFIG;
    }
    *store = parsed;
    return JUNQ_OK;
}
