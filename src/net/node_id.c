#include "junq/node_id.h"

#include <string.h>

const junq_node_id junq_node_id_zero = {{0u}};

int junq_node_id_equal(const junq_node_id *a, const junq_node_id *b)
{
    if (a == NULL || b == NULL) {
        return 0;
    }
    return memcmp(a->bytes, b->bytes, JUNQ_NODE_ID_SIZE) == 0;
}

int junq_node_id_is_zero(const junq_node_id *id)
{
    size_t i;

    if (id == NULL) {
        return 0;
    }
    for (i = 0u; i < JUNQ_NODE_ID_SIZE; i++) {
        if (id->bytes[i] != 0u) {
            return 0;
        }
    }
    return 1;
}

static int junq_hex_value(char c, uint8_t *out)
{
    if (c >= '0' && c <= '9') {
        *out = (uint8_t)(c - '0');
        return 1;
    }
    if (c >= 'a' && c <= 'f') {
        *out = (uint8_t)(c - 'a' + 10);
        return 1;
    }
    if (c >= 'A' && c <= 'F') {
        *out = (uint8_t)(c - 'A' + 10);
        return 1;
    }
    return 0;
}

junq_status junq_node_id_from_hex(junq_node_id *out, const char *hex)
{
    junq_node_id parsed;
    size_t i;

    if (out == NULL || hex == NULL) {
        return JUNQ_ERR_INVALID;
    }
    for (i = 0u; i < JUNQ_NODE_ID_SIZE; i++) {
        uint8_t high;
        uint8_t low;

        if (!junq_hex_value(hex[i * 2u], &high) ||
            !junq_hex_value(hex[i * 2u + 1u], &low)) {
            return JUNQ_ERR_INVALID;
        }
        parsed.bytes[i] = (uint8_t)((high << 4) | low);
    }
    if (hex[JUNQ_NODE_ID_HEX_SIZE] != '\0') {
        return JUNQ_ERR_INVALID;
    }
    *out = parsed;
    return JUNQ_OK;
}

junq_status junq_node_id_to_hex(const junq_node_id *id, char *out)
{
    static const char digits[] = "0123456789abcdef";
    size_t i;

    if (id == NULL || out == NULL) {
        return JUNQ_ERR_INVALID;
    }
    for (i = 0u; i < JUNQ_NODE_ID_SIZE; i++) {
        out[i * 2u] = digits[id->bytes[i] >> 4];
        out[i * 2u + 1u] = digits[id->bytes[i] & 0x0fu];
    }
    out[JUNQ_NODE_ID_HEX_SIZE] = '\0';
    return JUNQ_OK;
}
