#ifndef JUNQ_NODE_ID_H
#define JUNQ_NODE_ID_H

#include <stdint.h>

#include "junq/status.h"

#ifdef __cplusplus
extern "C" {
#endif

#define JUNQ_NODE_ID_SIZE 32u
#define JUNQ_NODE_ID_HEX_SIZE 64u
#define JUNQ_NODE_ID_TEXT_SIZE (JUNQ_NODE_ID_HEX_SIZE + 1u)

/*
 * Transport-level address. In v0 this is the jnet node id; on loopback it is
 * an arbitrary 32-byte value chosen by the test or config. It is not a user
 * identity.
 */
typedef struct junq_node_id {
    uint8_t bytes[JUNQ_NODE_ID_SIZE];
} junq_node_id;

extern const junq_node_id junq_node_id_zero;

int junq_node_id_equal(const junq_node_id *a, const junq_node_id *b);
int junq_node_id_is_zero(const junq_node_id *id);

/*
 * Parses exactly 64 lowercase/uppercase hex characters. Returns
 * JUNQ_ERR_INVALID for NULL, wrong length or non-hex input. out is
 * untouched on error.
 */
junq_status junq_node_id_from_hex(junq_node_id *out, const char *hex);

/*
 * Writes 64 lowercase hex characters plus NUL. out must have room for
 * JUNQ_NODE_ID_TEXT_SIZE bytes.
 */
junq_status junq_node_id_to_hex(const junq_node_id *id, char *out);

#ifdef __cplusplus
}
#endif

#endif /* JUNQ_NODE_ID_H */
