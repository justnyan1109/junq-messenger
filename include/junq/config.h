#ifndef JUNQ_CONFIG_H
#define JUNQ_CONFIG_H

#include <stddef.h>
#include <stdint.h>

#include "junq/status.h"

#ifdef __cplusplus
extern "C" {
#endif

#define JUNQ_CONFIG_MAX_KEYS 64u
#define JUNQ_CONFIG_KEY_MAX 64u
#define JUNQ_CONFIG_VALUE_MAX 256u
#define JUNQ_CONFIG_LINE_MAX 512u
#define JUNQ_CONFIG_FILE_MAX 16384u

/*
 * Limits include the terminating NUL:
 *   key   at most JUNQ_CONFIG_KEY_MAX - 1 bytes
 *   value at most JUNQ_CONFIG_VALUE_MAX - 1 bytes
 * Keys must match [A-Za-z0-9_.-]+.
 */
typedef struct junq_config_entry {
    char key[JUNQ_CONFIG_KEY_MAX];
    char value[JUNQ_CONFIG_VALUE_MAX];
} junq_config_entry;

typedef struct junq_config {
    junq_config_entry entries[JUNQ_CONFIG_MAX_KEYS];
    size_t count;
} junq_config;

void junq_config_init(junq_config *config);

/*
 * Sets key = value. Duplicate keys overwrite the previous value (last one
 * wins). Returns JUNQ_ERR_INVALID on bad key characters or NULL input,
 * JUNQ_ERR_LIMIT when key/value is too long or the table is full.
 */
junq_status junq_config_set(junq_config *config, const char *key,
                            const char *value);

/* Returns NULL when the key is absent. The pointer is borrowed. */
const char *junq_config_get(const junq_config *config, const char *key);

/*
 * Typed accessors. Missing key returns JUNQ_ERR_NOT_FOUND. Bad syntax or
 * overflow returns JUNQ_ERR_CONFIG. out is untouched on error.
 */
junq_status junq_config_get_u32(const junq_config *config, const char *key,
                                uint32_t *out);
junq_status junq_config_get_u64(const junq_config *config, const char *key,
                                uint64_t *out);
junq_status junq_config_get_bool(const junq_config *config, const char *key,
                                 int *out);

/*
 * Parses NUL-terminated text of exactly len bytes. Lines are separated by
 * '\n'; a trailing '\r' is stripped. Empty lines and lines starting with
 * '#' or ';' are ignored. Every other line must contain an '=' separator;
 * the line is split at the first one, key and value are trimmed of spaces
 * and tabs.
 *
 * The parser is transactional: on error the config is left unchanged.
 * Errors: JUNQ_ERR_CONFIG for syntax/oversized lines, JUNQ_ERR_LIMIT when
 * the table is full.
 */
junq_status junq_config_parse(junq_config *config, const char *text,
                              size_t len);

/*
 * Reads at most JUNQ_CONFIG_FILE_MAX bytes from path and parses them.
 * A larger file returns JUNQ_ERR_LIMIT without silent truncation.
 */
junq_status junq_config_load(junq_config *config, const char *path);

#ifdef __cplusplus
}
#endif

#endif /* JUNQ_CONFIG_H */
