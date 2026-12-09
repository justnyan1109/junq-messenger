#include "junq/config.h"

#include <stdio.h>
#include <string.h>

static int junq_is_space(char c)
{
    return c == ' ' || c == '\t';
}

static int junq_is_key_char(char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-';
}

static int junq_key_is_valid(const char *key, size_t len)
{
    size_t i;

    if (len == 0u) {
        return 0;
    }
    for (i = 0u; i < len; i++) {
        if (!junq_is_key_char(key[i])) {
            return 0;
        }
    }
    return 1;
}

static junq_status junq_config_store(junq_config *config, const char *key,
                                     size_t key_len, const char *value,
                                     size_t value_len)
{
    size_t i;
    size_t slot;

    if (config == NULL || key == NULL || value == NULL) {
        return JUNQ_ERR_INVALID;
    }
    if (!junq_key_is_valid(key, key_len)) {
        return JUNQ_ERR_INVALID;
    }
    if (key_len >= JUNQ_CONFIG_KEY_MAX) {
        return JUNQ_ERR_LIMIT;
    }
    if (value_len >= JUNQ_CONFIG_VALUE_MAX) {
        return JUNQ_ERR_LIMIT;
    }

    slot = config->count;
    for (i = 0u; i < config->count; i++) {
        size_t existing_len = strlen(config->entries[i].key);

        if (existing_len == key_len &&
            memcmp(config->entries[i].key, key, key_len) == 0) {
            slot = i;
            break;
        }
    }
    if (slot == config->count) {
        if (config->count >= JUNQ_CONFIG_MAX_KEYS) {
            return JUNQ_ERR_LIMIT;
        }
        config->count++;
    }

    memcpy(config->entries[slot].key, key, key_len);
    config->entries[slot].key[key_len] = '\0';
    memcpy(config->entries[slot].value, value, value_len);
    config->entries[slot].value[value_len] = '\0';
    return JUNQ_OK;
}

void junq_config_init(junq_config *config)
{
    if (config == NULL) {
        return;
    }
    memset(config, 0, sizeof(*config));
}

junq_status junq_config_set(junq_config *config, const char *key,
                            const char *value)
{
    if (key == NULL || value == NULL) {
        return JUNQ_ERR_INVALID;
    }
    return junq_config_store(config, key, strlen(key), value, strlen(value));
}

const char *junq_config_get(const junq_config *config, const char *key)
{
    size_t i;

    if (config == NULL || key == NULL) {
        return NULL;
    }
    for (i = 0u; i < config->count; i++) {
        if (strcmp(config->entries[i].key, key) == 0) {
            return config->entries[i].value;
        }
    }
    return NULL;
}

static int junq_parse_u64(const char *text, uint64_t *out)
{
    uint64_t value = 0u;
    size_t i;

    if (text == NULL || text[0] == '\0') {
        return 0;
    }
    for (i = 0u; text[i] != '\0'; i++) {
        uint64_t digit;

        if (text[i] < '0' || text[i] > '9') {
            return 0;
        }
        digit = (uint64_t)(text[i] - '0');
        if (value > (UINT64_MAX - digit) / 10u) {
            return 0;
        }
        value = (value * 10u) + digit;
    }
    *out = value;
    return 1;
}

junq_status junq_config_get_u64(const junq_config *config, const char *key,
                                uint64_t *out)
{
    const char *value;
    uint64_t parsed;

    if (out == NULL) {
        return JUNQ_ERR_INVALID;
    }
    value = junq_config_get(config, key);
    if (value == NULL) {
        return JUNQ_ERR_NOT_FOUND;
    }
    if (!junq_parse_u64(value, &parsed)) {
        return JUNQ_ERR_CONFIG;
    }
    *out = parsed;
    return JUNQ_OK;
}

junq_status junq_config_get_u32(const junq_config *config, const char *key,
                                uint32_t *out)
{
    uint64_t parsed;
    junq_status status;

    if (out == NULL) {
        return JUNQ_ERR_INVALID;
    }
    status = junq_config_get_u64(config, key, &parsed);
    if (status != JUNQ_OK) {
        return status;
    }
    if (parsed > (uint64_t)UINT32_MAX) {
        return JUNQ_ERR_CONFIG;
    }
    *out = (uint32_t)parsed;
    return JUNQ_OK;
}

static int junq_ascii_equal_ci(const char *a, const char *b)
{
    size_t i;

    for (i = 0u; a[i] != '\0' && b[i] != '\0'; i++) {
        char ca = a[i];
        char cb = b[i];

        if (ca >= 'A' && ca <= 'Z') {
            ca = (char)(ca - 'A' + 'a');
        }
        if (cb >= 'A' && cb <= 'Z') {
            cb = (char)(cb - 'A' + 'a');
        }
        if (ca != cb) {
            return 0;
        }
    }
    return a[i] == '\0' && b[i] == '\0';
}

junq_status junq_config_get_bool(const junq_config *config, const char *key,
                                 int *out)
{
    const char *value;

    if (out == NULL) {
        return JUNQ_ERR_INVALID;
    }
    value = junq_config_get(config, key);
    if (value == NULL) {
        return JUNQ_ERR_NOT_FOUND;
    }
    if (junq_ascii_equal_ci(value, "1") ||
        junq_ascii_equal_ci(value, "true") ||
        junq_ascii_equal_ci(value, "yes") ||
        junq_ascii_equal_ci(value, "on")) {
        *out = 1;
        return JUNQ_OK;
    }
    if (junq_ascii_equal_ci(value, "0") ||
        junq_ascii_equal_ci(value, "false") ||
        junq_ascii_equal_ci(value, "no") ||
        junq_ascii_equal_ci(value, "off")) {
        *out = 0;
        return JUNQ_OK;
    }
    return JUNQ_ERR_CONFIG;
}

junq_status junq_config_parse(junq_config *config, const char *text,
                              size_t len)
{
    junq_config parsed;
    size_t pos = 0u;

    if (config == NULL || (text == NULL && len != 0u)) {
        return JUNQ_ERR_INVALID;
    }

    parsed = *config;
    while (pos < len) {
        size_t line_start = pos;
        size_t line_end;
        size_t key_start;
        size_t key_end;
        size_t value_start;
        size_t value_end;
        size_t eq;
        junq_status status;

        while (pos < len && text[pos] != '\n') {
            pos++;
        }
        line_end = pos;
        if (pos < len) {
            pos++;
        }

        if (line_end > line_start && text[line_end - 1u] == '\r') {
            line_end--;
        }
        if (line_end - line_start >= JUNQ_CONFIG_LINE_MAX) {
            return JUNQ_ERR_CONFIG;
        }

        while (line_start < line_end && junq_is_space(text[line_start])) {
            line_start++;
        }
        while (line_end > line_start && junq_is_space(text[line_end - 1u])) {
            line_end--;
        }
        if (line_start == line_end) {
            continue;
        }
        if (text[line_start] == '#' || text[line_start] == ';') {
            continue;
        }

        eq = line_start;
        while (eq < line_end && text[eq] != '=') {
            eq++;
        }
        if (eq == line_end) {
            return JUNQ_ERR_CONFIG;
        }

        key_start = line_start;
        key_end = eq;
        value_start = eq + 1u;
        value_end = line_end;

        while (key_start < key_end && junq_is_space(text[key_start])) {
            key_start++;
        }
        while (key_end > key_start && junq_is_space(text[key_end - 1u])) {
            key_end--;
        }
        while (value_start < value_end && junq_is_space(text[value_start])) {
            value_start++;
        }
        while (value_end > value_start &&
               junq_is_space(text[value_end - 1u])) {
            value_end--;
        }

        if (!junq_key_is_valid(text + key_start, key_end - key_start)) {
            return JUNQ_ERR_CONFIG;
        }
        status = junq_config_store(&parsed, text + key_start,
                                   key_end - key_start, text + value_start,
                                   value_end - value_start);
        if (status != JUNQ_OK) {
            return status;
        }
    }

    *config = parsed;
    return JUNQ_OK;
}

junq_status junq_config_load(junq_config *config, const char *path)
{
    uint8_t data[JUNQ_CONFIG_FILE_MAX + 1u];
    FILE *file;
    size_t read_len;
    int read_failed;

    if (config == NULL || path == NULL) {
        return JUNQ_ERR_INVALID;
    }

    file = fopen(path, "rb");
    if (file == NULL) {
        return JUNQ_ERR_IO;
    }
    read_len = fread(data, 1u, sizeof(data), file);
    read_failed = ferror(file);
    if (fclose(file) != 0 && !read_failed) {
        return JUNQ_ERR_IO;
    }
    if (read_failed) {
        return JUNQ_ERR_IO;
    }
    if (read_len > JUNQ_CONFIG_FILE_MAX) {
        return JUNQ_ERR_LIMIT;
    }

    return junq_config_parse(config, (const char *)data, read_len);
}
