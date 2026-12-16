#include "junq/config.h"

#include <stdio.h>
#include <string.h>

#include "test.h"

static void test_config_set_get(void)
{
    junq_config config;

    junq_config_init(&config);
    JUNQ_TEST_CHECK_EQ(junq_config_set(&config, "node.name", "alpha"), JUNQ_OK);
    JUNQ_TEST_CHECK_STR(junq_config_get(&config, "node.name"), "alpha");

    JUNQ_TEST_CHECK_EQ(junq_config_set(&config, "node.name", "beta"), JUNQ_OK);
    JUNQ_TEST_CHECK_STR(junq_config_get(&config, "node.name"), "beta");
    JUNQ_TEST_CHECK_EQ(config.count, 1u);

    JUNQ_TEST_CHECK_EQ(junq_config_set(&config, "empty", ""), JUNQ_OK);
    JUNQ_TEST_CHECK_STR(junq_config_get(&config, "empty"), "");

    JUNQ_TEST_CHECK(junq_config_get(&config, "missing") == NULL);
    JUNQ_TEST_CHECK_EQ(junq_config_set(&config, "bad key", "x"),
                       JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_config_set(&config, "", "x"), JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_config_set(&config, "key", NULL),
                       JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_config_set(NULL, "key", "x"), JUNQ_ERR_INVALID);
}

static void test_config_limits(void)
{
    junq_config config;
    char key[JUNQ_CONFIG_KEY_MAX + 8u];
    char value[JUNQ_CONFIG_VALUE_MAX + 8u];
    size_t i;

    junq_config_init(&config);
    memset(key, 'k', sizeof(key));
    key[sizeof(key) - 1u] = '\0';
    JUNQ_TEST_CHECK_EQ(junq_config_set(&config, key, "v"), JUNQ_ERR_LIMIT);

    memset(value, 'v', sizeof(value));
    value[sizeof(value) - 1u] = '\0';
    JUNQ_TEST_CHECK_EQ(junq_config_set(&config, "key", value), JUNQ_ERR_LIMIT);

    junq_config_init(&config);
    for (i = 0u; i < JUNQ_CONFIG_MAX_KEYS; i++) {
        char name[16];

        (void)snprintf(name, sizeof(name), "k%u", (unsigned)i);
        JUNQ_TEST_CHECK_EQ(junq_config_set(&config, name, "1"), JUNQ_OK);
    }
    JUNQ_TEST_CHECK_EQ(config.count, JUNQ_CONFIG_MAX_KEYS);
    JUNQ_TEST_CHECK_EQ(junq_config_set(&config, "overflow", "1"),
                       JUNQ_ERR_LIMIT);
    JUNQ_TEST_CHECK_EQ(config.count, JUNQ_CONFIG_MAX_KEYS);
}

static void test_config_parse(void)
{
    junq_config config;
    const char *text =
        "# comment\r\n"
        "node.name = alpha \r\n"
        "\r\n"
        "; another comment\n"
        "role=relay\n"
        "nodes = 3\n"
        "path = /tmp/a=b\n";
    const char *bad = "good = value\nbroken line\n";
    const char *bad_after = "later = value\nbroken line\n";

    junq_config_init(&config);
    JUNQ_TEST_CHECK_EQ(junq_config_parse(&config, text, strlen(text)),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_STR(junq_config_get(&config, "node.name"), "alpha");
    JUNQ_TEST_CHECK_STR(junq_config_get(&config, "role"), "relay");
    JUNQ_TEST_CHECK_STR(junq_config_get(&config, "nodes"), "3");
    JUNQ_TEST_CHECK_STR(junq_config_get(&config, "path"), "/tmp/a=b");

    JUNQ_TEST_CHECK_EQ(junq_config_parse(&config, bad, strlen(bad)),
                       JUNQ_ERR_CONFIG);
    JUNQ_TEST_CHECK_STR(junq_config_get(&config, "node.name"), "alpha");
    JUNQ_TEST_CHECK(junq_config_get(&config, "good") == NULL);

    JUNQ_TEST_CHECK_EQ(junq_config_parse(&config, bad_after,
                                         strlen(bad_after)),
                       JUNQ_ERR_CONFIG);
    JUNQ_TEST_CHECK(junq_config_get(&config, "later") == NULL);

    JUNQ_TEST_CHECK_EQ(junq_config_parse(NULL, text, strlen(text)),
                       JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_config_parse(&config, NULL, 1u),
                       JUNQ_ERR_INVALID);
}

static void test_config_parse_limits(void)
{
    junq_config config;
    char line[JUNQ_CONFIG_LINE_MAX + 16u];
    size_t i;

    junq_config_init(&config);
    memset(line, 'a', sizeof(line));
    line[0] = 'k';
    line[1] = '=';
    for (i = 2u; i < sizeof(line) - 1u; i++) {
        line[i] = 'b';
    }
    line[sizeof(line) - 1u] = '\0';
    JUNQ_TEST_CHECK_EQ(junq_config_parse(&config, line, strlen(line)),
                       JUNQ_ERR_CONFIG);
    JUNQ_TEST_CHECK_EQ(config.count, 0u);
}

static void test_config_typed(void)
{
    junq_config config;
    uint32_t u32 = 0u;
    uint64_t u64 = 0u;
    int boolean = -1;

    junq_config_init(&config);
    JUNQ_TEST_CHECK_EQ(junq_config_set(&config, "n", "4294967295"), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_config_get_u32(&config, "n", &u32), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(u32, 4294967295u);

    JUNQ_TEST_CHECK_EQ(junq_config_set(&config, "n", "4294967296"), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_config_get_u32(&config, "n", &u32),
                       JUNQ_ERR_CONFIG);

    JUNQ_TEST_CHECK_EQ(junq_config_set(&config, "n", "12x"), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_config_get_u32(&config, "n", &u32),
                       JUNQ_ERR_CONFIG);

    JUNQ_TEST_CHECK_EQ(junq_config_set(&config, "big",
                                       "18446744073709551615"),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_config_get_u64(&config, "big", &u64), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(u64, UINT64_MAX);

    JUNQ_TEST_CHECK_EQ(junq_config_set(&config, "big",
                                       "18446744073709551616"),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_config_get_u64(&config, "big", &u64),
                       JUNQ_ERR_CONFIG);

    JUNQ_TEST_CHECK_EQ(junq_config_get_u32(&config, "absent", &u32),
                       JUNQ_ERR_NOT_FOUND);

    JUNQ_TEST_CHECK_EQ(junq_config_set(&config, "b", "YES"), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_config_get_bool(&config, "b", &boolean), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(boolean, 1);

    JUNQ_TEST_CHECK_EQ(junq_config_set(&config, "b", "off"), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_config_get_bool(&config, "b", &boolean), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(boolean, 0);

    JUNQ_TEST_CHECK_EQ(junq_config_set(&config, "b", "maybe"), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_config_get_bool(&config, "b", &boolean),
                       JUNQ_ERR_CONFIG);
}

static void test_config_load(void)
{
    const char *path = "junq_test_config.tmp";
    junq_config config;
    FILE *file;
    char big[JUNQ_CONFIG_FILE_MAX + 1u];

    file = fopen(path, "wb");
    JUNQ_TEST_CHECK(file != NULL);
    if (file != NULL) {
        JUNQ_TEST_CHECK(fputs("name = loaded\nport = 9000\n", file) >= 0);
        JUNQ_TEST_CHECK(fclose(file) == 0);
    }

    junq_config_init(&config);
    JUNQ_TEST_CHECK_EQ(junq_config_load(&config, path), JUNQ_OK);
    JUNQ_TEST_CHECK_STR(junq_config_get(&config, "name"), "loaded");
    JUNQ_TEST_CHECK_STR(junq_config_get(&config, "port"), "9000");

    JUNQ_TEST_CHECK_EQ(junq_config_load(&config, "junq_missing.tmp"),
                       JUNQ_ERR_IO);
    JUNQ_TEST_CHECK_EQ(junq_config_load(NULL, path), JUNQ_ERR_INVALID);

    file = fopen(path, "wb");
    JUNQ_TEST_CHECK(file != NULL);
    if (file != NULL) {
        memset(big, 'a', sizeof(big));
        big[0] = 'k';
        big[1] = '=';
        JUNQ_TEST_CHECK(fwrite(big, 1u, sizeof(big), file) == sizeof(big));
        JUNQ_TEST_CHECK(fclose(file) == 0);
    }
    JUNQ_TEST_CHECK_EQ(junq_config_load(&config, path), JUNQ_ERR_LIMIT);

    (void)remove(path);
}

int main(void)
{
    test_config_set_get();
    test_config_limits();
    test_config_parse();
    test_config_parse_limits();
    test_config_typed();
    test_config_load();
    return junq_test_finish("test_config");
}
