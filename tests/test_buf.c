#include "junq/buf.h"

#include <string.h>

#include "test.h"

static void test_buf_basic(void)
{
    uint8_t storage[16];
    junq_buf buf;

    memset(storage, 0, sizeof(storage));
    JUNQ_TEST_CHECK_EQ(junq_buf_init(&buf, storage, sizeof(storage)), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_buf_len(&buf), 0u);
    JUNQ_TEST_CHECK_EQ(junq_buf_cap(&buf), 16u);
    JUNQ_TEST_CHECK_EQ(junq_buf_remaining(&buf), 16u);

    JUNQ_TEST_CHECK_EQ(junq_buf_append(&buf, "abc", 3u), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_buf_len(&buf), 3u);
    JUNQ_TEST_CHECK_EQ(junq_buf_remaining(&buf), 13u);
    JUNQ_TEST_CHECK(memcmp(junq_buf_data(&buf), "abc", 3u) == 0);

    JUNQ_TEST_CHECK_EQ(junq_buf_append_byte(&buf, 'd'), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_buf_len(&buf), 4u);
    JUNQ_TEST_CHECK_EQ(junq_buf_data(&buf)[3], 'd');

    JUNQ_TEST_CHECK_EQ(junq_buf_consume(&buf, 2u), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_buf_len(&buf), 2u);
    JUNQ_TEST_CHECK(memcmp(junq_buf_data(&buf), "cd", 2u) == 0);

    junq_buf_reset(&buf);
    JUNQ_TEST_CHECK_EQ(junq_buf_len(&buf), 0u);
}

static void test_buf_limits(void)
{
    uint8_t storage[16];
    uint8_t out[16];
    junq_buf buf;

    JUNQ_TEST_CHECK_EQ(junq_buf_init(&buf, storage, sizeof(storage)), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_buf_append(&buf, "0123456789abcdef", 16u),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_buf_len(&buf), 16u);
    JUNQ_TEST_CHECK_EQ(junq_buf_remaining(&buf), 0u);

    JUNQ_TEST_CHECK_EQ(junq_buf_append(&buf, "x", 1u), JUNQ_ERR_LIMIT);
    JUNQ_TEST_CHECK_EQ(junq_buf_len(&buf), 16u);
    JUNQ_TEST_CHECK_EQ(junq_buf_append_byte(&buf, 'x'), JUNQ_ERR_LIMIT);
    JUNQ_TEST_CHECK_EQ(junq_buf_len(&buf), 16u);

    JUNQ_TEST_CHECK_EQ(junq_buf_consume(&buf, 17u), JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_buf_len(&buf), 16u);

    JUNQ_TEST_CHECK_EQ(junq_buf_read(&buf, out, 4u), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_buf_len(&buf), 12u);
    JUNQ_TEST_CHECK(memcmp(out, "0123", 4u) == 0);

    JUNQ_TEST_CHECK_EQ(junq_buf_read(&buf, out, 13u), JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_buf_len(&buf), 12u);
}

static void test_buf_invalid(void)
{
    uint8_t storage[8];
    junq_buf buf;

    JUNQ_TEST_CHECK_EQ(junq_buf_init(NULL, storage, 8u), JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_buf_init(&buf, NULL, 8u), JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_buf_init(&buf, storage, 0u), JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_buf_init(&buf, storage, JUNQ_MAX_BUF + 1u),
                       JUNQ_ERR_LIMIT);

    JUNQ_TEST_CHECK_EQ(junq_buf_init(&buf, storage, sizeof(storage)), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_buf_append(&buf, NULL, 1u), JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_buf_append(&buf, NULL, 0u), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_buf_read(&buf, NULL, 1u), JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_buf_read(&buf, NULL, 0u), JUNQ_OK);

    JUNQ_TEST_CHECK_EQ(junq_buf_len(NULL), 0u);
    JUNQ_TEST_CHECK_EQ(junq_buf_cap(NULL), 0u);
    JUNQ_TEST_CHECK_EQ(junq_buf_remaining(NULL), 0u);
    JUNQ_TEST_CHECK(junq_buf_data(NULL) == NULL);
    JUNQ_TEST_CHECK_EQ(junq_buf_consume(NULL, 0u), JUNQ_ERR_INVALID);
    junq_buf_reset(NULL);
}

int main(void)
{
    test_buf_basic();
    test_buf_limits();
    test_buf_invalid();
    return junq_test_finish("test_buf");
}
