#include "junq/status.h"

#include <string.h>

#include "test.h"

static void test_status_strings(void)
{
    JUNQ_TEST_CHECK_STR(junq_status_str(JUNQ_OK), "ok");
    JUNQ_TEST_CHECK(junq_status_str(JUNQ_ERR_INVALID) != NULL);
    JUNQ_TEST_CHECK(junq_status_str(JUNQ_ERR_NOMEM) != NULL);
    JUNQ_TEST_CHECK(junq_status_str(JUNQ_ERR_NOT_FOUND) != NULL);
    JUNQ_TEST_CHECK(junq_status_str(JUNQ_ERR_TIMEOUT) != NULL);
    JUNQ_TEST_CHECK(junq_status_str(JUNQ_ERR_NO_ROUTE) != NULL);
    JUNQ_TEST_CHECK(junq_status_str(JUNQ_ERR_BUSY) != NULL);
    JUNQ_TEST_CHECK(junq_status_str(JUNQ_ERR_AGAIN) != NULL);
    JUNQ_TEST_CHECK(junq_status_str(JUNQ_ERR_LIMIT) != NULL);
    JUNQ_TEST_CHECK(junq_status_str(JUNQ_ERR_CRYPTO) != NULL);
    JUNQ_TEST_CHECK(junq_status_str(JUNQ_ERR_IO) != NULL);
    JUNQ_TEST_CHECK(junq_status_str(JUNQ_ERR_STATE) != NULL);
    JUNQ_TEST_CHECK(junq_status_str(JUNQ_ERR_REPLAY) != NULL);
    JUNQ_TEST_CHECK(junq_status_str(JUNQ_ERR_TTL) != NULL);
    JUNQ_TEST_CHECK(junq_status_str(JUNQ_ERR_ROLE) != NULL);
    JUNQ_TEST_CHECK(junq_status_str(JUNQ_ERR_CONFIG) != NULL);
    JUNQ_TEST_CHECK(junq_status_str(JUNQ_ERR_UNSUPPORTED) != NULL);
    JUNQ_TEST_CHECK(junq_status_str(JUNQ_ERR_POW) != NULL);
    JUNQ_TEST_CHECK(junq_status_str(JUNQ_ERR_STORAGE) != NULL);
}

static void test_status_values(void)
{
    JUNQ_TEST_CHECK_EQ(JUNQ_OK, 0);
    JUNQ_TEST_CHECK(JUNQ_ERR_INVALID < 0);
    JUNQ_TEST_CHECK(JUNQ_ERR_STORAGE < 0);
    JUNQ_TEST_CHECK(strcmp(junq_status_str((junq_status)-9999),
                           "unknown error") == 0);
}

int main(void)
{
    test_status_strings();
    test_status_values();
    return junq_test_finish("test_status");
}
