#include "junq/roles.h"

#include <string.h>

#include "test.h"

static void test_client_roles(void)
{
    JUNQ_TEST_CHECK_EQ(junq_roles_validate_client(JUNQ_ROLE_CLIENT), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_roles_validate_client(JUNQ_ROLE_NONE),
                       JUNQ_ERR_ROLE);
    JUNQ_TEST_CHECK_EQ(
        junq_roles_validate_client(JUNQ_ROLE_CLIENT | JUNQ_ROLE_RELAY),
        JUNQ_ERR_ROLE);
    JUNQ_TEST_CHECK_EQ(
        junq_roles_validate_client(JUNQ_ROLE_CLIENT | JUNQ_ROLE_STORAGE),
        JUNQ_ERR_ROLE);
    JUNQ_TEST_CHECK_EQ(
        junq_roles_validate_client(JUNQ_ROLE_CLIENT | JUNQ_ROLE_BEACON),
        JUNQ_ERR_ROLE);
    JUNQ_TEST_CHECK_EQ(
        junq_roles_validate_client(JUNQ_ROLE_CLIENT | JUNQ_ROLE_FEDERATION),
        JUNQ_ERR_ROLE);
    JUNQ_TEST_CHECK_EQ(junq_roles_validate_client(JUNQ_ROLE_CLIENT | (1u << 9)),
                       JUNQ_ERR_ROLE);
}

static void test_service_roles(void)
{
    JUNQ_TEST_CHECK_EQ(junq_roles_validate_service(JUNQ_ROLE_RELAY), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_roles_validate_service(JUNQ_ROLE_STORAGE),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_roles_validate_service(JUNQ_ROLE_BEACON), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_roles_validate_service(JUNQ_ROLE_FEDERATION),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(
        junq_roles_validate_service(JUNQ_ROLE_RELAY | JUNQ_ROLE_STORAGE),
        JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(
        junq_roles_validate_service(JUNQ_ROLE_RELAY | JUNQ_ROLE_STORAGE |
                                    JUNQ_ROLE_BEACON | JUNQ_ROLE_FEDERATION),
        JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_roles_validate_service(JUNQ_ROLE_NONE),
                       JUNQ_ERR_ROLE);
    JUNQ_TEST_CHECK_EQ(
        junq_roles_validate_service(JUNQ_ROLE_CLIENT | JUNQ_ROLE_RELAY),
        JUNQ_ERR_ROLE);
    JUNQ_TEST_CHECK_EQ(
        junq_roles_validate_service(JUNQ_ROLE_RELAY | (1u << 9)),
        JUNQ_ERR_ROLE);
}

static void test_role_checks(void)
{
    JUNQ_TEST_CHECK_EQ(
        junq_roles_check(JUNQ_ROLE_RELAY | JUNQ_ROLE_STORAGE, JUNQ_ROLE_RELAY),
        JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_roles_check(JUNQ_ROLE_RELAY, JUNQ_ROLE_STORAGE),
                       JUNQ_ERR_ROLE);
    JUNQ_TEST_CHECK_EQ(junq_roles_check(JUNQ_ROLE_RELAY, 0u), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_roles_check(JUNQ_ROLE_RELAY, 1u << 10),
                       JUNQ_ERR_ROLE);

    JUNQ_TEST_CHECK_STR(junq_roles_describe(JUNQ_ROLE_NONE), "none");
    JUNQ_TEST_CHECK_STR(junq_roles_describe(JUNQ_ROLE_CLIENT), "client");
    JUNQ_TEST_CHECK_STR(junq_roles_describe(JUNQ_ROLE_RELAY), "relay");
    JUNQ_TEST_CHECK(strstr(junq_roles_describe(JUNQ_ROLE_RELAY |
                                               JUNQ_ROLE_STORAGE),
                           "relay") != NULL);
    JUNQ_TEST_CHECK_STR(junq_roles_describe(JUNQ_ROLE_RELAY | (1u << 9)),
                        "mixed");
}

int main(void)
{
    test_client_roles();
    test_service_roles();
    test_role_checks();
    return junq_test_finish("test_roles");
}
