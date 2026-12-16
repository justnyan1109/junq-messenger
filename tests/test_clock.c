#include "junq/clock.h"

#include "test.h"

static void test_manual_clock(void)
{
    junq_manual_clock manual;
    junq_clock clock;
    uint64_t now = 0u;

    junq_manual_clock_init(&manual, 1000u);
    JUNQ_TEST_CHECK_EQ(junq_manual_clock_as_clock(&manual, &clock), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_clock_now_ms(&clock, &now), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(now, 1000u);

    junq_manual_clock_advance(&manual, 250u);
    JUNQ_TEST_CHECK_EQ(junq_clock_now_ms(&clock, &now), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(now, 1250u);

    junq_manual_clock_set(&manual, 7u);
    JUNQ_TEST_CHECK_EQ(junq_clock_now_ms(&clock, &now), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(now, 7u);

    junq_manual_clock_set(&manual, UINT64_MAX - 5u);
    junq_manual_clock_advance(&manual, 10u);
    JUNQ_TEST_CHECK_EQ(manual.now_ms, UINT64_MAX);
    junq_manual_clock_advance(&manual, 1u);
    JUNQ_TEST_CHECK_EQ(manual.now_ms, UINT64_MAX);
}

static void test_clock_errors(void)
{
    junq_manual_clock manual;
    junq_clock clock;
    uint64_t now = 42u;

    junq_manual_clock_init(&manual, 1u);
    JUNQ_TEST_CHECK_EQ(junq_clock_now_ms(NULL, &now), JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(now, 42u);

    JUNQ_TEST_CHECK_EQ(junq_clock_now_ms(&clock, NULL), JUNQ_ERR_INVALID);
    clock.now_ms = NULL;
    clock.ctx = NULL;
    JUNQ_TEST_CHECK_EQ(junq_clock_now_ms(&clock, &now), JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(now, 42u);

    JUNQ_TEST_CHECK_EQ(junq_clock_system(NULL), JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_manual_clock_as_clock(NULL, &clock),
                       JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_manual_clock_as_clock(&manual, NULL),
                       JUNQ_ERR_INVALID);
}

static void test_system_clock(void)
{
    junq_clock clock;
    uint64_t first = 0u;
    uint64_t second = 0u;

    JUNQ_TEST_CHECK_EQ(junq_clock_system(&clock), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_clock_now_ms(&clock, &first), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_clock_now_ms(&clock, &second), JUNQ_OK);
    JUNQ_TEST_CHECK(second >= first);
}

int main(void)
{
    test_manual_clock();
    test_clock_errors();
    test_system_clock();
    return junq_test_finish("test_clock");
}
