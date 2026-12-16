#include "junq/replay.h"

#include <string.h>

#include "test.h"

int main(void)
{
    junq_replay_window window;
    uint8_t a[JUNQ_REPLAY_ID_SIZE];
    uint8_t b[JUNQ_REPLAY_ID_SIZE];

    memset(a, 0x11, sizeof(a));
    memset(b, 0x22, sizeof(b));

    junq_replay_init(&window, 1000u);
    JUNQ_TEST_CHECK_EQ(junq_replay_check(&window, a, 100u), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_replay_check(&window, a, 200u), JUNQ_ERR_REPLAY);
    JUNQ_TEST_CHECK_EQ(junq_replay_check(&window, b, 200u), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_replay_check(&window, a, 1200u), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_replay_check(&window, a, 1201u), JUNQ_ERR_REPLAY);

    JUNQ_TEST_CHECK_EQ(junq_replay_check(NULL, a, 0u), JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_replay_check(&window, NULL, 0u),
                       JUNQ_ERR_INVALID);

    junq_replay_init(&window, 0u);
    JUNQ_TEST_CHECK_EQ(window.ttl_ms, JUNQ_REPLAY_DEFAULT_TTL_MS);
    JUNQ_TEST_CHECK_EQ(junq_replay_check(&window, b, 0u), JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_replay_check(&window, b, 0u), JUNQ_ERR_REPLAY);

    return junq_test_finish("test_replay");
}
