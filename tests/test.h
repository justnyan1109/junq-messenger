#ifndef JUNQ_TEST_H
#define JUNQ_TEST_H

#include <stdio.h>
#include <string.h>

static int junq_test_checks = 0;
static int junq_test_failures = 0;

#define JUNQ_TEST_CHECK(cond)                                                \
    do {                                                                     \
        junq_test_checks++;                                                  \
        if (!(cond)) {                                                       \
            fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__, \
                    #cond);                                                  \
            junq_test_failures++;                                            \
        }                                                                    \
    } while (0)

#define JUNQ_TEST_CHECK_EQ(actual, expected)                                  \
    do {                                                                      \
        long long junq_actual_ = (long long)(actual);                         \
        long long junq_expected_ = (long long)(expected);                     \
        junq_test_checks++;                                                   \
        if (junq_actual_ != junq_expected_) {                                 \
            fprintf(stderr, "%s:%d: %s == %lld, expected %lld\n", __FILE__,   \
                    __LINE__, #actual, junq_actual_, junq_expected_);         \
            junq_test_failures++;                                             \
        }                                                                     \
    } while (0)

#define JUNQ_TEST_CHECK_STR(actual, expected)                                 \
    do {                                                                      \
        const char *junq_actual_s_ = (actual);                                \
        const char *junq_expected_s_ = (expected);                            \
        junq_test_checks++;                                                   \
        if (junq_actual_s_ == NULL ||                                         \
            strcmp(junq_actual_s_, junq_expected_s_) != 0) {                  \
            fprintf(stderr, "%s:%d: \"%s\" == \"%s\" failed\n", __FILE__,     \
                    __LINE__, junq_actual_s_ != NULL ? junq_actual_s_ : "(null)", \
                    junq_expected_s_);                                        \
            junq_test_failures++;                                             \
        }                                                                     \
    } while (0)

static inline int junq_test_finish(const char *name)
{
    printf("%s: %d checks, %d failures\n", name, junq_test_checks,
           junq_test_failures);
    return (junq_test_failures == 0) ? 0 : 1;
}

#endif /* JUNQ_TEST_H */
