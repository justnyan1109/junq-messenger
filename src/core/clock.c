#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include "junq/clock.h"

#include <stddef.h>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

static uint64_t junq_system_now_ms(void *ctx)
{
    FILETIME ft;
    ULARGE_INTEGER ticks;
    const uint64_t epoch_diff_100ns = 116444736000000000ull;

    (void)ctx;
    GetSystemTimeAsFileTime(&ft);
    ticks.LowPart = ft.dwLowDateTime;
    ticks.HighPart = ft.dwHighDateTime;
    if (ticks.QuadPart < epoch_diff_100ns) {
        return 0u;
    }
    return (uint64_t)((ticks.QuadPart - epoch_diff_100ns) / 10000ull);
}
#else
#include <time.h>

static uint64_t junq_system_now_ms(void *ctx)
{
    struct timespec ts;

    (void)ctx;
    /* Wall clock (Unix epoch ms) so independent nodes share descriptor
     * timestamps and 15 s beacon rounds; hosts must be NTP-synchronized. */
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) {
        return 0;
    }
    return ((uint64_t)ts.tv_sec * 1000u) + ((uint64_t)ts.tv_nsec / 1000000u);
}
#endif

junq_status junq_clock_now_ms(const junq_clock *clock, uint64_t *out_ms)
{
    if (clock == NULL || clock->now_ms == NULL || out_ms == NULL) {
        return JUNQ_ERR_INVALID;
    }
    *out_ms = clock->now_ms(clock->ctx);
    return JUNQ_OK;
}

junq_status junq_clock_system(junq_clock *out)
{
    if (out == NULL) {
        return JUNQ_ERR_INVALID;
    }
    out->now_ms = junq_system_now_ms;
    out->ctx = NULL;
    return JUNQ_OK;
}

void junq_manual_clock_init(junq_manual_clock *clock, uint64_t start_ms)
{
    if (clock == NULL) {
        return;
    }
    clock->now_ms = start_ms;
}

void junq_manual_clock_set(junq_manual_clock *clock, uint64_t now_ms)
{
    if (clock == NULL) {
        return;
    }
    clock->now_ms = now_ms;
}

void junq_manual_clock_advance(junq_manual_clock *clock, uint64_t delta_ms)
{
    if (clock == NULL) {
        return;
    }
    if (UINT64_MAX - clock->now_ms < delta_ms) {
        clock->now_ms = UINT64_MAX;
    } else {
        clock->now_ms += delta_ms;
    }
}

static uint64_t junq_manual_now_ms(void *ctx)
{
    const junq_manual_clock *clock = (const junq_manual_clock *)ctx;

    return clock->now_ms;
}

junq_status junq_manual_clock_as_clock(junq_manual_clock *manual_clock,
                                       junq_clock *out)
{
    if (manual_clock == NULL || out == NULL) {
        return JUNQ_ERR_INVALID;
    }
    out->now_ms = junq_manual_now_ms;
    out->ctx = manual_clock;
    return JUNQ_OK;
}
