#ifndef JUNQ_CLOCK_H
#define JUNQ_CLOCK_H

#include <stdint.h>

#include "junq/status.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Injected time source. now_ms returns milliseconds from an arbitrary,
 * monotonic origin. The callback must be cheap, non-blocking and must not
 * call back into the object that owns the clock.
 */
typedef uint64_t (*junq_now_fn)(void *ctx);

typedef struct junq_clock {
    junq_now_fn now_ms;
    void *ctx;
} junq_clock;

/*
 * Reads the clock. Returns JUNQ_ERR_INVALID if clock is NULL, now_ms is NULL
 * or out_ms is NULL. out_ms is not modified on error.
 */
junq_status junq_clock_now_ms(const junq_clock *clock, uint64_t *out_ms);

/*
 * Fills out with the platform wall clock in Unix epoch milliseconds for
 * cross-node protocol timestamps (descriptors, beacon rounds, envelopes).
 * Hosts running the network must be NTP-synchronized. Never fails when out
 * is not NULL. On failure of the underlying platform call, now_ms returns 0.
 */
junq_status junq_clock_system(junq_clock *out);

/*
 * Manual, deterministic clock for tests and simulations.
 */
typedef struct junq_manual_clock {
    uint64_t now_ms;
} junq_manual_clock;

void junq_manual_clock_init(junq_manual_clock *clock, uint64_t start_ms);
void junq_manual_clock_set(junq_manual_clock *clock, uint64_t now_ms);

/* Saturates at UINT64_MAX instead of wrapping. */
void junq_manual_clock_advance(junq_manual_clock *clock, uint64_t delta_ms);

/*
 * Returns a junq_clock that reads from manual_clock. The manual clock must
 * outlive the returned clock.
 */
junq_status junq_manual_clock_as_clock(junq_manual_clock *manual_clock,
                                       junq_clock *out);

#ifdef __cplusplus
}
#endif

#endif /* JUNQ_CLOCK_H */
