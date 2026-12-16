#ifndef JUNQ_BUF_H
#define JUNQ_BUF_H

#include <stddef.h>
#include <stdint.h>

#include "junq/status.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Hard upper bound for any single junq_buf. */
#define JUNQ_MAX_BUF 65536u

/*
 * Bounded byte buffer over caller-provided storage. No allocation, no
 * hidden growth, no silent truncation: every operation either succeeds
 * completely or returns a negative status and leaves the contents unchanged.
 */
typedef struct junq_buf {
    uint8_t *data;
    size_t cap;
    size_t len;
} junq_buf;

/*
 * Binds buf to storage. cap is the usable byte capacity. Fails with
 * JUNQ_ERR_INVALID for NULL arguments or zero capacity, and with
 * JUNQ_ERR_LIMIT when cap > JUNQ_MAX_BUF.
 */
junq_status junq_buf_init(junq_buf *buf, uint8_t *storage, size_t cap);

void junq_buf_reset(junq_buf *buf);

size_t junq_buf_len(const junq_buf *buf);
size_t junq_buf_cap(const junq_buf *buf);
size_t junq_buf_remaining(const junq_buf *buf);

/* Read-only view of the first len bytes. NULL when buf is NULL. */
const uint8_t *junq_buf_data(const junq_buf *buf);

/*
 * Appends data. If len would exceed cap, returns JUNQ_ERR_LIMIT and changes
 * nothing. data may be NULL only when len == 0.
 */
junq_status junq_buf_append(junq_buf *buf, const void *data, size_t len);
junq_status junq_buf_append_byte(junq_buf *buf, uint8_t byte);

/* Drops the first n bytes. Returns JUNQ_ERR_INVALID when n > len. */
junq_status junq_buf_consume(junq_buf *buf, size_t n);

/*
 * Copies exactly n bytes from the front into out and consumes them. On
 * failure nothing is consumed. out may be NULL only when n == 0.
 */
junq_status junq_buf_read(junq_buf *buf, void *out, size_t n);

#ifdef __cplusplus
}
#endif

#endif /* JUNQ_BUF_H */
