#include "junq/buf.h"

#include <string.h>

junq_status junq_buf_init(junq_buf *buf, uint8_t *storage, size_t cap)
{
    if (buf == NULL || storage == NULL || cap == 0u) {
        return JUNQ_ERR_INVALID;
    }
    if (cap > JUNQ_MAX_BUF) {
        return JUNQ_ERR_LIMIT;
    }
    buf->data = storage;
    buf->cap = cap;
    buf->len = 0u;
    return JUNQ_OK;
}

void junq_buf_reset(junq_buf *buf)
{
    if (buf != NULL) {
        buf->len = 0u;
    }
}

size_t junq_buf_len(const junq_buf *buf)
{
    return (buf != NULL) ? buf->len : 0u;
}

size_t junq_buf_cap(const junq_buf *buf)
{
    return (buf != NULL) ? buf->cap : 0u;
}

size_t junq_buf_remaining(const junq_buf *buf)
{
    if (buf == NULL || buf->cap < buf->len) {
        return 0u;
    }
    return buf->cap - buf->len;
}

const uint8_t *junq_buf_data(const junq_buf *buf)
{
    return (buf != NULL) ? buf->data : NULL;
}

junq_status junq_buf_append(junq_buf *buf, const void *data, size_t len)
{
    if (buf == NULL || buf->data == NULL) {
        return JUNQ_ERR_INVALID;
    }
    if (len == 0u) {
        return JUNQ_OK;
    }
    if (data == NULL) {
        return JUNQ_ERR_INVALID;
    }
    if (len > junq_buf_remaining(buf)) {
        return JUNQ_ERR_LIMIT;
    }
    memmove(buf->data + buf->len, data, len);
    buf->len += len;
    return JUNQ_OK;
}

junq_status junq_buf_append_byte(junq_buf *buf, uint8_t byte)
{
    return junq_buf_append(buf, &byte, 1u);
}

junq_status junq_buf_consume(junq_buf *buf, size_t n)
{
    if (buf == NULL) {
        return JUNQ_ERR_INVALID;
    }
    if (n > buf->len) {
        return JUNQ_ERR_INVALID;
    }
    if (n == 0u) {
        return JUNQ_OK;
    }
    memmove(buf->data, buf->data + n, buf->len - n);
    buf->len -= n;
    return JUNQ_OK;
}

junq_status junq_buf_read(junq_buf *buf, void *out, size_t n)
{
    if (buf == NULL) {
        return JUNQ_ERR_INVALID;
    }
    if (n > buf->len) {
        return JUNQ_ERR_INVALID;
    }
    if (n != 0u && out == NULL) {
        return JUNQ_ERR_INVALID;
    }
    if (n != 0u) {
        memmove(out, buf->data, n);
        memmove(buf->data, buf->data + n, buf->len - n);
        buf->len -= n;
    }
    return JUNQ_OK;
}
