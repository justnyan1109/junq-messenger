#ifndef JUNQ_STATUS_H
#define JUNQ_STATUS_H

#ifdef __cplusplus
extern "C" {
#endif

/*
 * All public functions return junq_status. JUNQ_OK is zero, every error is
 * negative. No function returns a positive value as an error.
 */
typedef enum junq_status {
    JUNQ_OK = 0,
    JUNQ_ERR_INVALID = -1,
    JUNQ_ERR_NOMEM = -2,
    JUNQ_ERR_NOT_FOUND = -3,
    JUNQ_ERR_TIMEOUT = -4,
    JUNQ_ERR_NO_ROUTE = -5,
    JUNQ_ERR_BUSY = -6,
    JUNQ_ERR_AGAIN = -7,
    JUNQ_ERR_LIMIT = -8,
    JUNQ_ERR_CRYPTO = -9,
    JUNQ_ERR_IO = -10,
    JUNQ_ERR_STATE = -11,
    JUNQ_ERR_REPLAY = -12,
    JUNQ_ERR_TTL = -13,
    JUNQ_ERR_ROLE = -14,
    JUNQ_ERR_CONFIG = -15,
    JUNQ_ERR_UNSUPPORTED = -16,
    JUNQ_ERR_POW = -17,
    JUNQ_ERR_STORAGE = -18
} junq_status;

/*
 * Returns a static, human-readable, English string. Never NULL. The returned
 * pointer is valid for the lifetime of the process and must not be freed.
 */
const char *junq_status_str(junq_status status);

#ifdef __cplusplus
}
#endif

#endif /* JUNQ_STATUS_H */
