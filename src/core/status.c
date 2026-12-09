#include "junq/status.h"

const char *junq_status_str(junq_status status)
{
    switch (status) {
    case JUNQ_OK:
        return "ok";
    case JUNQ_ERR_INVALID:
        return "invalid argument";
    case JUNQ_ERR_NOMEM:
        return "out of memory";
    case JUNQ_ERR_NOT_FOUND:
        return "not found";
    case JUNQ_ERR_TIMEOUT:
        return "timeout";
    case JUNQ_ERR_NO_ROUTE:
        return "no route";
    case JUNQ_ERR_BUSY:
        return "busy (re-entrant call rejected)";
    case JUNQ_ERR_AGAIN:
        return "try again (queue full)";
    case JUNQ_ERR_LIMIT:
        return "limit exceeded";
    case JUNQ_ERR_CRYPTO:
        return "cryptographic failure";
    case JUNQ_ERR_IO:
        return "input/output failure";
    case JUNQ_ERR_STATE:
        return "invalid state";
    case JUNQ_ERR_REPLAY:
        return "replay detected";
    case JUNQ_ERR_TTL:
        return "ttl expired";
    case JUNQ_ERR_ROLE:
        return "role not permitted";
    case JUNQ_ERR_CONFIG:
        return "invalid configuration";
    case JUNQ_ERR_UNSUPPORTED:
        return "unsupported operation";
    case JUNQ_ERR_POW:
        return "proof of work rejected";
    case JUNQ_ERR_STORAGE:
        return "storage failure";
    default:
        return "unknown error";
    }
}
