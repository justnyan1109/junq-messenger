#ifndef JUNQ_TRANSPORT_INTERNAL_H
#define JUNQ_TRANSPORT_INTERNAL_H

#include "junq/transport.h"

struct junq_transport {
    const junq_transport_ops *ops;
    void *ctx;
};

#endif /* JUNQ_TRANSPORT_INTERNAL_H */
