#include "fuzz.h"

#include "junq/descriptor.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    junq_service_descriptor descriptor;

    if (data == NULL || size < JUNQ_DESCRIPTOR_SIZE) {
        return 0;
    }
    (void)junq_descriptor_verify(data, 0u, &descriptor);
    (void)junq_descriptor_verify(data, UINT64_MAX, &descriptor);
    return 0;
}
