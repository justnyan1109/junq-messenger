#include "fuzz.h"

#include "junq/seed_history.h"
#include "junq/seedchain.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    junq_seedchain_checkpoint checkpoint;
    junq_seedchain_entry entries[8];
    size_t count = 0u;

    if (data == NULL) {
        return 0;
    }
    (void)junq_seedchain_checkpoint_decode(data, size, &checkpoint);
    if (size == JUNQ_SEED_HISTORY_REQ_SIZE) {
        junq_seed_history_request request;

        (void)junq_seed_history_request_decode(data, &request);
    }
    (void)junq_seed_history_response_decode(data, size, entries, 8u,
                                            &count, &checkpoint);
    return 0;
}
