#include "fuzz.h"

#include "junq/envelope.h"

static junq_identity identity;
static int ready;

static void init_identity(void)
{
    if (ready) {
        return;
    }
    ready = 1;
    if (junq_crypto_init() != JUNQ_OK ||
        junq_identity_generate(&identity) != JUNQ_OK) {
        ready = 0;
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    uint8_t payload[JUNQ_ENVELOPE_MAX_PLAINTEXT];
    junq_envelope_info info;
    size_t payload_len = 0u;

    if (data == NULL) {
        return 0;
    }
    init_identity();
    if (!ready) {
        return 0;
    }
    (void)junq_envelope_open(&identity, &identity, data, size, 1000u,
                             payload, sizeof(payload), &payload_len, &info);
    return 0;
}
