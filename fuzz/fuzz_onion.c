#include "fuzz.h"

#include <string.h>

#include "junq/identity.h"
#include "junq/onion.h"

static junq_identity relay;
static int ready;

static void init_identity(void)
{
    if (ready) {
        return;
    }
    ready = 1;
    if (junq_crypto_init() != JUNQ_OK ||
        junq_identity_generate(&relay) != JUNQ_OK) {
        ready = 0;
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    junq_cell cell;
    junq_onion_peeled peeled;

    if (data == NULL || size > JUNQ_CELL_MAX_SIZE) {
        return 0;
    }
    init_identity();
    if (!ready) {
        return 0;
    }
    memset(&cell, 0, sizeof(cell));
    memcpy(cell.bytes, data, size);
    cell.len = size;
    (void)junq_onion_peel(&relay, &cell, &peeled);
    return 0;
}
