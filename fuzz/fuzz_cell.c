#include "fuzz.h"

#include "junq/cell.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    junq_cell_header header;
    const uint8_t *cipher = NULL;
    size_t cipher_len = 0u;

    if (data == NULL) {
        return 0;
    }
    (void)junq_cell_parse(data, size, &header, &cipher, &cipher_len);
    return 0;
}
