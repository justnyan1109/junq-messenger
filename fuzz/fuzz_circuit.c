#include "fuzz.h"

#include "circuit/circuit_wire.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    junq_circuit_setup_header setup;
    junq_circuit_data_header header;
    junq_circuit_rekey_info rekey;
    const uint8_t *cipher = NULL;
    size_t cipher_len = 0u;

    if (data == NULL) {
        return 0;
    }
    (void)junq_circuit_setup_parse(data, size, &setup, &cipher, &cipher_len);
    (void)junq_circuit_data_parse(data, size, &header, &cipher, &cipher_len);
    (void)junq_circuit_rekey_parse(data, size, &rekey);
    return 0;
}
