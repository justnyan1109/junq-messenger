#include "fuzz.h"

#include "junq/storage.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    junq_storage_record_info info;
    uint8_t hash[JUNQ_HASH_SIZE];

    if (data == NULL) {
        return 0;
    }
    if (junq_storage_record_inspect(data, size, &info) == JUNQ_OK) {
        (void)junq_storage_record_hash(data, size, hash);
    }
    if (size <= 262144u) {
        junq_storage *storage = junq_storage_import(data, size);

        if (storage != NULL) {
            junq_storage_free(storage);
        }
    }
    return 0;
}
