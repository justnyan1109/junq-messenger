#include "fuzz.h"

#include "junq/config.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    junq_config config;

    if (data == NULL) {
        return 0;
    }
    junq_config_init(&config);
    (void)junq_config_parse(&config, (const char *)data, size);
    return 0;
}
