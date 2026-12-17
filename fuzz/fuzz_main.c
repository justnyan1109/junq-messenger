#include "fuzz.h"

#include <stdio.h>
#include <string.h>

static void junq_fuzz_run(const uint8_t *data, size_t len)
{
    (void)LLVMFuzzerTestOneInput(data, len);
}

int main(int argc, char **argv)
{
    static const uint8_t empty = 0u;
    static const char *const magics[] = {
        "JCL1", "JCS1", "JCD1", "JRK1", "JDS1", "JRPT1\n", "{",
        "JPX1", "JBS1", "JFS1", "JHS1", "JHR1", "JQST", "JSY1", "JBP1",
    };
    uint8_t buf[16384];
    unsigned state = 0x12345678u;
    size_t i;

    if (argc > 1) {
        for (i = 1u; i < (size_t)argc; i++) {
            FILE *file = fopen(argv[i], "rb");

            if (file == NULL) {
                continue;
            }
            for (;;) {
                size_t got = fread(buf, 1u, sizeof(buf), file);

                if (got == 0u) {
                    break;
                }
                junq_fuzz_run(buf, got);
            }
            fclose(file);
        }
        return 0;
    }

    junq_fuzz_run(&empty, 0u);
    for (i = 0u; i < sizeof(magics) / sizeof(magics[0]); i++) {
        junq_fuzz_run((const uint8_t *)magics[i], strlen(magics[i]));
    }
    for (i = 0u; i < 2048u; i++) {
        size_t len = i % sizeof(buf);
        size_t j;

        for (j = 0u; j < len; j++) {
            state = state * 1103515245u + 12345u;
            buf[j] = (uint8_t)(state >> 16);
        }
        junq_fuzz_run(buf, len);
    }
    return 0;
}
