#ifndef JUNQ_FUZZ_H
#define JUNQ_FUZZ_H

#include <stddef.h>
#include <stdint.h>

/*
 * Shared libFuzzer entry point. Targets are built either with Clang's
 * -fsanitize=fuzzer or as standalone smoke executables with fuzz_main.c.
 */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

#endif /* JUNQ_FUZZ_H */
