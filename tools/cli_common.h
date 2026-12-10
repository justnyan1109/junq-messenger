#ifndef JUNQ_CLI_COMMON_H
#define JUNQ_CLI_COMMON_H

#include <stddef.h>
#include <stdint.h>

#include "junq/identity.h"
#include "junq/status.h"

#ifdef __cplusplus
extern "C" {
#endif

int junq_cli_sleep_ms(unsigned ms);
int junq_cli_mkdir(const char *path);
const char *junq_cli_passphrase(const char *env_name);
int junq_cli_hex_encode(const uint8_t *in, size_t len, char *out, size_t cap);
int junq_cli_hex_decode(const char *in, uint8_t *out, size_t len);
void junq_cli_print_hex(const char *name, const uint8_t *data, size_t len);
int junq_cli_path_join(char *out, size_t cap, const char *dir,
                       const char *name);

#ifdef __cplusplus
}
#endif

#endif /* JUNQ_CLI_COMMON_H */
