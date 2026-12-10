#ifndef JUNQ_IDENTITY_FILE_H
#define JUNQ_IDENTITY_FILE_H

#include "junq/identity.h"
#include "junq/status.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Encrypted private identity file:
 *   "JQID1" | version | Argon2id params | salt | nonce | cipher_len | cipher
 * The passphrase is a C string; the file does not store it.
 */
junq_status junq_identity_save(const char *path,
                               const junq_identity *identity,
                               const char *passphrase);
junq_status junq_identity_load(const char *path, const char *passphrase,
                               junq_identity *identity);

/*
 * Public contact bundle (no secrets), text format:
 *   JQPUB1
 *   <sign_pk hex>
 *   <kem_pk hex>
 */
junq_status junq_identity_public_save(const char *path,
                                      const junq_identity *identity);
junq_status junq_identity_public_load(const char *path,
                                      junq_identity *identity);

#ifdef __cplusplus
}
#endif

#endif /* JUNQ_IDENTITY_FILE_H */
