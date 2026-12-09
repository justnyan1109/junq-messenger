#ifndef JUNQ_CELL_H
#define JUNQ_CELL_H

#include <stddef.h>
#include <stdint.h>

#include "junq/crypto.h"
#include "junq/status.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * v0 PQ cell. Fixed wire size is 16 KiB because a hybrid KEM ciphertext
 * (1120 bytes) and a hybrid envelope (6671 bytes) do not fit in 4 KiB.
 */
#define JUNQ_CELL_SIZE 16384u
#define JUNQ_CELL_ID_SIZE 16u
#define JUNQ_CELL_VERSION 1u
#define JUNQ_CELL_HEADER_SIZE 1148u
#define JUNQ_CELL_VERSION_OFFSET 4u
#define JUNQ_CELL_TYPE_OFFSET 5u
#define JUNQ_CELL_TTL_OFFSET 24u
#define JUNQ_CELL_CIPHER_LEN_OFFSET 25u
#define JUNQ_CELL_TAG_SIZE JUNQ_TAG_SIZE
#define JUNQ_CELL_MAX_CIPHER \
    (JUNQ_CELL_SIZE - JUNQ_CELL_HEADER_SIZE - JUNQ_CELL_TAG_SIZE)

#define JUNQ_CELL_MAGIC0 'J'
#define JUNQ_CELL_MAGIC1 'C'
#define JUNQ_CELL_MAGIC2 'L'
#define JUNQ_CELL_MAGIC3 '1'

typedef enum junq_cell_type {
    JUNQ_CELL_DATA = 1,
    JUNQ_CELL_COVER = 2,
    JUNQ_CELL_CONTROL = 3
} junq_cell_type;

typedef struct junq_cell_header {
    uint8_t version;
    junq_cell_type type;
    uint16_t flags;
    uint8_t cell_id[JUNQ_CELL_ID_SIZE];
    uint8_t ttl;
    uint16_t cipher_len; /* includes the 16-byte AEAD tag */
    uint8_t kem_ct[JUNQ_HYBRID_KEM_CIPHERTEXT_SIZE];
} junq_cell_header;

typedef struct junq_cell {
    uint8_t bytes[JUNQ_CELL_SIZE];
} junq_cell;

/* Canonical 1148-byte header encoding, used as AEAD additional data. */
junq_status junq_cell_header_encode(
    const junq_cell_header *header, uint16_t cipher_len,
    uint8_t out[JUNQ_CELL_HEADER_SIZE]);

/*
 * Builds a fixed-size cell. cipher is ciphertext || tag with cipher_len
 * bytes; the rest of the cell is filled with random padding.
 */
junq_status junq_cell_create(junq_cell *out,
                             const junq_cell_header *header,
                             const uint8_t *cipher, size_t cipher_len);

/*
 * Parses and validates the header. cipher points into cell bytes and is
 * borrowed until the caller is done with the cell. It does not verify AEAD.
 */
junq_status junq_cell_parse(const uint8_t *cell_bytes, size_t len,
                            junq_cell_header *out_header,
                            const uint8_t **out_cipher,
                            size_t *out_cipher_len);

#ifdef __cplusplus
}
#endif

#endif /* JUNQ_CELL_H */
