#ifndef JUNQ_CELL_H
#define JUNQ_CELL_H

#include <stddef.h>
#include <stdint.h>

#include "junq/crypto.h"
#include "junq/status.h"

#ifdef __cplusplus
extern "C" {
#endif

#define JUNQ_CELL_MAX_SIZE 16384u
#define JUNQ_CELL_MIN_SIZE 4096u
#define JUNQ_CELL_SIZE JUNQ_CELL_MAX_SIZE
#define JUNQ_CELL_ID_SIZE 16u
#define JUNQ_CELL_VERSION 1u
#define JUNQ_CELL_COMMON_SIZE 29u
#define JUNQ_CELL_MAX_HEADER \
    (JUNQ_CELL_COMMON_SIZE + JUNQ_HYBRID_KEM_CIPHERTEXT_SIZE)
#define JUNQ_CELL_TAG_SIZE JUNQ_TAG_SIZE
#define JUNQ_CELL_MAX_CIPHER \
    (JUNQ_CELL_MAX_SIZE - JUNQ_CELL_COMMON_SIZE - JUNQ_KEY_SIZE - \
     JUNQ_CELL_TAG_SIZE)

#define JUNQ_CELL_MAGIC0 'J'
#define JUNQ_CELL_MAGIC1 'C'
#define JUNQ_CELL_MAGIC2 'L'
#define JUNQ_CELL_MAGIC3 '1'

#define JUNQ_CELL_VERSION_OFFSET 4u
#define JUNQ_CELL_KEM_OFFSET 5u
#define JUNQ_CELL_TYPE_OFFSET 6u
#define JUNQ_CELL_FLAGS_OFFSET 7u
#define JUNQ_CELL_ID_OFFSET 9u
#define JUNQ_CELL_TTL_OFFSET 25u
#define JUNQ_CELL_CIPHER_LEN_OFFSET 26u
#define JUNQ_CELL_KEM_CT_OFFSET 28u

/* Cell header flag: relay forwards this onion cell without mix delay. */
#define JUNQ_CELL_FLAG_INSTANT 1u

typedef enum junq_cell_type {
    JUNQ_CELL_DATA = 1,
    JUNQ_CELL_COVER = 2,
    JUNQ_CELL_CONTROL = 3
} junq_cell_type;

typedef struct junq_cell_header {
    uint8_t version;
    junq_kem_alg kem_alg;
    junq_cell_type type;
    uint16_t flags;
    uint8_t cell_id[JUNQ_CELL_ID_SIZE];
    uint8_t ttl;
    uint16_t cipher_len; /* includes the 16-byte AEAD tag */
    uint32_t cell_size;
    uint8_t kem_ct[JUNQ_HYBRID_KEM_CIPHERTEXT_SIZE];
} junq_cell_header;

typedef struct junq_cell {
    uint8_t bytes[JUNQ_CELL_MAX_SIZE];
    size_t len;
} junq_cell;

size_t junq_cell_header_size(junq_kem_alg alg);

/* Writes the canonical header used as AEAD additional data. */
junq_status junq_cell_header_encode(
    const junq_cell_header *header, uint16_t cipher_len,
    uint8_t out[JUNQ_CELL_MAX_HEADER], size_t *out_len);

/*
 * Builds a fixed-size cell of cell_size (4096/8192/16384). cipher is
 * ciphertext || tag; the rest is random padding.
 */
junq_status junq_cell_create(junq_cell *out, uint32_t cell_size,
                             const junq_cell_header *header,
                             const uint8_t *cipher, size_t cipher_len);

/* Parses a variable-size cell and validates its declared suite/length. */
junq_status junq_cell_parse(const uint8_t *cell_bytes, size_t len,
                            junq_cell_header *out_header,
                            const uint8_t **out_cipher,
                            size_t *out_cipher_len);

#ifdef __cplusplus
}
#endif

#endif /* JUNQ_CELL_H */
