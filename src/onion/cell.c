#include "junq/cell.h"

#include <string.h>

#define JUNQ_CELL_OFF_MAGIC 0u
#define JUNQ_CELL_OFF_VERSION 4u
#define JUNQ_CELL_OFF_TYPE 5u
#define JUNQ_CELL_OFF_FLAGS 6u
#define JUNQ_CELL_OFF_CELL_ID 8u
#define JUNQ_CELL_OFF_TTL 24u
#define JUNQ_CELL_OFF_CIPHER_LEN 25u
#define JUNQ_CELL_OFF_KEM_CT 27u
#define JUNQ_CELL_OFF_RESERVED 1147u

static void junq_cell_wr16(uint8_t *out, uint16_t value)
{
    out[0] = (uint8_t)(value >> 8);
    out[1] = (uint8_t)value;
}

static uint16_t junq_cell_rd16(const uint8_t *in)
{
    return (uint16_t)(((uint16_t)in[0] << 8) | (uint16_t)in[1]);
}

junq_status junq_cell_header_encode(
    const junq_cell_header *header, uint16_t cipher_len,
    uint8_t out[JUNQ_CELL_HEADER_SIZE])
{
    if (header == NULL || out == NULL ||
        cipher_len < JUNQ_CELL_TAG_SIZE ||
        cipher_len > JUNQ_CELL_MAX_CIPHER ||
        (header->type != JUNQ_CELL_DATA && header->type != JUNQ_CELL_COVER &&
         header->type != JUNQ_CELL_CONTROL)) {
        return JUNQ_ERR_INVALID;
    }
    memset(out, 0, JUNQ_CELL_HEADER_SIZE);
    out[JUNQ_CELL_OFF_MAGIC + 0u] = (uint8_t)JUNQ_CELL_MAGIC0;
    out[JUNQ_CELL_OFF_MAGIC + 1u] = (uint8_t)JUNQ_CELL_MAGIC1;
    out[JUNQ_CELL_OFF_MAGIC + 2u] = (uint8_t)JUNQ_CELL_MAGIC2;
    out[JUNQ_CELL_OFF_MAGIC + 3u] = (uint8_t)JUNQ_CELL_MAGIC3;
    out[JUNQ_CELL_OFF_VERSION] = JUNQ_CELL_VERSION;
    out[JUNQ_CELL_OFF_TYPE] = (uint8_t)header->type;
    junq_cell_wr16(out + JUNQ_CELL_OFF_FLAGS, header->flags);
    memcpy(out + JUNQ_CELL_OFF_CELL_ID, header->cell_id, JUNQ_CELL_ID_SIZE);
    out[JUNQ_CELL_OFF_TTL] = header->ttl;
    junq_cell_wr16(out + JUNQ_CELL_OFF_CIPHER_LEN, cipher_len);
    memcpy(out + JUNQ_CELL_OFF_KEM_CT, header->kem_ct,
           JUNQ_HYBRID_KEM_CIPHERTEXT_SIZE);
    out[JUNQ_CELL_OFF_RESERVED] = 0u;
    return JUNQ_OK;
}

junq_status junq_cell_create(junq_cell *out,
                             const junq_cell_header *header,
                             const uint8_t *cipher, size_t cipher_len)
{
    junq_status status;

    if (out == NULL || header == NULL || cipher == NULL ||
        cipher_len < JUNQ_CELL_TAG_SIZE ||
        cipher_len > JUNQ_CELL_MAX_CIPHER) {
        return JUNQ_ERR_INVALID;
    }

    status = junq_cell_header_encode(header, (uint16_t)cipher_len,
                                     out->bytes);
    if (status != JUNQ_OK) {
        return status;
    }
    memcpy(out->bytes + JUNQ_CELL_HEADER_SIZE, cipher, cipher_len);

    status = junq_random(out->bytes + JUNQ_CELL_HEADER_SIZE + cipher_len,
                         JUNQ_CELL_SIZE - JUNQ_CELL_HEADER_SIZE - cipher_len);
    return status;
}

junq_status junq_cell_parse(const uint8_t *cell_bytes, size_t len,
                            junq_cell_header *out_header,
                            const uint8_t **out_cipher,
                            size_t *out_cipher_len)
{
    uint16_t cipher_len;

    if (cell_bytes == NULL || out_header == NULL || out_cipher == NULL ||
        out_cipher_len == NULL || len != JUNQ_CELL_SIZE) {
        return JUNQ_ERR_INVALID;
    }
    if (cell_bytes[JUNQ_CELL_OFF_MAGIC + 0u] != (uint8_t)JUNQ_CELL_MAGIC0 ||
        cell_bytes[JUNQ_CELL_OFF_MAGIC + 1u] != (uint8_t)JUNQ_CELL_MAGIC1 ||
        cell_bytes[JUNQ_CELL_OFF_MAGIC + 2u] != (uint8_t)JUNQ_CELL_MAGIC2 ||
        cell_bytes[JUNQ_CELL_OFF_MAGIC + 3u] != (uint8_t)JUNQ_CELL_MAGIC3) {
        return JUNQ_ERR_INVALID;
    }
    if (cell_bytes[JUNQ_CELL_OFF_VERSION] != JUNQ_CELL_VERSION) {
        return JUNQ_ERR_INVALID;
    }
    if (cell_bytes[JUNQ_CELL_OFF_TYPE] != (uint8_t)JUNQ_CELL_DATA &&
        cell_bytes[JUNQ_CELL_OFF_TYPE] != (uint8_t)JUNQ_CELL_COVER &&
        cell_bytes[JUNQ_CELL_OFF_TYPE] != (uint8_t)JUNQ_CELL_CONTROL) {
        return JUNQ_ERR_INVALID;
    }
    cipher_len = junq_cell_rd16(cell_bytes + JUNQ_CELL_OFF_CIPHER_LEN);
    if (cipher_len < JUNQ_CELL_TAG_SIZE ||
        cipher_len > JUNQ_CELL_MAX_CIPHER ||
        JUNQ_CELL_HEADER_SIZE + (size_t)cipher_len > len) {
        return JUNQ_ERR_INVALID;
    }

    memset(out_header, 0, sizeof(*out_header));
    out_header->version = cell_bytes[JUNQ_CELL_OFF_VERSION];
    out_header->type = (junq_cell_type)cell_bytes[JUNQ_CELL_OFF_TYPE];
    out_header->flags = junq_cell_rd16(cell_bytes + JUNQ_CELL_OFF_FLAGS);
    memcpy(out_header->cell_id, cell_bytes + JUNQ_CELL_OFF_CELL_ID,
           JUNQ_CELL_ID_SIZE);
    out_header->ttl = cell_bytes[JUNQ_CELL_OFF_TTL];
    out_header->cipher_len = cipher_len;
    memcpy(out_header->kem_ct, cell_bytes + JUNQ_CELL_OFF_KEM_CT,
           JUNQ_HYBRID_KEM_CIPHERTEXT_SIZE);
    *out_cipher = cell_bytes + JUNQ_CELL_HEADER_SIZE;
    *out_cipher_len = cipher_len;
    return JUNQ_OK;
}
