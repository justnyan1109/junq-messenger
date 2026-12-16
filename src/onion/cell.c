#include "junq/cell.h"

#include <string.h>

static void junq_cell_wr16(uint8_t *out, uint16_t value)
{
    out[0] = (uint8_t)(value >> 8);
    out[1] = (uint8_t)value;
}

static uint16_t junq_cell_rd16(const uint8_t *in)
{
    return (uint16_t)(((uint16_t)in[0] << 8) | (uint16_t)in[1]);
}

size_t junq_cell_header_size(junq_kem_alg alg)
{
    size_t ct_len = junq_kem_ciphertext_size(alg);

    if (ct_len == 0u) {
        return 0u;
    }
    return JUNQ_CELL_COMMON_SIZE + ct_len;
}

static int junq_cell_size_valid(uint32_t cell_size)
{
    return cell_size == 4096u || cell_size == 8192u ||
           cell_size == 16384u;
}

junq_status junq_cell_header_encode(
    const junq_cell_header *header, uint16_t cipher_len,
    uint8_t out[JUNQ_CELL_MAX_HEADER], size_t *out_len)
{
    size_t header_size;
    size_t ct_len;

    if (header == NULL || out == NULL || out_len == NULL) {
        return JUNQ_ERR_INVALID;
    }
    ct_len = junq_kem_ciphertext_size(header->kem_alg);
    header_size = junq_cell_header_size(header->kem_alg);
    if (header_size == 0u || cipher_len < JUNQ_CELL_TAG_SIZE ||
        (size_t)cipher_len > JUNQ_CELL_MAX_CIPHER ||
        (header->type != JUNQ_CELL_DATA && header->type != JUNQ_CELL_COVER &&
         header->type != JUNQ_CELL_CONTROL)) {
        return JUNQ_ERR_INVALID;
    }
    memset(out, 0, header_size);
    out[0] = (uint8_t)JUNQ_CELL_MAGIC0;
    out[1] = (uint8_t)JUNQ_CELL_MAGIC1;
    out[2] = (uint8_t)JUNQ_CELL_MAGIC2;
    out[3] = (uint8_t)JUNQ_CELL_MAGIC3;
    out[JUNQ_CELL_VERSION_OFFSET] = JUNQ_CELL_VERSION;
    out[JUNQ_CELL_KEM_OFFSET] = (uint8_t)header->kem_alg;
    out[JUNQ_CELL_TYPE_OFFSET] = (uint8_t)header->type;
    junq_cell_wr16(out + JUNQ_CELL_FLAGS_OFFSET, header->flags);
    memcpy(out + JUNQ_CELL_ID_OFFSET, header->cell_id, JUNQ_CELL_ID_SIZE);
    out[JUNQ_CELL_TTL_OFFSET] = header->ttl;
    junq_cell_wr16(out + JUNQ_CELL_CIPHER_LEN_OFFSET, cipher_len);
    memcpy(out + JUNQ_CELL_KEM_CT_OFFSET, header->kem_ct, ct_len);
    *out_len = header_size;
    return JUNQ_OK;
}

junq_status junq_cell_create(junq_cell *out, uint32_t cell_size,
                             const junq_cell_header *header,
                             const uint8_t *cipher, size_t cipher_len)
{
    uint8_t encoded[JUNQ_CELL_MAX_HEADER];
    size_t header_size = 0u;
    junq_status status;

    if (out == NULL || header == NULL || cipher == NULL ||
        !junq_cell_size_valid(cell_size) ||
        cipher_len < JUNQ_CELL_TAG_SIZE ||
        cipher_len > JUNQ_CELL_MAX_CIPHER) {
        return JUNQ_ERR_INVALID;
    }
    status = junq_cell_header_encode(header, (uint16_t)cipher_len, encoded,
                                     &header_size);
    if (status != JUNQ_OK) {
        return status;
    }
    if (header_size + cipher_len > cell_size) {
        return JUNQ_ERR_LIMIT;
    }
    memset(out->bytes, 0, cell_size);
    memcpy(out->bytes, encoded, header_size);
    memcpy(out->bytes + header_size, cipher, cipher_len);
    status = junq_random(out->bytes + header_size + cipher_len,
                         cell_size - header_size - cipher_len);
    if (status != JUNQ_OK) {
        return status;
    }
    out->len = cell_size;
    return JUNQ_OK;
}

junq_status junq_cell_parse(const uint8_t *cell_bytes, size_t len,
                            junq_cell_header *out_header,
                            const uint8_t **out_cipher,
                            size_t *out_cipher_len)
{
    junq_kem_alg kem_alg;
    size_t header_size;
    size_t ct_len;
    uint16_t cipher_len;

    if (cell_bytes == NULL || out_header == NULL || out_cipher == NULL ||
        out_cipher_len == NULL || !junq_cell_size_valid((uint32_t)len)) {
        return JUNQ_ERR_INVALID;
    }
    if (cell_bytes[0] != (uint8_t)JUNQ_CELL_MAGIC0 ||
        cell_bytes[1] != (uint8_t)JUNQ_CELL_MAGIC1 ||
        cell_bytes[2] != (uint8_t)JUNQ_CELL_MAGIC2 ||
        cell_bytes[3] != (uint8_t)JUNQ_CELL_MAGIC3 ||
        cell_bytes[JUNQ_CELL_VERSION_OFFSET] != JUNQ_CELL_VERSION) {
        return JUNQ_ERR_INVALID;
    }
    kem_alg = (junq_kem_alg)cell_bytes[JUNQ_CELL_KEM_OFFSET];
    ct_len = junq_kem_ciphertext_size(kem_alg);
    header_size = junq_cell_header_size(kem_alg);
    if (header_size == 0u || len < header_size + JUNQ_CELL_TAG_SIZE) {
        return JUNQ_ERR_INVALID;
    }
    if (cell_bytes[JUNQ_CELL_TYPE_OFFSET] != (uint8_t)JUNQ_CELL_DATA &&
        cell_bytes[JUNQ_CELL_TYPE_OFFSET] != (uint8_t)JUNQ_CELL_COVER &&
        cell_bytes[JUNQ_CELL_TYPE_OFFSET] != (uint8_t)JUNQ_CELL_CONTROL) {
        return JUNQ_ERR_INVALID;
    }
    cipher_len = junq_cell_rd16(cell_bytes + JUNQ_CELL_CIPHER_LEN_OFFSET);
    if (cipher_len < JUNQ_CELL_TAG_SIZE ||
        header_size + (size_t)cipher_len > len) {
        return JUNQ_ERR_INVALID;
    }

    memset(out_header, 0, sizeof(*out_header));
    out_header->version = cell_bytes[JUNQ_CELL_VERSION_OFFSET];
    out_header->kem_alg = kem_alg;
    out_header->type = (junq_cell_type)cell_bytes[JUNQ_CELL_TYPE_OFFSET];
    out_header->flags = junq_cell_rd16(cell_bytes + JUNQ_CELL_FLAGS_OFFSET);
    memcpy(out_header->cell_id, cell_bytes + JUNQ_CELL_ID_OFFSET,
           JUNQ_CELL_ID_SIZE);
    out_header->ttl = cell_bytes[JUNQ_CELL_TTL_OFFSET];
    out_header->cipher_len = cipher_len;
    out_header->cell_size = (uint32_t)len;
    memcpy(out_header->kem_ct, cell_bytes + JUNQ_CELL_KEM_CT_OFFSET, ct_len);
    *out_cipher = cell_bytes + header_size;
    *out_cipher_len = cipher_len;
    return JUNQ_OK;
}
