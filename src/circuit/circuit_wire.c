#include "circuit/circuit_wire.h"

#include <string.h>

#define JUNQ_CIRCUIT_SETUP_OFF_VERSION 4u
#define JUNQ_CIRCUIT_SETUP_OFF_KEM 5u
#define JUNQ_CIRCUIT_SETUP_OFF_FLAGS 6u
#define JUNQ_CIRCUIT_SETUP_OFF_CELL_ID 8u
#define JUNQ_CIRCUIT_SETUP_OFF_CIRCUIT_ID 24u
#define JUNQ_CIRCUIT_SETUP_OFF_TTL 40u
#define JUNQ_CIRCUIT_SETUP_OFF_CIPHER_LEN 41u
#define JUNQ_CIRCUIT_SETUP_OFF_KEM_CT 43u

#define JUNQ_CIRCUIT_DATA_OFF_VERSION 4u
#define JUNQ_CIRCUIT_DATA_OFF_FLAGS 5u
#define JUNQ_CIRCUIT_DATA_OFF_CIRCUIT_ID 7u
#define JUNQ_CIRCUIT_DATA_OFF_SEQ 23u
#define JUNQ_CIRCUIT_DATA_OFF_TTL 31u
#define JUNQ_CIRCUIT_DATA_OFF_CIPHER_LEN 32u

#define JUNQ_CIRCUIT_REKEY_OFF_VERSION 4u
#define JUNQ_CIRCUIT_REKEY_OFF_ALG 5u
#define JUNQ_CIRCUIT_REKEY_OFF_RESERVED 6u
#define JUNQ_CIRCUIT_REKEY_OFF_CELL_ID 8u
#define JUNQ_CIRCUIT_REKEY_OFF_KEM_CT_LEN 24u
#define JUNQ_CIRCUIT_REKEY_OFF_KEM_CT 26u

static void junq_circuit_wr16(uint8_t *out, uint16_t value)
{
    out[0] = (uint8_t)(value >> 8);
    out[1] = (uint8_t)value;
}

static uint16_t junq_circuit_rd16(const uint8_t *in)
{
    return (uint16_t)(((uint16_t)in[0] << 8) | (uint16_t)in[1]);
}

static void junq_circuit_wr64(uint8_t *out, uint64_t value)
{
    out[0] = (uint8_t)(value >> 56);
    out[1] = (uint8_t)(value >> 48);
    out[2] = (uint8_t)(value >> 40);
    out[3] = (uint8_t)(value >> 32);
    out[4] = (uint8_t)(value >> 24);
    out[5] = (uint8_t)(value >> 16);
    out[6] = (uint8_t)(value >> 8);
    out[7] = (uint8_t)value;
}

static uint64_t junq_circuit_rd64(const uint8_t *in)
{
    return ((uint64_t)in[0] << 56) | ((uint64_t)in[1] << 48) |
           ((uint64_t)in[2] << 40) | ((uint64_t)in[3] << 32) |
           ((uint64_t)in[4] << 24) | ((uint64_t)in[5] << 16) |
           ((uint64_t)in[6] << 8) | (uint64_t)in[7];
}

size_t junq_circuit_setup_header_size(junq_kem_alg alg)
{
    size_t ct_len = junq_kem_ciphertext_size(alg);

    return (ct_len == 0u) ? 0u : JUNQ_CIRCUIT_SETUP_COMMON + ct_len;
}

size_t junq_circuit_data_header_size(void)
{
    return JUNQ_CIRCUIT_DATA_COMMON;
}

junq_status junq_circuit_setup_header_encode(
    const junq_circuit_setup_header *header, uint16_t cipher_len,
    uint8_t out[JUNQ_CIRCUIT_SETUP_MAX_HEADER], size_t *out_len)
{
    size_t ct_len;
    size_t header_size;

    if (header == NULL || out == NULL || out_len == NULL ||
        cipher_len < JUNQ_TAG_SIZE) {
        return JUNQ_ERR_INVALID;
    }
    ct_len = junq_kem_ciphertext_size(header->kem_alg);
    header_size = junq_circuit_setup_header_size(header->kem_alg);
    if (ct_len == 0u || header_size == 0u) {
        return JUNQ_ERR_UNSUPPORTED;
    }
    memset(out, 0, header_size);
    out[0] = (uint8_t)JUNQ_CIRCUIT_SETUP_MAGIC0;
    out[1] = (uint8_t)JUNQ_CIRCUIT_SETUP_MAGIC1;
    out[2] = (uint8_t)JUNQ_CIRCUIT_SETUP_MAGIC2;
    out[3] = (uint8_t)JUNQ_CIRCUIT_SETUP_MAGIC3;
    out[JUNQ_CIRCUIT_SETUP_OFF_VERSION] = JUNQ_CIRCUIT_VERSION;
    out[JUNQ_CIRCUIT_SETUP_OFF_KEM] = (uint8_t)header->kem_alg;
    junq_circuit_wr16(out + JUNQ_CIRCUIT_SETUP_OFF_FLAGS, header->flags);
    memcpy(out + JUNQ_CIRCUIT_SETUP_OFF_CELL_ID, header->cell_id,
           JUNQ_CELL_ID_SIZE);
    memcpy(out + JUNQ_CIRCUIT_SETUP_OFF_CIRCUIT_ID, header->circuit_id,
           JUNQ_CIRCUIT_ID_SIZE);
    out[JUNQ_CIRCUIT_SETUP_OFF_TTL] = header->ttl;
    junq_circuit_wr16(out + JUNQ_CIRCUIT_SETUP_OFF_CIPHER_LEN, cipher_len);
    memcpy(out + JUNQ_CIRCUIT_SETUP_OFF_KEM_CT, header->kem_ct, ct_len);
    *out_len = header_size;
    return JUNQ_OK;
}

junq_status junq_circuit_data_header_encode(
    const junq_circuit_data_header *header, uint16_t cipher_len,
    uint8_t out[JUNQ_CIRCUIT_DATA_COMMON], size_t *out_len)
{
    if (header == NULL || out == NULL || out_len == NULL ||
        cipher_len < JUNQ_TAG_SIZE) {
        return JUNQ_ERR_INVALID;
    }
    memset(out, 0, JUNQ_CIRCUIT_DATA_COMMON);
    out[0] = (uint8_t)JUNQ_CIRCUIT_DATA_MAGIC0;
    out[1] = (uint8_t)JUNQ_CIRCUIT_DATA_MAGIC1;
    out[2] = (uint8_t)JUNQ_CIRCUIT_DATA_MAGIC2;
    out[3] = (uint8_t)JUNQ_CIRCUIT_DATA_MAGIC3;
    out[JUNQ_CIRCUIT_DATA_OFF_VERSION] = JUNQ_CIRCUIT_VERSION;
    junq_circuit_wr16(out + JUNQ_CIRCUIT_DATA_OFF_FLAGS, header->flags);
    memcpy(out + JUNQ_CIRCUIT_DATA_OFF_CIRCUIT_ID, header->circuit_id,
           JUNQ_CIRCUIT_ID_SIZE);
    junq_circuit_wr64(out + JUNQ_CIRCUIT_DATA_OFF_SEQ, header->seq);
    out[JUNQ_CIRCUIT_DATA_OFF_TTL] = header->ttl;
    junq_circuit_wr16(out + JUNQ_CIRCUIT_DATA_OFF_CIPHER_LEN, cipher_len);
    *out_len = JUNQ_CIRCUIT_DATA_COMMON;
    return JUNQ_OK;
}

static int junq_circuit_size_valid(uint32_t cell_size)
{
    return cell_size == 4096u || cell_size == 8192u ||
           cell_size == 16384u;
}

junq_status junq_circuit_setup_create(
    junq_circuit_cell *out, uint32_t cell_size,
    const junq_circuit_setup_header *header, const uint8_t *cipher,
    size_t cipher_len)
{
    size_t header_size;
    size_t ct_len;
    junq_status status;

    if (out == NULL || header == NULL || cipher == NULL ||
        !junq_circuit_size_valid(cell_size) ||
        cipher_len < JUNQ_TAG_SIZE || cipher_len > JUNQ_CELL_MAX_CIPHER) {
        return JUNQ_ERR_INVALID;
    }
    ct_len = junq_kem_ciphertext_size(header->kem_alg);
    header_size = junq_circuit_setup_header_size(header->kem_alg);
    if (ct_len == 0u || header_size == 0u ||
        header_size + cipher_len > cell_size) {
        return JUNQ_ERR_LIMIT;
    }
    memset(out->bytes, 0, cell_size);
    out->bytes[0] = (uint8_t)JUNQ_CIRCUIT_SETUP_MAGIC0;
    out->bytes[1] = (uint8_t)JUNQ_CIRCUIT_SETUP_MAGIC1;
    out->bytes[2] = (uint8_t)JUNQ_CIRCUIT_SETUP_MAGIC2;
    out->bytes[3] = (uint8_t)JUNQ_CIRCUIT_SETUP_MAGIC3;
    out->bytes[JUNQ_CIRCUIT_SETUP_OFF_VERSION] = JUNQ_CIRCUIT_VERSION;
    out->bytes[JUNQ_CIRCUIT_SETUP_OFF_KEM] = (uint8_t)header->kem_alg;
    junq_circuit_wr16(out->bytes + JUNQ_CIRCUIT_SETUP_OFF_FLAGS,
                      header->flags);
    memcpy(out->bytes + JUNQ_CIRCUIT_SETUP_OFF_CELL_ID, header->cell_id,
           JUNQ_CELL_ID_SIZE);
    memcpy(out->bytes + JUNQ_CIRCUIT_SETUP_OFF_CIRCUIT_ID,
           header->circuit_id, JUNQ_CIRCUIT_ID_SIZE);
    out->bytes[JUNQ_CIRCUIT_SETUP_OFF_TTL] = header->ttl;
    junq_circuit_wr16(out->bytes + JUNQ_CIRCUIT_SETUP_OFF_CIPHER_LEN,
                      (uint16_t)cipher_len);
    memcpy(out->bytes + JUNQ_CIRCUIT_SETUP_OFF_KEM_CT, header->kem_ct,
           ct_len);
    out->bytes[JUNQ_CIRCUIT_SETUP_OFF_KEM_CT + ct_len] = 0u;
    memcpy(out->bytes + header_size, cipher, cipher_len);
    status = junq_random(out->bytes + header_size + cipher_len,
                         cell_size - header_size - cipher_len);
    if (status != JUNQ_OK) {
        return status;
    }
    out->len = cell_size;
    return JUNQ_OK;
}

junq_status junq_circuit_setup_create_raw(
    junq_circuit_cell *out, const junq_circuit_setup_header *header,
    const uint8_t *cipher, size_t cipher_len)
{
    uint8_t encoded[JUNQ_CIRCUIT_SETUP_MAX_HEADER];
    size_t header_size = 0u;
    junq_status status;

    if (out == NULL || header == NULL || cipher == NULL ||
        cipher_len < JUNQ_TAG_SIZE ||
        cipher_len > JUNQ_CELL_MAX_CIPHER) {
        return JUNQ_ERR_INVALID;
    }
    status = junq_circuit_setup_header_encode(header, (uint16_t)cipher_len,
                                              encoded, &header_size);
    if (status != JUNQ_OK) {
        return status;
    }
    if (header_size + cipher_len > JUNQ_CIRCUIT_MAX_CELL) {
        return JUNQ_ERR_LIMIT;
    }
    memcpy(out->bytes, encoded, header_size);
    memcpy(out->bytes + header_size, cipher, cipher_len);
    out->len = header_size + cipher_len;
    return JUNQ_OK;
}

junq_status junq_circuit_setup_parse(
    const uint8_t *bytes, size_t len, junq_circuit_setup_header *header,
    const uint8_t **cipher, size_t *cipher_len)
{
    junq_kem_alg kem_alg;
    size_t ct_len;
    size_t header_size;
    uint16_t wire_cipher_len;

    if (bytes == NULL || header == NULL || cipher == NULL ||
        cipher_len == NULL || len < JUNQ_CIRCUIT_SETUP_COMMON) {
        return JUNQ_ERR_INVALID;
    }
    if (bytes[0] != (uint8_t)JUNQ_CIRCUIT_SETUP_MAGIC0 ||
        bytes[1] != (uint8_t)JUNQ_CIRCUIT_SETUP_MAGIC1 ||
        bytes[2] != (uint8_t)JUNQ_CIRCUIT_SETUP_MAGIC2 ||
        bytes[3] != (uint8_t)JUNQ_CIRCUIT_SETUP_MAGIC3 ||
        bytes[JUNQ_CIRCUIT_SETUP_OFF_VERSION] != JUNQ_CIRCUIT_VERSION) {
        return JUNQ_ERR_INVALID;
    }
    kem_alg = (junq_kem_alg)bytes[JUNQ_CIRCUIT_SETUP_OFF_KEM];
    ct_len = junq_kem_ciphertext_size(kem_alg);
    header_size = junq_circuit_setup_header_size(kem_alg);
    if (ct_len == 0u || header_size == 0u ||
        len < header_size + JUNQ_TAG_SIZE) {
        return JUNQ_ERR_INVALID;
    }
    wire_cipher_len = junq_circuit_rd16(
        bytes + JUNQ_CIRCUIT_SETUP_OFF_CIPHER_LEN);
    if (wire_cipher_len < JUNQ_TAG_SIZE ||
        header_size + (size_t)wire_cipher_len > len) {
        return JUNQ_ERR_INVALID;
    }
    memset(header, 0, sizeof(*header));
    header->kem_alg = kem_alg;
    header->flags = junq_circuit_rd16(
        bytes + JUNQ_CIRCUIT_SETUP_OFF_FLAGS);
    memcpy(header->cell_id, bytes + JUNQ_CIRCUIT_SETUP_OFF_CELL_ID,
           JUNQ_CELL_ID_SIZE);
    memcpy(header->circuit_id, bytes + JUNQ_CIRCUIT_SETUP_OFF_CIRCUIT_ID,
           JUNQ_CIRCUIT_ID_SIZE);
    header->ttl = bytes[JUNQ_CIRCUIT_SETUP_OFF_TTL];
    header->cipher_len = wire_cipher_len;
    header->cell_size = (uint32_t)len;
    memcpy(header->kem_ct, bytes + JUNQ_CIRCUIT_SETUP_OFF_KEM_CT, ct_len);
    *cipher = bytes + header_size;
    *cipher_len = wire_cipher_len;
    return JUNQ_OK;
}

junq_status junq_circuit_data_create(
    junq_circuit_cell *out, uint32_t cell_size,
    const junq_circuit_data_header *header, const uint8_t *cipher,
    size_t cipher_len)
{
    junq_status status;

    if (out == NULL || header == NULL || cipher == NULL ||
        !junq_circuit_size_valid(cell_size) ||
        cipher_len < JUNQ_TAG_SIZE || cipher_len > JUNQ_CELL_MAX_CIPHER ||
        JUNQ_CIRCUIT_DATA_COMMON + cipher_len > cell_size) {
        return JUNQ_ERR_INVALID;
    }
    memset(out->bytes, 0, cell_size);
    out->bytes[0] = (uint8_t)JUNQ_CIRCUIT_DATA_MAGIC0;
    out->bytes[1] = (uint8_t)JUNQ_CIRCUIT_DATA_MAGIC1;
    out->bytes[2] = (uint8_t)JUNQ_CIRCUIT_DATA_MAGIC2;
    out->bytes[3] = (uint8_t)JUNQ_CIRCUIT_DATA_MAGIC3;
    out->bytes[JUNQ_CIRCUIT_DATA_OFF_VERSION] = JUNQ_CIRCUIT_VERSION;
    junq_circuit_wr16(out->bytes + JUNQ_CIRCUIT_DATA_OFF_FLAGS,
                      header->flags);
    memcpy(out->bytes + JUNQ_CIRCUIT_DATA_OFF_CIRCUIT_ID,
           header->circuit_id, JUNQ_CIRCUIT_ID_SIZE);
    junq_circuit_wr64(out->bytes + JUNQ_CIRCUIT_DATA_OFF_SEQ, header->seq);
    out->bytes[JUNQ_CIRCUIT_DATA_OFF_TTL] = header->ttl;
    junq_circuit_wr16(out->bytes + JUNQ_CIRCUIT_DATA_OFF_CIPHER_LEN,
                      (uint16_t)cipher_len);
    out->bytes[JUNQ_CIRCUIT_DATA_OFF_CIPHER_LEN + 2u] = 0u;
    memcpy(out->bytes + JUNQ_CIRCUIT_DATA_COMMON, cipher, cipher_len);
    status = junq_random(out->bytes + JUNQ_CIRCUIT_DATA_COMMON + cipher_len,
                         cell_size - JUNQ_CIRCUIT_DATA_COMMON - cipher_len);
    if (status != JUNQ_OK) {
        return status;
    }
    out->len = cell_size;
    return JUNQ_OK;
}

junq_status junq_circuit_data_parse(const uint8_t *bytes, size_t len,
                                    junq_circuit_data_header *header,
                                    const uint8_t **cipher,
                                    size_t *cipher_len)
{
    uint16_t wire_cipher_len;

    if (bytes == NULL || header == NULL || cipher == NULL ||
        cipher_len == NULL || !junq_circuit_size_valid((uint32_t)len)) {
        return JUNQ_ERR_INVALID;
    }
    if (bytes[0] != (uint8_t)JUNQ_CIRCUIT_DATA_MAGIC0 ||
        bytes[1] != (uint8_t)JUNQ_CIRCUIT_DATA_MAGIC1 ||
        bytes[2] != (uint8_t)JUNQ_CIRCUIT_DATA_MAGIC2 ||
        bytes[3] != (uint8_t)JUNQ_CIRCUIT_DATA_MAGIC3 ||
        bytes[JUNQ_CIRCUIT_DATA_OFF_VERSION] != JUNQ_CIRCUIT_VERSION) {
        return JUNQ_ERR_INVALID;
    }
    wire_cipher_len = junq_circuit_rd16(
        bytes + JUNQ_CIRCUIT_DATA_OFF_CIPHER_LEN);
    if (wire_cipher_len < JUNQ_TAG_SIZE ||
        JUNQ_CIRCUIT_DATA_COMMON + (size_t)wire_cipher_len > len) {
        return JUNQ_ERR_INVALID;
    }
    memset(header, 0, sizeof(*header));
    header->flags = junq_circuit_rd16(bytes + JUNQ_CIRCUIT_DATA_OFF_FLAGS);
    memcpy(header->circuit_id, bytes + JUNQ_CIRCUIT_DATA_OFF_CIRCUIT_ID,
           JUNQ_CIRCUIT_ID_SIZE);
    header->seq = junq_circuit_rd64(bytes + JUNQ_CIRCUIT_DATA_OFF_SEQ);
    header->ttl = bytes[JUNQ_CIRCUIT_DATA_OFF_TTL];
    header->cipher_len = wire_cipher_len;
    header->cell_size = (uint32_t)len;
    *cipher = bytes + JUNQ_CIRCUIT_DATA_COMMON;
    *cipher_len = wire_cipher_len;
    return JUNQ_OK;
}

junq_status junq_circuit_derive_setup(
    const uint8_t cell_id[JUNQ_CELL_ID_SIZE], const uint8_t *kem_ct,
    size_t kem_ct_len, const uint8_t shared[JUNQ_KEY_SIZE],
    uint8_t key[JUNQ_KEY_SIZE], uint8_t nonce[JUNQ_NONCE_SIZE])
{
    static const uint8_t info[] = "junq-circuit-setup-v1";
    static const uint8_t nonce_info[] = "junq-circuit-setup-nonce-v1";
    uint8_t salt_input[JUNQ_CELL_ID_SIZE + JUNQ_HYBRID_KEM_CIPHERTEXT_SIZE];
    uint8_t nonce_input[sizeof(nonce_info) - 1u + JUNQ_CELL_ID_SIZE +
                        JUNQ_HYBRID_KEM_CIPHERTEXT_SIZE];
    uint8_t salt[JUNQ_HASH_SIZE];
    uint8_t hash[JUNQ_HASH_SIZE];
    junq_status status;

    if (cell_id == NULL || kem_ct == NULL || shared == NULL || key == NULL ||
        nonce == NULL || kem_ct_len > JUNQ_HYBRID_KEM_CIPHERTEXT_SIZE) {
        return JUNQ_ERR_INVALID;
    }
    memcpy(salt_input, cell_id, JUNQ_CELL_ID_SIZE);
    memcpy(salt_input + JUNQ_CELL_ID_SIZE, kem_ct, kem_ct_len);
    status = junq_sha256(salt_input, JUNQ_CELL_ID_SIZE + kem_ct_len, salt);
    if (status != JUNQ_OK) {
        return status;
    }
    status = junq_hkdf_sha256(salt, sizeof(salt), shared, JUNQ_KEY_SIZE, info,
                              sizeof(info) - 1u, key);
    if (status != JUNQ_OK) {
        return status;
    }
    memcpy(nonce_input, nonce_info, sizeof(nonce_info) - 1u);
    memcpy(nonce_input + sizeof(nonce_info) - 1u, cell_id,
           JUNQ_CELL_ID_SIZE);
    memcpy(nonce_input + sizeof(nonce_info) - 1u + JUNQ_CELL_ID_SIZE, kem_ct,
           kem_ct_len);
    status = junq_sha256(nonce_input,
                         sizeof(nonce_info) - 1u + JUNQ_CELL_ID_SIZE +
                             kem_ct_len,
                         hash);
    if (status != JUNQ_OK) {
        return status;
    }
    memcpy(nonce, hash, JUNQ_NONCE_SIZE);
    junq_secure_zero(hash, sizeof(hash));
    return JUNQ_OK;
}

junq_status junq_circuit_derive_data_key(
    const uint8_t cell_id[JUNQ_CELL_ID_SIZE], const uint8_t *kem_ct,
    size_t kem_ct_len, const uint8_t shared[JUNQ_KEY_SIZE],
    uint8_t key[JUNQ_KEY_SIZE])
{
    static const uint8_t info[] = "junq-circuit-data-v1";
    uint8_t salt_input[JUNQ_CELL_ID_SIZE + JUNQ_HYBRID_KEM_CIPHERTEXT_SIZE];
    uint8_t salt[JUNQ_HASH_SIZE];
    junq_status status;

    if (cell_id == NULL || kem_ct == NULL || shared == NULL || key == NULL ||
        kem_ct_len > JUNQ_HYBRID_KEM_CIPHERTEXT_SIZE) {
        return JUNQ_ERR_INVALID;
    }
    memcpy(salt_input, cell_id, JUNQ_CELL_ID_SIZE);
    memcpy(salt_input + JUNQ_CELL_ID_SIZE, kem_ct, kem_ct_len);
    status = junq_sha256(salt_input, JUNQ_CELL_ID_SIZE + kem_ct_len, salt);
    if (status != JUNQ_OK) {
        return status;
    }
    return junq_hkdf_sha256(salt, sizeof(salt), shared, JUNQ_KEY_SIZE, info,
                           sizeof(info) - 1u, key);
}

junq_status junq_circuit_derive_reverse_key(
    const uint8_t cell_id[JUNQ_CELL_ID_SIZE], const uint8_t *kem_ct,
    size_t kem_ct_len, const uint8_t shared[JUNQ_KEY_SIZE],
    uint8_t key[JUNQ_KEY_SIZE])
{
    static const uint8_t info[] = "junq-circuit-reverse-v1";
    uint8_t salt_input[JUNQ_CELL_ID_SIZE + JUNQ_HYBRID_KEM_CIPHERTEXT_SIZE];
    uint8_t salt[JUNQ_HASH_SIZE];
    junq_status status;

    if (cell_id == NULL || kem_ct == NULL || shared == NULL || key == NULL ||
        kem_ct_len > JUNQ_HYBRID_KEM_CIPHERTEXT_SIZE) {
        return JUNQ_ERR_INVALID;
    }
    memcpy(salt_input, cell_id, JUNQ_CELL_ID_SIZE);
    memcpy(salt_input + JUNQ_CELL_ID_SIZE, kem_ct, kem_ct_len);
    status = junq_sha256(salt_input, JUNQ_CELL_ID_SIZE + kem_ct_len, salt);
    if (status != JUNQ_OK) {
        return status;
    }
    return junq_hkdf_sha256(salt, sizeof(salt), shared, JUNQ_KEY_SIZE, info,
                           sizeof(info) - 1u, key);
}

junq_status junq_circuit_reverse_wrap(
    const uint8_t circuit_id[JUNQ_CIRCUIT_ID_SIZE],
    const uint8_t key[JUNQ_KEY_SIZE], const uint8_t *inner, size_t inner_len,
    uint8_t *out, size_t cap, size_t *out_len)
{
    uint8_t nonce[JUNQ_NONCE_SIZE];
    size_t cipher_len;
    junq_status status;

    if (circuit_id == NULL || key == NULL || inner == NULL ||
        inner_len == 0u || out == NULL || out_len == NULL ||
        inner_len > SIZE_MAX - JUNQ_CIRCUIT_REVERSE_HEADER_SIZE -
                        JUNQ_TAG_SIZE ||
        cap < JUNQ_CIRCUIT_REVERSE_HEADER_SIZE + inner_len + JUNQ_TAG_SIZE ||
        JUNQ_CIRCUIT_REVERSE_HEADER_SIZE + inner_len + JUNQ_TAG_SIZE >
            JUNQ_CIRCUIT_REVERSE_MAX) {
        return JUNQ_ERR_LIMIT;
    }
    out[0] = (uint8_t)JUNQ_CIRCUIT_REVERSE_MAGIC0;
    out[1] = (uint8_t)JUNQ_CIRCUIT_REVERSE_MAGIC1;
    out[2] = (uint8_t)JUNQ_CIRCUIT_REVERSE_MAGIC2;
    out[3] = (uint8_t)JUNQ_CIRCUIT_REVERSE_MAGIC3;
    memcpy(out + 4u, circuit_id, JUNQ_CIRCUIT_ID_SIZE);
    status = junq_random(nonce, sizeof(nonce));
    if (status != JUNQ_OK) {
        return status;
    }
    memcpy(out + 4u + JUNQ_CIRCUIT_ID_SIZE, nonce, sizeof(nonce));
    cipher_len = inner_len + JUNQ_TAG_SIZE;
    status = junq_aead_seal(key, nonce, out, 4u + JUNQ_CIRCUIT_ID_SIZE,
                            inner, inner_len,
                            out + JUNQ_CIRCUIT_REVERSE_HEADER_SIZE,
                            &cipher_len);
    junq_secure_zero(nonce, sizeof(nonce));
    if (status != JUNQ_OK) {
        return status;
    }
    *out_len = JUNQ_CIRCUIT_REVERSE_HEADER_SIZE + cipher_len;
    return JUNQ_OK;
}

junq_status junq_circuit_reverse_unwrap(
    const uint8_t circuit_id[JUNQ_CIRCUIT_ID_SIZE],
    const uint8_t key[JUNQ_KEY_SIZE], const uint8_t *packet,
    size_t packet_len, uint8_t *out, size_t cap, size_t *out_len)
{
    size_t plain_len;
    junq_status status;

    if (circuit_id == NULL || key == NULL || packet == NULL || out == NULL ||
        out_len == NULL ||
        packet_len < JUNQ_CIRCUIT_REVERSE_HEADER_SIZE + JUNQ_TAG_SIZE ||
        packet_len > JUNQ_CIRCUIT_REVERSE_MAX) {
        return JUNQ_ERR_INVALID;
    }
    if (packet[0] != (uint8_t)JUNQ_CIRCUIT_REVERSE_MAGIC0 ||
        packet[1] != (uint8_t)JUNQ_CIRCUIT_REVERSE_MAGIC1 ||
        packet[2] != (uint8_t)JUNQ_CIRCUIT_REVERSE_MAGIC2 ||
        packet[3] != (uint8_t)JUNQ_CIRCUIT_REVERSE_MAGIC3 ||
        memcmp(packet + 4u, circuit_id, JUNQ_CIRCUIT_ID_SIZE) != 0) {
        return JUNQ_ERR_INVALID;
    }
    plain_len = cap;
    status = junq_aead_open(key, packet + 4u + JUNQ_CIRCUIT_ID_SIZE,
                            packet, 4u + JUNQ_CIRCUIT_ID_SIZE,
                            packet + JUNQ_CIRCUIT_REVERSE_HEADER_SIZE,
                            packet_len - JUNQ_CIRCUIT_REVERSE_HEADER_SIZE,
                            out, &plain_len);
    if (status != JUNQ_OK) {
        return JUNQ_ERR_CRYPTO;
    }
    *out_len = plain_len;
    return JUNQ_OK;
}

junq_status junq_circuit_ready_encode(
    const uint8_t circuit_id[JUNQ_CIRCUIT_ID_SIZE], uint8_t status,
    uint8_t out[JUNQ_CIRCUIT_READY_SIZE])
{
    if (circuit_id == NULL || out == NULL) {
        return JUNQ_ERR_INVALID;
    }
    out[0] = 'J';
    out[1] = 'C';
    out[2] = 'A';
    out[3] = '1';
    out[4] = JUNQ_CIRCUIT_VERSION;
    out[5] = status;
    memcpy(out + 6u, circuit_id, JUNQ_CIRCUIT_ID_SIZE);
    return JUNQ_OK;
}

junq_status junq_circuit_ready_decode(
    const uint8_t *data, size_t len,
    uint8_t circuit_id[JUNQ_CIRCUIT_ID_SIZE], uint8_t *status)
{
    if (data == NULL || circuit_id == NULL || status == NULL ||
        len != JUNQ_CIRCUIT_READY_SIZE ||
        data[0] != 'J' || data[1] != 'C' || data[2] != 'A' ||
        data[3] != '1' || data[4] != JUNQ_CIRCUIT_VERSION) {
        return JUNQ_ERR_INVALID;
    }
    *status = data[5];
    memcpy(circuit_id, data + 6u, JUNQ_CIRCUIT_ID_SIZE);
    return JUNQ_OK;
}

junq_status junq_circuit_admission_digest(
    const uint8_t circuit_id[JUNQ_CIRCUIT_ID_SIZE],
    const junq_node_id *entry_node, uint64_t expires_ms,
    uint8_t out[JUNQ_HASH_SIZE])
{
    static const uint8_t domain[] = "junq-circuit-hop-admission-v1";
    uint8_t input[sizeof(domain) - 1u + JUNQ_CIRCUIT_ID_SIZE +
                 JUNQ_NODE_ID_SIZE + 8u];
    size_t pos = 0u;

    if (circuit_id == NULL || entry_node == NULL || out == NULL) {
        return JUNQ_ERR_INVALID;
    }
    memcpy(input + pos, domain, sizeof(domain) - 1u);
    pos += sizeof(domain) - 1u;
    memcpy(input + pos, circuit_id, JUNQ_CIRCUIT_ID_SIZE);
    pos += JUNQ_CIRCUIT_ID_SIZE;
    memcpy(input + pos, entry_node->bytes, JUNQ_NODE_ID_SIZE);
    pos += JUNQ_NODE_ID_SIZE;
    junq_circuit_wr64(input + pos, expires_ms);
    return junq_sha256(input, sizeof(input), out);
}

junq_status junq_circuit_admission_encode(
    const uint8_t circuit_id[JUNQ_CIRCUIT_ID_SIZE],
    const junq_node_id *entry_node, uint64_t expires_ms,
    const uint8_t signature[JUNQ_HYBRID_SIGNATURE_SIZE],
    uint8_t out[JUNQ_CIRCUIT_ADMISSION_SIZE])
{
    if (circuit_id == NULL || entry_node == NULL || signature == NULL ||
        out == NULL) {
        return JUNQ_ERR_INVALID;
    }
    out[0] = 'J';
    out[1] = 'C';
    out[2] = 'A';
    out[3] = '2';
    out[4] = JUNQ_CIRCUIT_VERSION;
    memcpy(out + 5u, circuit_id, JUNQ_CIRCUIT_ID_SIZE);
    memcpy(out + 21u, entry_node->bytes, JUNQ_NODE_ID_SIZE);
    junq_circuit_wr64(out + 53u, expires_ms);
    memcpy(out + 61u, signature, JUNQ_HYBRID_SIGNATURE_SIZE);
    return JUNQ_OK;
}

junq_status junq_circuit_admission_decode(
    const uint8_t *data, size_t len,
    uint8_t circuit_id[JUNQ_CIRCUIT_ID_SIZE], junq_node_id *entry_node,
    uint64_t *expires_ms, uint8_t signature[JUNQ_HYBRID_SIGNATURE_SIZE])
{
    if (data == NULL || circuit_id == NULL || entry_node == NULL ||
        expires_ms == NULL || signature == NULL ||
        len != JUNQ_CIRCUIT_ADMISSION_SIZE ||
        data[0] != 'J' || data[1] != 'C' || data[2] != 'A' ||
        data[3] != '2' || data[4] != JUNQ_CIRCUIT_VERSION) {
        return JUNQ_ERR_INVALID;
    }
    memcpy(circuit_id, data + 5u, JUNQ_CIRCUIT_ID_SIZE);
    memcpy(entry_node->bytes, data + 21u, JUNQ_NODE_ID_SIZE);
    *expires_ms = junq_circuit_rd64(data + 53u);
    memcpy(signature, data + 61u, JUNQ_HYBRID_SIGNATURE_SIZE);
    return JUNQ_OK;
}

junq_status junq_circuit_data_nonce(
    const uint8_t circuit_id[JUNQ_CIRCUIT_ID_SIZE], uint64_t seq,
    uint8_t nonce[JUNQ_NONCE_SIZE])
{
    static const uint8_t info[] = "junq-circuit-data-nonce-v1";
    uint8_t input[sizeof(info) - 1u + JUNQ_CIRCUIT_ID_SIZE + 8u];
    uint8_t hash[JUNQ_HASH_SIZE];
    junq_status status;

    if (circuit_id == NULL || nonce == NULL) {
        return JUNQ_ERR_INVALID;
    }
    memcpy(input, info, sizeof(info) - 1u);
    memcpy(input + sizeof(info) - 1u, circuit_id, JUNQ_CIRCUIT_ID_SIZE);
    junq_circuit_wr64(input + sizeof(info) - 1u + JUNQ_CIRCUIT_ID_SIZE, seq);
    status = junq_sha256(input, sizeof(input), hash);
    if (status != JUNQ_OK) {
        return status;
    }
    memcpy(nonce, hash, JUNQ_NONCE_SIZE);
    junq_secure_zero(hash, sizeof(hash));
    return JUNQ_OK;
}

junq_status junq_circuit_rekey_encode(
    junq_kem_alg alg, uint8_t flags, const uint8_t cell_id[JUNQ_CELL_ID_SIZE],
    const uint8_t *kem_ct, size_t kem_ct_len, const uint8_t *extra,
    size_t extra_len, uint8_t *out, size_t out_cap, size_t *out_len)
{
    size_t ct_len = junq_kem_ciphertext_size(alg);
    size_t total;

    if (cell_id == NULL || kem_ct == NULL || out == NULL ||
        out_len == NULL || ct_len == 0u || kem_ct_len != ct_len ||
        (extra_len != 0u && extra == NULL)) {
        return JUNQ_ERR_INVALID;
    }
    total = JUNQ_CIRCUIT_REKEY_COMMON + ct_len + extra_len;
    if (total > out_cap) {
        return JUNQ_ERR_LIMIT;
    }
    memset(out, 0, JUNQ_CIRCUIT_REKEY_COMMON);
    out[0] = 'J';
    out[1] = 'R';
    out[2] = 'K';
    out[3] = '1';
    out[JUNQ_CIRCUIT_REKEY_OFF_VERSION] = JUNQ_CIRCUIT_VERSION;
    out[JUNQ_CIRCUIT_REKEY_OFF_ALG] = (uint8_t)alg;
    out[JUNQ_CIRCUIT_REKEY_OFF_RESERVED] = flags;
    memcpy(out + JUNQ_CIRCUIT_REKEY_OFF_CELL_ID, cell_id,
           JUNQ_CELL_ID_SIZE);
    junq_circuit_wr16(out + JUNQ_CIRCUIT_REKEY_OFF_KEM_CT_LEN,
                      (uint16_t)ct_len);
    memcpy(out + JUNQ_CIRCUIT_REKEY_OFF_KEM_CT, kem_ct, ct_len);
    if (extra_len != 0u) {
        memcpy(out + JUNQ_CIRCUIT_REKEY_COMMON + ct_len, extra, extra_len);
    }
    *out_len = total;
    return JUNQ_OK;
}

junq_status junq_circuit_rekey_parse(
    const uint8_t *data, size_t len, junq_circuit_rekey_info *info)
{
    junq_kem_alg parsed_alg;
    size_t ct_len;
    uint16_t wire_ct_len;

    if (data == NULL || info == NULL || len < JUNQ_CIRCUIT_REKEY_COMMON ||
        data[0] != 'J' || data[1] != 'R' || data[2] != 'K' ||
        data[3] != '1' ||
        data[JUNQ_CIRCUIT_REKEY_OFF_VERSION] != JUNQ_CIRCUIT_VERSION ||
        data[JUNQ_CIRCUIT_REKEY_OFF_RESERVED + 1u] != 0u) {
        return JUNQ_ERR_INVALID;
    }
    parsed_alg = (junq_kem_alg)data[JUNQ_CIRCUIT_REKEY_OFF_ALG];
    ct_len = junq_kem_ciphertext_size(parsed_alg);
    wire_ct_len = junq_circuit_rd16(
        data + JUNQ_CIRCUIT_REKEY_OFF_KEM_CT_LEN);
    if (ct_len == 0u || wire_ct_len != ct_len ||
        len < JUNQ_CIRCUIT_REKEY_COMMON + ct_len) {
        return JUNQ_ERR_INVALID;
    }
    memset(info, 0, sizeof(*info));
    info->alg = parsed_alg;
    info->flags = data[JUNQ_CIRCUIT_REKEY_OFF_RESERVED];
    memcpy(info->cell_id, data + JUNQ_CIRCUIT_REKEY_OFF_CELL_ID,
           JUNQ_CELL_ID_SIZE);
    info->kem_ct = data + JUNQ_CIRCUIT_REKEY_OFF_KEM_CT;
    info->kem_ct_len = ct_len;
    info->extra = data + JUNQ_CIRCUIT_REKEY_COMMON + ct_len;
    info->extra_len = len - (JUNQ_CIRCUIT_REKEY_COMMON + ct_len);
    return JUNQ_OK;
}

junq_status junq_circuit_rekey_ack_encode(
    const uint8_t circuit_id[JUNQ_CIRCUIT_ID_SIZE], uint64_t generation,
    uint8_t hop, uint8_t out[JUNQ_CIRCUIT_REKEY_ACK_PAYLOAD_SIZE])
{
    if (circuit_id == NULL || out == NULL) {
        return JUNQ_ERR_INVALID;
    }
    memcpy(out, circuit_id, JUNQ_CIRCUIT_ID_SIZE);
    junq_circuit_wr64(out + JUNQ_CIRCUIT_ID_SIZE, generation);
    out[JUNQ_CIRCUIT_ID_SIZE + 8u] = hop;
    return JUNQ_OK;
}

junq_status junq_circuit_rekey_ack_decode(
    const uint8_t *data, size_t len,
    uint8_t circuit_id[JUNQ_CIRCUIT_ID_SIZE], uint64_t *generation,
    uint8_t *hop)
{
    if (data == NULL || circuit_id == NULL || generation == NULL ||
        hop == NULL || len != JUNQ_CIRCUIT_REKEY_ACK_PAYLOAD_SIZE) {
        return JUNQ_ERR_INVALID;
    }
    memcpy(circuit_id, data, JUNQ_CIRCUIT_ID_SIZE);
    *generation = junq_circuit_rd64(data + JUNQ_CIRCUIT_ID_SIZE);
    *hop = data[JUNQ_CIRCUIT_ID_SIZE + 8u];
    return JUNQ_OK;
}
