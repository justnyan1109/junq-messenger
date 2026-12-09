#include "junq/cell.h"

#include <string.h>

#include "test.h"

int main(void)
{
    junq_cell cell;
    junq_cell_header header;
    junq_cell_header parsed;
    uint8_t cipher[64];
    uint8_t aad[JUNQ_CELL_HEADER_SIZE];
    const uint8_t *parsed_cipher = NULL;
    size_t parsed_len = 0u;
    size_t i;

    JUNQ_TEST_CHECK_EQ(junq_crypto_init(), JUNQ_OK);
    memset(&header, 0, sizeof(header));
    header.version = JUNQ_CELL_VERSION;
    header.type = JUNQ_CELL_DATA;
    header.flags = 0x1234u;
    header.ttl = 3u;
    for (i = 0u; i < JUNQ_CELL_ID_SIZE; i++) {
        header.cell_id[i] = (uint8_t)(0x30u + i);
    }
    for (i = 0u; i < JUNQ_HYBRID_KEM_CIPHERTEXT_SIZE; i++) {
        header.kem_ct[i] = (uint8_t)(i * 7u);
    }
    for (i = 0u; i < sizeof(cipher); i++) {
        cipher[i] = (uint8_t)(0x80u + i);
    }

    JUNQ_TEST_CHECK_EQ(junq_cell_create(&cell, &header, cipher,
                                        sizeof(cipher)),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_cell_parse(cell.bytes, sizeof(cell.bytes), &parsed,
                                       &parsed_cipher, &parsed_len),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(parsed.version, JUNQ_CELL_VERSION);
    JUNQ_TEST_CHECK_EQ(parsed.type, JUNQ_CELL_DATA);
    JUNQ_TEST_CHECK_EQ(parsed.flags, 0x1234u);
    JUNQ_TEST_CHECK_EQ(parsed.ttl, 3u);
    JUNQ_TEST_CHECK_EQ(parsed_len, sizeof(cipher));
    JUNQ_TEST_CHECK(memcmp(parsed.cell_id, header.cell_id,
                           JUNQ_CELL_ID_SIZE) == 0);
    JUNQ_TEST_CHECK(memcmp(parsed.kem_ct, header.kem_ct,
                           JUNQ_HYBRID_KEM_CIPHERTEXT_SIZE) == 0);
    JUNQ_TEST_CHECK(memcmp(parsed_cipher, cipher, sizeof(cipher)) == 0);

    JUNQ_TEST_CHECK_EQ(junq_cell_header_encode(&header, sizeof(cipher), aad),
                       JUNQ_OK);
    JUNQ_TEST_CHECK(memcmp(aad, cell.bytes, JUNQ_CELL_HEADER_SIZE) == 0);

    JUNQ_TEST_CHECK_EQ(junq_cell_parse(cell.bytes, sizeof(cell.bytes) - 1u,
                                       &parsed, &parsed_cipher, &parsed_len),
                       JUNQ_ERR_INVALID);

    cell.bytes[JUNQ_CELL_VERSION_OFFSET] = 2u;
    JUNQ_TEST_CHECK_EQ(junq_cell_parse(cell.bytes, sizeof(cell.bytes), &parsed,
                                       &parsed_cipher, &parsed_len),
                       JUNQ_ERR_INVALID);
    cell.bytes[JUNQ_CELL_VERSION_OFFSET] = JUNQ_CELL_VERSION;

    cell.bytes[JUNQ_CELL_TYPE_OFFSET] = 0u;
    JUNQ_TEST_CHECK_EQ(junq_cell_parse(cell.bytes, sizeof(cell.bytes), &parsed,
                                       &parsed_cipher, &parsed_len),
                       JUNQ_ERR_INVALID);
    cell.bytes[JUNQ_CELL_TYPE_OFFSET] = JUNQ_CELL_DATA;

    cell.bytes[JUNQ_CELL_CIPHER_LEN_OFFSET] = 0xFFu;
    cell.bytes[JUNQ_CELL_CIPHER_LEN_OFFSET + 1u] = 0xFFu;
    JUNQ_TEST_CHECK_EQ(junq_cell_parse(cell.bytes, sizeof(cell.bytes), &parsed,
                                       &parsed_cipher, &parsed_len),
                       JUNQ_ERR_INVALID);

    JUNQ_TEST_CHECK_EQ(junq_cell_create(&cell, &header, cipher,
                                        JUNQ_CELL_TAG_SIZE - 1u),
                       JUNQ_ERR_INVALID);
    header.type = (junq_cell_type)9;
    JUNQ_TEST_CHECK_EQ(junq_cell_create(&cell, &header, cipher,
                                        sizeof(cipher)),
                       JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_cell_parse(NULL, JUNQ_CELL_SIZE, &parsed,
                                       &parsed_cipher, &parsed_len),
                       JUNQ_ERR_INVALID);

    return junq_test_finish("test_cell");
}
