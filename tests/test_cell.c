#include "junq/cell.h"

#include <string.h>

#include "test.h"

static void test_cell_profile(junq_kem_alg kem_alg, uint32_t cell_size)
{
    junq_cell cell;
    junq_cell_header header;
    junq_cell_header parsed;
    uint8_t cipher[64];
    uint8_t aad[JUNQ_CELL_MAX_HEADER];
    const uint8_t *parsed_cipher = NULL;
    size_t parsed_len = 0u;
    size_t aad_len = 0u;
    size_t i;

    memset(&header, 0, sizeof(header));
    header.version = JUNQ_CELL_VERSION;
    header.kem_alg = kem_alg;
    header.type = JUNQ_CELL_DATA;
    header.flags = 0x1234u;
    header.ttl = 3u;
    for (i = 0u; i < JUNQ_CELL_ID_SIZE; i++) {
        header.cell_id[i] = (uint8_t)(0x30u + i);
    }
    for (i = 0u; i < junq_kem_ciphertext_size(kem_alg); i++) {
        header.kem_ct[i] = (uint8_t)(i * 7u);
    }
    for (i = 0u; i < sizeof(cipher); i++) {
        cipher[i] = (uint8_t)(0x80u + i);
    }

    JUNQ_TEST_CHECK_EQ(junq_cell_create(&cell, cell_size, &header, cipher,
                                        sizeof(cipher)),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(cell.len, cell_size);
    JUNQ_TEST_CHECK_EQ(junq_cell_parse(cell.bytes, cell.len, &parsed,
                                       &parsed_cipher, &parsed_len),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(parsed.version, JUNQ_CELL_VERSION);
    JUNQ_TEST_CHECK_EQ(parsed.kem_alg, kem_alg);
    JUNQ_TEST_CHECK_EQ(parsed.type, JUNQ_CELL_DATA);
    JUNQ_TEST_CHECK_EQ(parsed.flags, 0x1234u);
    JUNQ_TEST_CHECK_EQ(parsed.ttl, 3u);
    JUNQ_TEST_CHECK_EQ(parsed.cell_size, cell_size);
    JUNQ_TEST_CHECK_EQ(parsed_len, sizeof(cipher));
    JUNQ_TEST_CHECK(memcmp(parsed.cell_id, header.cell_id,
                           JUNQ_CELL_ID_SIZE) == 0);
    JUNQ_TEST_CHECK(memcmp(parsed.kem_ct, header.kem_ct,
                           junq_kem_ciphertext_size(kem_alg)) == 0);
    JUNQ_TEST_CHECK(memcmp(parsed_cipher, cipher, sizeof(cipher)) == 0);

    JUNQ_TEST_CHECK_EQ(junq_cell_header_encode(&header, sizeof(cipher), aad,
                                               &aad_len),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(aad_len, junq_cell_header_size(kem_alg));
    JUNQ_TEST_CHECK(memcmp(aad, cell.bytes, aad_len) == 0);

    JUNQ_TEST_CHECK_EQ(junq_cell_parse(cell.bytes, cell.len - 1u, &parsed,
                                       &parsed_cipher, &parsed_len),
                       JUNQ_ERR_INVALID);

    cell.bytes[JUNQ_CELL_VERSION_OFFSET] = 2u;
    JUNQ_TEST_CHECK_EQ(junq_cell_parse(cell.bytes, cell.len, &parsed,
                                       &parsed_cipher, &parsed_len),
                       JUNQ_ERR_INVALID);
    cell.bytes[JUNQ_CELL_VERSION_OFFSET] = JUNQ_CELL_VERSION;

    cell.bytes[JUNQ_CELL_TYPE_OFFSET] = 0u;
    JUNQ_TEST_CHECK_EQ(junq_cell_parse(cell.bytes, cell.len, &parsed,
                                       &parsed_cipher, &parsed_len),
                       JUNQ_ERR_INVALID);
    cell.bytes[JUNQ_CELL_TYPE_OFFSET] = JUNQ_CELL_DATA;

    cell.bytes[JUNQ_CELL_CIPHER_LEN_OFFSET] = 0xFFu;
    cell.bytes[JUNQ_CELL_CIPHER_LEN_OFFSET + 1u] = 0xFFu;
    JUNQ_TEST_CHECK_EQ(junq_cell_parse(cell.bytes, cell.len, &parsed,
                                       &parsed_cipher, &parsed_len),
                       JUNQ_ERR_INVALID);

    JUNQ_TEST_CHECK_EQ(junq_cell_create(&cell, cell_size, &header, cipher,
                                        JUNQ_CELL_TAG_SIZE - 1u),
                       JUNQ_ERR_INVALID);
    header.type = (junq_cell_type)9;
    JUNQ_TEST_CHECK_EQ(junq_cell_create(&cell, cell_size, &header, cipher,
                                        sizeof(cipher)),
                       JUNQ_ERR_INVALID);
}

int main(void)
{
    JUNQ_TEST_CHECK_EQ(junq_crypto_init(), JUNQ_OK);
    test_cell_profile(JUNQ_KEM_X25519_MLKEM768, 16384u);
    test_cell_profile(JUNQ_KEM_X25519_MLKEM768, 8192u);
    test_cell_profile(JUNQ_KEM_X25519, 4096u);
    test_cell_profile(JUNQ_KEM_X25519, 8192u);
    JUNQ_TEST_CHECK_EQ(junq_cell_parse(NULL, 4096u, NULL, NULL, NULL),
                       JUNQ_ERR_INVALID);
    return junq_test_finish("test_cell");
}
