#include "circuit/circuit_wire.h"

#include <string.h>

#include "junq/crypto.h"
#include "test.h"

static void fill(uint8_t *data, size_t len, uint8_t seed)
{
    size_t i;

    for (i = 0u; i < len; i++) {
        data[i] = (uint8_t)(seed + i);
    }
}

static void test_roundtrip(junq_kem_alg alg)
{
    uint8_t cell_id[JUNQ_CELL_ID_SIZE];
    uint8_t kem_ct[JUNQ_HYBRID_KEM_CIPHERTEXT_SIZE];
    uint8_t encoded[JUNQ_CIRCUIT_REKEY_MAX_SIZE];
    size_t encoded_len = 0u;
    junq_kem_alg parsed_alg = (junq_kem_alg)0;
    uint8_t parsed_cell_id[JUNQ_CELL_ID_SIZE];
    const uint8_t *parsed_ct = NULL;
    size_t parsed_ct_len = 0u;
    size_t ct_len = junq_kem_ciphertext_size(alg);

    fill(cell_id, sizeof(cell_id), 0x10u);
    fill(kem_ct, ct_len, 0x80u);
    JUNQ_TEST_CHECK_EQ(junq_circuit_rekey_encode(alg, cell_id, kem_ct, ct_len,
                                                 encoded, &encoded_len),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(encoded_len, JUNQ_CIRCUIT_REKEY_COMMON + ct_len);
    JUNQ_TEST_CHECK_EQ(junq_circuit_rekey_parse(
                           encoded, encoded_len, &parsed_alg, parsed_cell_id,
                           &parsed_ct, &parsed_ct_len),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(parsed_alg, alg);
    JUNQ_TEST_CHECK_EQ(parsed_ct_len, ct_len);
    JUNQ_TEST_CHECK(memcmp(parsed_cell_id, cell_id, sizeof(cell_id)) == 0);
    JUNQ_TEST_CHECK(memcmp(parsed_ct, kem_ct, ct_len) == 0);
}

int main(void)
{
    uint8_t cell_id[JUNQ_CELL_ID_SIZE];
    uint8_t kem_ct[JUNQ_HYBRID_KEM_CIPHERTEXT_SIZE];
    uint8_t encoded[JUNQ_CIRCUIT_REKEY_MAX_SIZE];
    uint8_t broken[JUNQ_CIRCUIT_REKEY_MAX_SIZE];
    size_t encoded_len = 0u;
    junq_kem_alg parsed_alg = (junq_kem_alg)0;
    uint8_t parsed_cell_id[JUNQ_CELL_ID_SIZE];
    const uint8_t *parsed_ct = NULL;
    size_t parsed_ct_len = 0u;
    size_t ct_len = junq_kem_ciphertext_size(JUNQ_KEM_X25519);

    memset(cell_id, 0x33, sizeof(cell_id));
    memset(kem_ct, 0x44, sizeof(kem_ct));

    test_roundtrip(JUNQ_KEM_X25519);
    test_roundtrip(JUNQ_KEM_X25519_MLKEM768);

    JUNQ_TEST_CHECK_EQ(junq_circuit_rekey_encode(JUNQ_KEM_X25519, cell_id,
                                                 kem_ct, ct_len, encoded,
                                                 &encoded_len),
                       JUNQ_OK);

    memcpy(broken, encoded, encoded_len);
    broken[0] = 'X';
    JUNQ_TEST_CHECK_EQ(junq_circuit_rekey_parse(
                           broken, encoded_len, &parsed_alg, parsed_cell_id,
                           &parsed_ct, &parsed_ct_len),
                       JUNQ_ERR_INVALID);

    memcpy(broken, encoded, encoded_len);
    broken[4] = 9u;
    JUNQ_TEST_CHECK_EQ(junq_circuit_rekey_parse(
                           broken, encoded_len, &parsed_alg, parsed_cell_id,
                           &parsed_ct, &parsed_ct_len),
                       JUNQ_ERR_INVALID);

    memcpy(broken, encoded, encoded_len);
    broken[5] = (uint8_t)0x7f;
    JUNQ_TEST_CHECK_EQ(junq_circuit_rekey_parse(
                           broken, encoded_len, &parsed_alg, parsed_cell_id,
                           &parsed_ct, &parsed_ct_len),
                       JUNQ_ERR_INVALID);

    memcpy(broken, encoded, encoded_len);
    broken[6] = 1u;
    JUNQ_TEST_CHECK_EQ(junq_circuit_rekey_parse(
                           broken, encoded_len, &parsed_alg, parsed_cell_id,
                           &parsed_ct, &parsed_ct_len),
                       JUNQ_ERR_INVALID);

    JUNQ_TEST_CHECK_EQ(junq_circuit_rekey_parse(
                           encoded, encoded_len - 1u, &parsed_alg,
                           parsed_cell_id, &parsed_ct, &parsed_ct_len),
                       JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_circuit_rekey_parse(
                           encoded, encoded_len, NULL, parsed_cell_id,
                           &parsed_ct, &parsed_ct_len),
                       JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_circuit_rekey_encode(
                           JUNQ_KEM_X25519, cell_id, kem_ct, ct_len - 1u,
                           encoded, &encoded_len),
                       JUNQ_ERR_INVALID);
    return junq_test_finish("test_circuit_wire");
}
