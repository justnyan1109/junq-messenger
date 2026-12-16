#include "circuit/circuit_wire.h"

#include <string.h>

#include "junq/circuit.h"
#include "junq/crypto.h"
#include "test.h"

static void fill(uint8_t *data, size_t len, uint8_t seed)
{
    size_t i;

    for (i = 0u; i < len; i++) {
        data[i] = (uint8_t)(seed + i);
    }
}

static void test_roundtrip(junq_kem_alg alg, uint8_t flags,
                           size_t extra_len)
{
    uint8_t cell_id[JUNQ_CELL_ID_SIZE];
    uint8_t kem_ct[JUNQ_HYBRID_KEM_CIPHERTEXT_SIZE];
    uint8_t extra[64];
    uint8_t encoded[JUNQ_CIRCUIT_REKEY_MAX_SIZE + sizeof(extra)];
    size_t encoded_len = 0u;
    junq_circuit_rekey_info info;
    size_t ct_len = junq_kem_ciphertext_size(alg);

    fill(cell_id, sizeof(cell_id), 0x10u);
    fill(kem_ct, ct_len, 0x80u);
    fill(extra, extra_len, 0x40u);
    JUNQ_TEST_CHECK_EQ(junq_circuit_rekey_encode(
                           alg, flags, cell_id, kem_ct, ct_len, extra,
                           extra_len, encoded, sizeof(encoded),
                           &encoded_len),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(encoded_len,
                       JUNQ_CIRCUIT_REKEY_COMMON + ct_len + extra_len);
    memset(&info, 0, sizeof(info));
    JUNQ_TEST_CHECK_EQ(junq_circuit_rekey_parse(encoded, encoded_len, &info),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(info.alg, alg);
    JUNQ_TEST_CHECK_EQ(info.flags, flags);
    JUNQ_TEST_CHECK_EQ(info.kem_ct_len, ct_len);
    JUNQ_TEST_CHECK_EQ(info.extra_len, extra_len);
    JUNQ_TEST_CHECK(memcmp(info.cell_id, cell_id, sizeof(cell_id)) == 0);
    JUNQ_TEST_CHECK(memcmp(info.kem_ct, kem_ct, ct_len) == 0);
    if (extra_len != 0u) {
        JUNQ_TEST_CHECK(memcmp(info.extra, extra, extra_len) == 0);
    }
}

static void test_ack_masking(void)
{
    junq_circuit circuit;
    uint8_t ack[JUNQ_CIRCUIT_REKEY_ACK_PAYLOAD_SIZE];
    size_t hop;

    memset(&circuit, 0, sizeof(circuit));
    memset(circuit.circuit_id, 0x77, sizeof(circuit.circuit_id));
    circuit.active = 1;
    circuit.ready = 1;
    circuit.rekey.pending = 1;
    circuit.rekey.hops = 3u;
    circuit.rekey.generation = 4u;
    memset(circuit.rekey.key, 0x9a, sizeof(circuit.rekey.key));

    for (hop = 0u; hop < 3u; hop++) {
        JUNQ_TEST_CHECK_EQ(junq_circuit_rekey_ack_encode(
                               circuit.circuit_id, 4u, (uint8_t)hop, ack),
                           JUNQ_OK);
        JUNQ_TEST_CHECK_EQ(junq_circuit_on_rekey_ack(
                               &circuit, ack, sizeof(ack), 1000u),
                           JUNQ_OK);
        if (hop + 1u < 3u) {
            JUNQ_TEST_CHECK_EQ(circuit.rekey.pending, 1);
            JUNQ_TEST_CHECK_EQ(circuit.key_generation, 0u);
        }
    }
    JUNQ_TEST_CHECK_EQ(circuit.rekey.pending, 0);
    JUNQ_TEST_CHECK_EQ(circuit.key_generation, 4u);
    JUNQ_TEST_CHECK_EQ(circuit.data_key[2][0], 0x9au);
    JUNQ_TEST_CHECK_EQ(circuit.next_rekey_ms,
                       1000u + JUNQ_CIRCUIT_REKEY_INTERVAL_MS);

    JUNQ_TEST_CHECK_EQ(junq_circuit_rekey_ack_encode(
                           circuit.circuit_id, 4u, 0u, ack),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_circuit_on_rekey_ack(
                           &circuit, ack, sizeof(ack), 1000u),
                       JUNQ_ERR_INVALID);
}

int main(void)
{
    uint8_t cell_id[JUNQ_CELL_ID_SIZE];
    uint8_t kem_ct[JUNQ_HYBRID_KEM_CIPHERTEXT_SIZE];
    uint8_t encoded[JUNQ_CIRCUIT_REKEY_MAX_SIZE];
    uint8_t broken[JUNQ_CIRCUIT_REKEY_MAX_SIZE];
    uint8_t circuit_id[JUNQ_CIRCUIT_ID_SIZE];
    uint8_t ack[JUNQ_CIRCUIT_REKEY_ACK_PAYLOAD_SIZE];
    uint8_t parsed_circuit_id[JUNQ_CIRCUIT_ID_SIZE];
    uint64_t parsed_generation = 0u;
    uint8_t parsed_hop = 0u;
    size_t encoded_len = 0u;
    junq_circuit_rekey_info info;
    size_t ct_len = junq_kem_ciphertext_size(JUNQ_KEM_X25519);

    memset(cell_id, 0x33, sizeof(cell_id));
    memset(kem_ct, 0x44, sizeof(kem_ct));
    memset(circuit_id, 0x55, sizeof(circuit_id));

    test_roundtrip(JUNQ_KEM_X25519, 0u, 0u);
    test_roundtrip(JUNQ_KEM_X25519, JUNQ_CIRCUIT_REKEY_FLAG_ACK, 7u);
    test_roundtrip(JUNQ_KEM_X25519_MLKEM768, 0u, 2u);

    JUNQ_TEST_CHECK_EQ(junq_circuit_rekey_encode(
                           JUNQ_KEM_X25519, 0u, cell_id, kem_ct, ct_len, NULL,
                           0u, encoded, sizeof(encoded), &encoded_len),
                       JUNQ_OK);

    memcpy(broken, encoded, encoded_len);
    broken[0] = 'X';
    JUNQ_TEST_CHECK_EQ(junq_circuit_rekey_parse(broken, encoded_len, &info),
                       JUNQ_ERR_INVALID);

    memcpy(broken, encoded, encoded_len);
    broken[4] = 9u;
    JUNQ_TEST_CHECK_EQ(junq_circuit_rekey_parse(broken, encoded_len, &info),
                       JUNQ_ERR_INVALID);

    memcpy(broken, encoded, encoded_len);
    broken[5] = (uint8_t)0x7f;
    JUNQ_TEST_CHECK_EQ(junq_circuit_rekey_parse(broken, encoded_len, &info),
                       JUNQ_ERR_INVALID);

    memcpy(broken, encoded, encoded_len);
    broken[7] = 1u;
    JUNQ_TEST_CHECK_EQ(junq_circuit_rekey_parse(broken, encoded_len, &info),
                       JUNQ_ERR_INVALID);

    JUNQ_TEST_CHECK_EQ(junq_circuit_rekey_parse(encoded, encoded_len - 1u,
                                                &info),
                       JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_circuit_rekey_parse(encoded, encoded_len, NULL),
                       JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_circuit_rekey_encode(
                           JUNQ_KEM_X25519, 0u, cell_id, kem_ct, ct_len - 1u,
                           NULL, 0u, encoded, sizeof(encoded), &encoded_len),
                       JUNQ_ERR_INVALID);
    JUNQ_TEST_CHECK_EQ(junq_circuit_rekey_encode(
                           JUNQ_KEM_X25519, 0u, cell_id, kem_ct, ct_len, NULL,
                           0u, encoded, 4u, &encoded_len),
                       JUNQ_ERR_LIMIT);

    JUNQ_TEST_CHECK_EQ(junq_circuit_rekey_ack_encode(circuit_id, 7u, 2u, ack),
                       JUNQ_OK);
    JUNQ_TEST_CHECK_EQ(junq_circuit_rekey_ack_decode(
                           ack, sizeof(ack), parsed_circuit_id,
                           &parsed_generation, &parsed_hop),
                       JUNQ_OK);
    JUNQ_TEST_CHECK(memcmp(parsed_circuit_id, circuit_id,
                           sizeof(circuit_id)) == 0);
    JUNQ_TEST_CHECK_EQ(parsed_generation, 7u);
    JUNQ_TEST_CHECK_EQ(parsed_hop, 2u);
    JUNQ_TEST_CHECK_EQ(junq_circuit_rekey_ack_decode(
                           ack, sizeof(ack) - 1u, parsed_circuit_id,
                           &parsed_generation, &parsed_hop),
                       JUNQ_ERR_INVALID);

    test_ack_masking();
    return junq_test_finish("test_circuit_wire");
}
