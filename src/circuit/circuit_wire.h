#ifndef JUNQ_CIRCUIT_WIRE_H
#define JUNQ_CIRCUIT_WIRE_H

#include <stddef.h>
#include <stdint.h>

#include "junq/cell.h"
#include "junq/crypto.h"
#include "junq/onion.h"
#include "junq/status.h"

#define JUNQ_CIRCUIT_ID_SIZE 16u
#define JUNQ_CIRCUIT_VERSION 1u
#define JUNQ_CIRCUIT_MAX_CELL JUNQ_CELL_MAX_SIZE
#define JUNQ_CIRCUIT_SETUP_COMMON 44u
#define JUNQ_CIRCUIT_DATA_COMMON 35u
#define JUNQ_CIRCUIT_SETUP_MAX_HEADER \
    (JUNQ_CIRCUIT_SETUP_COMMON + JUNQ_HYBRID_KEM_CIPHERTEXT_SIZE)
#define JUNQ_CIRCUIT_SETUP_LAYER_COMMON 84u
#define JUNQ_CIRCUIT_DATA_LAYER_COMMON 35u
#define JUNQ_CIRCUIT_TICKET_SIZE JUNQ_ROUTE_TICKET_SIZE
#define JUNQ_CIRCUIT_READY_SIZE 22u
#define JUNQ_CIRCUIT_ADMISSION_SIZE \
    (4u + 1u + JUNQ_CIRCUIT_ID_SIZE + JUNQ_NODE_ID_SIZE + 8u + \
     JUNQ_HYBRID_SIGNATURE_SIZE)
#define JUNQ_CIRCUIT_SETUP_FLAG_INSTANT 4u
#define JUNQ_CIRCUIT_DATA_FLAG_CLOSE 1u
#define JUNQ_CIRCUIT_DATA_FLAG_REKEY 2u
#define JUNQ_CIRCUIT_REKEY_COMMON 26u
#define JUNQ_CIRCUIT_REKEY_MAX_SIZE \
    (JUNQ_CIRCUIT_REKEY_COMMON + JUNQ_HYBRID_KEM_CIPHERTEXT_SIZE)
#define JUNQ_CIRCUIT_REKEY_FLAG_ACK 1u
#define JUNQ_CIRCUIT_REKEY_ACK_PAYLOAD_SIZE \
    (JUNQ_CIRCUIT_ID_SIZE + 8u + 1u)
#define JUNQ_CIRCUIT_REVERSE_HEADER_SIZE \
    (4u + JUNQ_CIRCUIT_ID_SIZE + JUNQ_NONCE_SIZE)
#define JUNQ_CIRCUIT_REVERSE_MAX JUNQ_CELL_MAX_SIZE
#define JUNQ_CIRCUIT_REVERSE_MAGIC0 'J'
#define JUNQ_CIRCUIT_REVERSE_MAGIC1 'C'
#define JUNQ_CIRCUIT_REVERSE_MAGIC2 'R'
#define JUNQ_CIRCUIT_REVERSE_MAGIC3 '1'

#define JUNQ_CIRCUIT_SETUP_MAGIC0 'J'
#define JUNQ_CIRCUIT_SETUP_MAGIC1 'C'
#define JUNQ_CIRCUIT_SETUP_MAGIC2 'S'
#define JUNQ_CIRCUIT_SETUP_MAGIC3 '1'
#define JUNQ_CIRCUIT_DATA_MAGIC0 'J'
#define JUNQ_CIRCUIT_DATA_MAGIC1 'C'
#define JUNQ_CIRCUIT_DATA_MAGIC2 'D'
#define JUNQ_CIRCUIT_DATA_MAGIC3 '1'

typedef struct junq_circuit_setup_header {
    junq_kem_alg kem_alg;
    uint16_t flags;
    uint8_t cell_id[JUNQ_CELL_ID_SIZE];
    uint8_t circuit_id[JUNQ_CIRCUIT_ID_SIZE];
    uint8_t ttl;
    uint16_t cipher_len;
    uint32_t cell_size;
    uint8_t kem_ct[JUNQ_HYBRID_KEM_CIPHERTEXT_SIZE];
} junq_circuit_setup_header;

typedef struct junq_circuit_data_header {
    uint16_t flags;
    uint8_t circuit_id[JUNQ_CIRCUIT_ID_SIZE];
    uint64_t seq;
    uint8_t ttl;
    uint16_t cipher_len;
    uint32_t cell_size;
} junq_circuit_data_header;

typedef struct junq_circuit_cell {
    uint8_t bytes[JUNQ_CIRCUIT_MAX_CELL];
    size_t len;
} junq_circuit_cell;

typedef struct junq_circuit_rekey_info {
    junq_kem_alg alg;
    uint8_t flags;
    uint8_t cell_id[JUNQ_CELL_ID_SIZE];
    const uint8_t *kem_ct;
    size_t kem_ct_len;
    const uint8_t *extra;
    size_t extra_len;
} junq_circuit_rekey_info;

size_t junq_circuit_setup_header_size(junq_kem_alg alg);
size_t junq_circuit_data_header_size(void);

junq_status junq_circuit_setup_header_encode(
    const junq_circuit_setup_header *header, uint16_t cipher_len,
    uint8_t out[JUNQ_CIRCUIT_SETUP_MAX_HEADER], size_t *out_len);
junq_status junq_circuit_data_header_encode(
    const junq_circuit_data_header *header, uint16_t cipher_len,
    uint8_t out[JUNQ_CIRCUIT_DATA_COMMON], size_t *out_len);

junq_status junq_circuit_setup_create(
    junq_circuit_cell *out, uint32_t cell_size,
    const junq_circuit_setup_header *header, const uint8_t *cipher,
    size_t cipher_len);

/* Unpadded setup cell for nested setup forwarding. */
junq_status junq_circuit_setup_create_raw(
    junq_circuit_cell *out, const junq_circuit_setup_header *header,
    const uint8_t *cipher, size_t cipher_len);
junq_status junq_circuit_setup_parse(
    const uint8_t *bytes, size_t len, junq_circuit_setup_header *header,
    const uint8_t **cipher, size_t *cipher_len);

junq_status junq_circuit_data_create(
    junq_circuit_cell *out, uint32_t cell_size,
    const junq_circuit_data_header *header, const uint8_t *cipher,
    size_t cipher_len);
junq_status junq_circuit_data_parse(const uint8_t *bytes, size_t len,
                                    junq_circuit_data_header *header,
                                    const uint8_t **cipher,
                                    size_t *cipher_len);

junq_status junq_circuit_derive_setup(
    const uint8_t cell_id[JUNQ_CELL_ID_SIZE], const uint8_t *kem_ct,
    size_t kem_ct_len, const uint8_t shared[JUNQ_KEY_SIZE],
    uint8_t key[JUNQ_KEY_SIZE], uint8_t nonce[JUNQ_NONCE_SIZE]);
junq_status junq_circuit_derive_data_key(
    const uint8_t cell_id[JUNQ_CELL_ID_SIZE], const uint8_t *kem_ct,
    size_t kem_ct_len, const uint8_t shared[JUNQ_KEY_SIZE],
    uint8_t key[JUNQ_KEY_SIZE]);
junq_status junq_circuit_derive_reverse_key(
    const uint8_t cell_id[JUNQ_CELL_ID_SIZE], const uint8_t *kem_ct,
    size_t kem_ct_len, const uint8_t shared[JUNQ_KEY_SIZE],
    uint8_t key[JUNQ_KEY_SIZE]);

/*
 * Reverse-path proxy layer: [magic "JCR1" || circuit_id[16] || nonce[12]]
 * followed by AEAD(key, nonce, aad=first 20 header bytes, inner) ciphertext.
 * Each hop towards the client wraps the current packet with its own reverse
 * key; the client unwraps with route hop keys in order 0..n-1.
 */
junq_status junq_circuit_reverse_wrap(
    const uint8_t circuit_id[JUNQ_CIRCUIT_ID_SIZE],
    const uint8_t key[JUNQ_KEY_SIZE], const uint8_t *inner, size_t inner_len,
    uint8_t *out, size_t cap, size_t *out_len);
junq_status junq_circuit_reverse_unwrap(
    const uint8_t circuit_id[JUNQ_CIRCUIT_ID_SIZE],
    const uint8_t key[JUNQ_KEY_SIZE], const uint8_t *packet,
    size_t packet_len, uint8_t *out, size_t cap, size_t *out_len);
junq_status junq_circuit_data_nonce(
    const uint8_t circuit_id[JUNQ_CIRCUIT_ID_SIZE], uint64_t seq,
    uint8_t nonce[JUNQ_NONCE_SIZE]);

junq_status junq_circuit_rekey_encode(
    junq_kem_alg alg, uint8_t flags, const uint8_t cell_id[JUNQ_CELL_ID_SIZE],
    const uint8_t *kem_ct, size_t kem_ct_len, const uint8_t *extra,
    size_t extra_len, uint8_t *out, size_t out_cap, size_t *out_len);
junq_status junq_circuit_rekey_parse(
    const uint8_t *data, size_t len, junq_circuit_rekey_info *info);

junq_status junq_circuit_rekey_ack_encode(
    const uint8_t circuit_id[JUNQ_CIRCUIT_ID_SIZE], uint64_t generation,
    uint8_t hop, uint8_t out[JUNQ_CIRCUIT_REKEY_ACK_PAYLOAD_SIZE]);
junq_status junq_circuit_rekey_ack_decode(
    const uint8_t *data, size_t len,
    uint8_t circuit_id[JUNQ_CIRCUIT_ID_SIZE], uint64_t *generation,
    uint8_t *hop);

junq_status junq_circuit_ready_encode(
    const uint8_t circuit_id[JUNQ_CIRCUIT_ID_SIZE], uint8_t status,
    uint8_t out[JUNQ_CIRCUIT_READY_SIZE]);
junq_status junq_circuit_ready_decode(
    const uint8_t *data, size_t len,
    uint8_t circuit_id[JUNQ_CIRCUIT_ID_SIZE], uint8_t *status);

junq_status junq_circuit_admission_digest(
    const uint8_t circuit_id[JUNQ_CIRCUIT_ID_SIZE],
    const junq_node_id *entry_node, uint64_t expires_ms,
    uint8_t out[JUNQ_HASH_SIZE]);
junq_status junq_circuit_admission_encode(
    const uint8_t circuit_id[JUNQ_CIRCUIT_ID_SIZE],
    const junq_node_id *entry_node, uint64_t expires_ms,
    const uint8_t signature[JUNQ_HYBRID_SIGNATURE_SIZE],
    uint8_t out[JUNQ_CIRCUIT_ADMISSION_SIZE]);
junq_status junq_circuit_admission_decode(
    const uint8_t *data, size_t len,
    uint8_t circuit_id[JUNQ_CIRCUIT_ID_SIZE], junq_node_id *entry_node,
    uint64_t *expires_ms, uint8_t signature[JUNQ_HYBRID_SIGNATURE_SIZE]);

#endif /* JUNQ_CIRCUIT_WIRE_H */
