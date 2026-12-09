#include "junq/onion.h"

#include <string.h>

#define JUNQ_ONION_OFF_NEXT_HOP 0u
#define JUNQ_ONION_OFF_NEXT_CELL_ID 32u
#define JUNQ_ONION_OFF_NEXT_TTL 48u
#define JUNQ_ONION_OFF_FLAGS 49u
#define JUNQ_ONION_OFF_NEXT_KEM_CT 50u
#define JUNQ_ONION_OFF_INNER_LEN 1170u
#define JUNQ_ONION_OFF_TICKET 1172u
#define JUNQ_ONION_OFF_INNER 1172u
#define JUNQ_ONION_OFF_INNER_WITH_TICKET 1236u

#define JUNQ_TICKET_OFF_ROUTE_ID 0u
#define JUNQ_TICKET_OFF_EPOCH 16u
#define JUNQ_TICKET_OFF_PARAMS 24u
#define JUNQ_TICKET_OFF_RESERVED 25u
#define JUNQ_TICKET_OFF_TICKET 32u

static void junq_onion_wr16(uint8_t *out, uint16_t value)
{
    out[0] = (uint8_t)(value >> 8);
    out[1] = (uint8_t)value;
}

static uint16_t junq_onion_rd16(const uint8_t *in)
{
    return (uint16_t)(((uint16_t)in[0] << 8) | (uint16_t)in[1]);
}

static void junq_onion_wr64(uint8_t *out, uint64_t value)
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

static uint64_t junq_onion_rd64(const uint8_t *in)
{
    return ((uint64_t)in[0] << 56) | ((uint64_t)in[1] << 48) |
           ((uint64_t)in[2] << 40) | ((uint64_t)in[3] << 32) |
           ((uint64_t)in[4] << 24) | ((uint64_t)in[5] << 16) |
           ((uint64_t)in[6] << 8) | (uint64_t)in[7];
}

static int junq_onion_bytes_zero(const uint8_t *data, size_t len)
{
    size_t i;

    for (i = 0u; i < len; i++) {
        if (data[i] != 0u) {
            return 0;
        }
    }
    return 1;
}

junq_status junq_route_ticket_encode(const junq_route_ticket *ticket,
                                     uint8_t out[JUNQ_ROUTE_TICKET_SIZE])
{
    if (ticket == NULL || out == NULL) {
        return JUNQ_ERR_INVALID;
    }
    memset(out, 0, JUNQ_ROUTE_TICKET_SIZE);
    memcpy(out + JUNQ_TICKET_OFF_ROUTE_ID, ticket->route_id,
           JUNQ_ROUTE_ID_SIZE);
    junq_onion_wr64(out + JUNQ_TICKET_OFF_EPOCH, ticket->epoch);
    out[JUNQ_TICKET_OFF_PARAMS] = ticket->params_id;
    memcpy(out + JUNQ_TICKET_OFF_TICKET, ticket->ticket, JUNQ_KEY_SIZE);
    return JUNQ_OK;
}

junq_status junq_route_ticket_decode(const uint8_t in[JUNQ_ROUTE_TICKET_SIZE],
                                     junq_route_ticket *out_ticket)
{
    if (in == NULL || out_ticket == NULL) {
        return JUNQ_ERR_INVALID;
    }
    memset(out_ticket, 0, sizeof(*out_ticket));
    memcpy(out_ticket->route_id, in + JUNQ_TICKET_OFF_ROUTE_ID,
           JUNQ_ROUTE_ID_SIZE);
    out_ticket->epoch = junq_onion_rd64(in + JUNQ_TICKET_OFF_EPOCH);
    out_ticket->params_id = in[JUNQ_TICKET_OFF_PARAMS];
    memcpy(out_ticket->ticket, in + JUNQ_TICKET_OFF_TICKET, JUNQ_KEY_SIZE);
    return JUNQ_OK;
}

static junq_status junq_onion_derive(
    const uint8_t cell_id[JUNQ_CELL_ID_SIZE],
    const uint8_t kem_ct[JUNQ_HYBRID_KEM_CIPHERTEXT_SIZE],
    const uint8_t shared[JUNQ_KEY_SIZE], uint8_t key[JUNQ_KEY_SIZE],
    uint8_t nonce[JUNQ_NONCE_SIZE])
{
    static const uint8_t info[] = "junq-onion-layer-v1";
    static const uint8_t nonce_info[] = "junq-onion-nonce-v1";
    uint8_t salt_input[JUNQ_CELL_ID_SIZE + JUNQ_HYBRID_KEM_CIPHERTEXT_SIZE];
    uint8_t nonce_input[sizeof(nonce_info) - 1u + JUNQ_CELL_ID_SIZE +
                        JUNQ_HYBRID_KEM_CIPHERTEXT_SIZE];
    uint8_t salt[JUNQ_HASH_SIZE];
    uint8_t nonce_hash[JUNQ_HASH_SIZE];
    junq_status status;

    memcpy(salt_input, cell_id, JUNQ_CELL_ID_SIZE);
    memcpy(salt_input + JUNQ_CELL_ID_SIZE, kem_ct,
           JUNQ_HYBRID_KEM_CIPHERTEXT_SIZE);
    status = junq_sha256(salt_input, sizeof(salt_input), salt);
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
           JUNQ_HYBRID_KEM_CIPHERTEXT_SIZE);
    status = junq_sha256(nonce_input, sizeof(nonce_input), nonce_hash);
    if (status != JUNQ_OK) {
        return status;
    }
    memcpy(nonce, nonce_hash, JUNQ_NONCE_SIZE);
    junq_secure_zero(nonce_hash, sizeof(nonce_hash));
    return JUNQ_OK;
}

junq_status junq_onion_build(const junq_onion_route *route,
                             const uint8_t *envelope, size_t envelope_len,
                             const junq_route_ticket *ticket,
                             junq_cell *out_cell)
{
    uint8_t kem_ct[JUNQ_ONION_MAX_HOPS][JUNQ_HYBRID_KEM_CIPHERTEXT_SIZE];
    uint8_t shared[JUNQ_ONION_MAX_HOPS][JUNQ_KEY_SIZE];
    uint8_t cell_id[JUNQ_ONION_MAX_HOPS][JUNQ_CELL_ID_SIZE];
    uint8_t plaintext[JUNQ_ONION_MAX_PLAINTEXT];
    uint8_t buf1[JUNQ_CELL_MAX_CIPHER];
    uint8_t buf2[JUNQ_CELL_MAX_CIPHER];
    uint8_t aad[JUNQ_CELL_HEADER_SIZE];
    uint8_t key[JUNQ_KEY_SIZE];
    uint8_t nonce[JUNQ_NONCE_SIZE];
    const uint8_t *inner = envelope;
    size_t inner_len = envelope_len;
    uint8_t *work = buf1;
    size_t idx;
    junq_status status = JUNQ_OK;

    if (route == NULL || envelope == NULL || out_cell == NULL ||
        envelope_len != JUNQ_ENVELOPE_SIZE || route->hop_count == 0u ||
        route->hop_count > JUNQ_ONION_MAX_HOPS) {
        return JUNQ_ERR_INVALID;
    }
    for (idx = 0u; idx < route->hop_count; idx++) {
        if (junq_node_id_is_zero(&route->hops[idx].node_id) ||
            junq_onion_bytes_zero(route->hops[idx].kem_pk,
                                  JUNQ_HYBRID_KEM_PUBLIC_SIZE)) {
            return JUNQ_ERR_INVALID;
        }
    }

    for (idx = 0u; idx < route->hop_count; idx++) {
        status = junq_hybrid_kem_encaps(route->hops[idx].kem_pk,
                                        kem_ct[idx], shared[idx]);
        if (status != JUNQ_OK) {
            goto cleanup;
        }
        status = junq_random(cell_id[idx], JUNQ_CELL_ID_SIZE);
        if (status != JUNQ_OK) {
            goto cleanup;
        }
    }

    for (idx = route->hop_count; idx-- > 0u;) {
        junq_cell_header header;
        size_t ttl = route->hop_count - idx;
        int with_ticket = (idx == 0u && ticket != NULL);
        size_t inner_off = with_ticket ? JUNQ_ONION_OFF_INNER_WITH_TICKET
                                       : JUNQ_ONION_OFF_INNER;
        size_t plaintext_len = inner_off + inner_len;
        size_t cipher_len = JUNQ_CELL_MAX_CIPHER;

        if (ttl > 255u || inner_len > 0xFFFFu ||
            plaintext_len > JUNQ_ONION_MAX_PLAINTEXT) {
            status = JUNQ_ERR_LIMIT;
            goto cleanup;
        }
        memset(plaintext, 0, plaintext_len);
        if (idx + 1u < route->hop_count) {
            memcpy(plaintext + JUNQ_ONION_OFF_NEXT_HOP,
                   route->hops[idx + 1u].node_id.bytes, JUNQ_NODE_ID_SIZE);
            memcpy(plaintext + JUNQ_ONION_OFF_NEXT_CELL_ID, cell_id[idx + 1u],
                   JUNQ_CELL_ID_SIZE);
            plaintext[JUNQ_ONION_OFF_NEXT_TTL] = (uint8_t)(ttl - 1u);
            plaintext[JUNQ_ONION_OFF_FLAGS] = with_ticket ? 1u : 0u;
            memcpy(plaintext + JUNQ_ONION_OFF_NEXT_KEM_CT, kem_ct[idx + 1u],
                   JUNQ_HYBRID_KEM_CIPHERTEXT_SIZE);
        } else {
            plaintext[JUNQ_ONION_OFF_FLAGS] = with_ticket ? 1u : 0u;
        }
        junq_onion_wr16(plaintext + JUNQ_ONION_OFF_INNER_LEN,
                        (uint16_t)inner_len);
        if (with_ticket) {
            status = junq_route_ticket_encode(
                ticket, plaintext + JUNQ_ONION_OFF_TICKET);
            if (status != JUNQ_OK) {
                goto cleanup;
            }
        }
        memcpy(plaintext + inner_off, inner, inner_len);

        memset(&header, 0, sizeof(header));
        header.version = JUNQ_CELL_VERSION;
        header.type = JUNQ_CELL_DATA;
        header.flags = 0u;
        memcpy(header.cell_id, cell_id[idx], JUNQ_CELL_ID_SIZE);
        header.ttl = (uint8_t)ttl;
        memcpy(header.kem_ct, kem_ct[idx],
               JUNQ_HYBRID_KEM_CIPHERTEXT_SIZE);

        status = junq_onion_derive(cell_id[idx], kem_ct[idx], shared[idx],
                                   key, nonce);
        if (status != JUNQ_OK) {
            goto cleanup;
        }
        status = junq_cell_header_encode(
            &header, (uint16_t)(plaintext_len + JUNQ_TAG_SIZE), aad);
        if (status != JUNQ_OK) {
            goto cleanup;
        }
        status = junq_aead_seal(key, nonce, aad, sizeof(aad), plaintext,
                                plaintext_len, work, &cipher_len);
        if (status != JUNQ_OK) {
            goto cleanup;
        }
        status = junq_cell_create(out_cell, &header, work, cipher_len);
        if (status != JUNQ_OK) {
            goto cleanup;
        }
        inner = work;
        inner_len = cipher_len;
        work = (work == buf1) ? buf2 : buf1;
    }

cleanup:
    junq_secure_zero(shared, sizeof(shared));
    junq_secure_zero(key, sizeof(key));
    junq_secure_zero(nonce, sizeof(nonce));
    junq_secure_zero(plaintext, sizeof(plaintext));
    junq_secure_zero(buf1, sizeof(buf1));
    junq_secure_zero(buf2, sizeof(buf2));
    return status;
}

junq_status junq_onion_peel(const junq_identity *relay,
                            const junq_cell *cell,
                            junq_onion_peeled *out)
{
    uint8_t plaintext[JUNQ_ONION_MAX_PLAINTEXT];
    uint8_t shared[JUNQ_KEY_SIZE];
    uint8_t key[JUNQ_KEY_SIZE];
    uint8_t nonce[JUNQ_NONCE_SIZE];
    junq_cell_header header;
    const uint8_t *cipher = NULL;
    size_t cipher_len = 0u;
    size_t plaintext_len = sizeof(plaintext);
    size_t inner_off;
    uint16_t inner_len;
    junq_node_id next_hop;
    uint8_t next_cell_id[JUNQ_CELL_ID_SIZE];
    uint8_t next_kem_ct[JUNQ_HYBRID_KEM_CIPHERTEXT_SIZE];
    uint8_t next_ttl;
    uint8_t flags;
    junq_status status;

    if (relay == NULL || !junq_identity_is_complete(relay) || cell == NULL ||
        out == NULL) {
        return JUNQ_ERR_INVALID;
    }
    status = junq_cell_parse(cell->bytes, JUNQ_CELL_SIZE, &header, &cipher,
                             &cipher_len);
    if (status != JUNQ_OK) {
        return status;
    }
    if (header.type != JUNQ_CELL_DATA) {
        return JUNQ_ERR_UNSUPPORTED;
    }
    if (header.ttl == 0u) {
        return JUNQ_ERR_TTL;
    }

    status = junq_hybrid_kem_decaps(relay->kem_sk, header.kem_ct, shared);
    if (status != JUNQ_OK) {
        return status;
    }
    status = junq_onion_derive(header.cell_id, header.kem_ct, shared, key,
                               nonce);
    if (status != JUNQ_OK) {
        junq_secure_zero(shared, sizeof(shared));
        return status;
    }
    status = junq_aead_open(key, nonce, cell->bytes, JUNQ_CELL_HEADER_SIZE,
                            cipher, cipher_len, plaintext, &plaintext_len);
    junq_secure_zero(shared, sizeof(shared));
    junq_secure_zero(key, sizeof(key));
    junq_secure_zero(nonce, sizeof(nonce));
    if (status != JUNQ_OK) {
        junq_secure_zero(plaintext, sizeof(plaintext));
        return status;
    }
    if (plaintext_len < JUNQ_ONION_OFF_INNER) {
        junq_secure_zero(plaintext, sizeof(plaintext));
        return JUNQ_ERR_INVALID;
    }

    memcpy(next_hop.bytes, plaintext + JUNQ_ONION_OFF_NEXT_HOP,
           JUNQ_NODE_ID_SIZE);
    memcpy(next_cell_id, plaintext + JUNQ_ONION_OFF_NEXT_CELL_ID,
           JUNQ_CELL_ID_SIZE);
    next_ttl = plaintext[JUNQ_ONION_OFF_NEXT_TTL];
    flags = plaintext[JUNQ_ONION_OFF_FLAGS];
    memcpy(next_kem_ct, plaintext + JUNQ_ONION_OFF_NEXT_KEM_CT,
           JUNQ_HYBRID_KEM_CIPHERTEXT_SIZE);
    inner_len = junq_onion_rd16(plaintext + JUNQ_ONION_OFF_INNER_LEN);
    inner_off = (flags & 1u) ? JUNQ_ONION_OFF_INNER_WITH_TICKET
                             : JUNQ_ONION_OFF_INNER;

    if ((flags & ~1u) != 0u || inner_off + (size_t)inner_len > plaintext_len) {
        junq_secure_zero(plaintext, sizeof(plaintext));
        return JUNQ_ERR_INVALID;
    }

    memset(out, 0, sizeof(*out));
    out->has_ticket = (flags & 1u) ? 1 : 0;
    if (out->has_ticket) {
        status = junq_route_ticket_decode(plaintext + JUNQ_ONION_OFF_TICKET,
                                          &out->ticket);
        if (status != JUNQ_OK) {
            junq_secure_zero(plaintext, sizeof(plaintext));
            return status;
        }
    }

    if (junq_node_id_is_zero(&next_hop)) {
        if (header.ttl != 1u) {
            junq_secure_zero(plaintext, sizeof(plaintext));
            return JUNQ_ERR_TTL;
        }
        if ((size_t)inner_len > sizeof(out->payload) ||
            inner_len != JUNQ_ENVELOPE_SIZE) {
            junq_secure_zero(plaintext, sizeof(plaintext));
            return JUNQ_ERR_INVALID;
        }
        memcpy(out->payload, plaintext + inner_off, inner_len);
        out->payload_len = inner_len;
        out->is_final = 1;
    } else {
        junq_cell_header next_header;

        if (header.ttl <= 1u || next_ttl == 0u ||
            next_ttl != (uint8_t)(header.ttl - 1u)) {
            junq_secure_zero(plaintext, sizeof(plaintext));
            return JUNQ_ERR_TTL;
        }
        if (inner_len < JUNQ_CELL_TAG_SIZE ||
            inner_len > JUNQ_CELL_MAX_CIPHER) {
            junq_secure_zero(plaintext, sizeof(plaintext));
            return JUNQ_ERR_INVALID;
        }
        memset(&next_header, 0, sizeof(next_header));
        next_header.version = JUNQ_CELL_VERSION;
        next_header.type = JUNQ_CELL_DATA;
        next_header.flags = 0u;
        memcpy(next_header.cell_id, next_cell_id, JUNQ_CELL_ID_SIZE);
        next_header.ttl = next_ttl;
        memcpy(next_header.kem_ct, next_kem_ct,
               JUNQ_HYBRID_KEM_CIPHERTEXT_SIZE);
        status = junq_cell_create(&out->next_cell, &next_header,
                                  plaintext + inner_off, inner_len);
        if (status != JUNQ_OK) {
            junq_secure_zero(plaintext, sizeof(plaintext));
            return status;
        }
        out->next_hop = next_hop;
        out->is_final = 0;
        out->payload_len = 0u;
    }

    junq_secure_zero(plaintext, sizeof(plaintext));
    return JUNQ_OK;
}
